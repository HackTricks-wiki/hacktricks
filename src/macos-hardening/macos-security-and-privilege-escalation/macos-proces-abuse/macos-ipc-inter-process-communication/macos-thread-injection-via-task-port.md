# <span class="translation-source-anchor" id="macos-thread-injection-via-task-port"></span>macOS-Thread-Injektion über den Task-Port

{{#include ../../../../banners/hacktricks-training.md}}

## Code

- [https://github.com/bazad/threadexec](https://github.com/bazad/threadexec)
- [https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36](https://gist.github.com/knightsc/bd6dfeccb02b77eb6409db5601dcef36)

## 1. Thread-Hijacking

Zunächst wird die Funktion `task_threads()` über den Task-Port aufgerufen, um eine Thread-Liste des Remote-Tasks abzurufen. Ein Thread wird für das Hijacking ausgewählt. Dieser Ansatz unterscheidet sich von herkömmlichen Code-Injection-Methoden, da das Erstellen eines neuen Remote-Threads aufgrund der Gegenmaßnahme, die `thread_create_running()` blockiert, nicht zulässig ist.<sup>[[1]](#references)</sup>

Um den Thread zu steuern, wird `thread_suspend()` aufgerufen und seine Ausführung angehalten.<sup>[[1]](#references)</sup>

Die einzigen zulässigen Vorgänge für den Remote-Thread bestehen darin, ihn zu **stoppen** und zu **starten** sowie seine Registerwerte **abzurufen**/**zu ändern** . Aufrufe entfernter Funktionen werden eingeleitet, indem die Register `x0` bis `x7` auf die **Argumente** gesetzt, `pc` auf die gewünschte Funktion eingestellt und der Thread fortgesetzt wird. Damit der Thread nach der Rückkehr nicht abstürzt, muss die Rückkehr erkannt werden.<sup>[[1]](#references)</sup>

Eine Strategie besteht darin, mit `thread_set_exception_ports()` einen **Ausnahme-Handler** für den Remote-Thread zu registrieren und das Register `lr` vor dem Funktionsaufruf auf eine ungültige Adresse zu setzen. Dadurch wird nach der Funktionsausführung eine Ausnahme ausgelöst und eine Nachricht an den Ausnahme-Port gesendet. So kann der Zustand des Threads untersucht werden, um den Rückgabewert abzurufen. Alternativ wird, wie in Ian Beers Exploit *triple_fetch* , `lr` so gesetzt, dass eine Endlosschleife ausgeführt wird. Anschließend werden die Register des Threads kontinuierlich überwacht, bis `pc` auf diese Instruktion zeigt.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="2-mach-ports-for-communication"></span>2. Mach-Ports für die Kommunikation

Im nächsten Schritt werden Mach-Ports eingerichtet, um die Kommunikation mit dem Remote-Thread zu ermöglichen. Diese Ports dienen der Übertragung beliebiger Sende-/Empfangsrechte zwischen Tasks.<sup>[[1]](#references)</sup>

Für die bidirektionale Kommunikation werden zwei Mach-Empfangsrechte erstellt: eines im lokalen und eines im Remote-Task. Anschließend wird für jeden Port ein Senderecht an den jeweiligen anderen Task übertragen, wodurch der Nachrichtenaustausch ermöglicht wird.<sup>[[1]](#references)</sup>

Beim lokalen Port liegt das Empfangsrecht beim lokalen Task. Der Port wird mit `mach_port_allocate()` erstellt. Die Herausforderung besteht darin, ein Senderecht für diesen Port in den Remote-Task zu übertragen.<sup>[[1]](#references)</sup>

Eine Strategie besteht darin, `thread_set_special_port()` zu verwenden, um ein Senderecht für den lokalen Port im `THREAD_KERNEL_PORT` des Remote-Threads abzulegen. Anschließend wird der Remote-Thread angewiesen, `mach_thread_self()` aufzurufen, um das Senderecht abzurufen.<sup>[[1]](#references)</sup>

Beim Remote-Port wird im Wesentlichen umgekehrt vorgegangen. Der Remote-Thread wird angewiesen, über `mach_reply_port()` einen Mach-Port zu erstellen (da `mach_port_allocate()` aufgrund seines Rückgabemechanismus ungeeignet ist). Nach dem Erstellen des Ports wird im Remote-Thread `mach_port_insert_right()` aufgerufen, um ein Senderecht einzurichten. Dieses Recht wird dann mit `thread_set_special_port()` im Kernel abgelegt. Zurück im lokalen Task wird für den Remote-Thread `thread_get_special_port()` verwendet, um ein Senderecht für den neu zugewiesenen Mach-Port im Remote-Task zu erhalten.<sup>[[1]](#references)</sup>

Nach Abschluss dieser Schritte sind die Mach-Ports eingerichtet und damit die Grundlage für die bidirektionale Kommunikation geschaffen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="3-basic-memory-readwrite-primitives"></span>3. Grundlegende Speicher-Lese-/Schreibprimitive

In diesem Abschnitt geht es darum, die Ausführungsprimitive zu nutzen, um grundlegende Speicher-Lese-/Schreibprimitive einzurichten. Diese ersten Schritte sind entscheidend, um mehr Kontrolle über den Remote-Prozess zu erlangen, auch wenn die Primitiven in dieser Phase noch nicht für viele Zwecke geeignet sind. Schon bald werden sie durch fortschrittlichere Versionen ersetzt.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="memory-reading-and-writing-using-the-execute-primitive"></span>Speicher mithilfe des Execute-Primitivs lesen und schreiben

Ziel ist es, mithilfe bestimmter Funktionen Speicher zu lesen und zu schreiben. Zum **Lesen des Speichers**:

```c
uint64_t read_func(uint64_t *address) {
    return *address;
}
```

Zum **Schreiben in den Speicher**:

```c
void write_func(uint64_t *address, uint64_t value) {
    *address = value;
}
```

Diese Funktionen entsprechen folgendem Assemblercode:

```
_read_func:
    ldr x0, [x0]
    ret
_write_func:
    str x1, [x0]
    ret
```

### <span class="translation-source-anchor" id="identifying-suitable-functions"></span>Geeignete Funktionen ermitteln

Eine Untersuchung gängiger Bibliotheken ergab geeignete Kandidaten für diese Operationen:<sup>[[1]](#references)</sup>

1. **Speicher lesen — `property_getName()`** (libobjc):

```c
const char *property_getName(objc_property_t prop) {
    return prop->name;
}
```

2. **Speicher schreiben — `_xpc_int64_set_value()`** (libxpc):

```c
__xpc_int64_set_value:
    str x1, [x0, #0x18]
    ret
```

So lässt sich ein 64-Bit-Wert an eine beliebige Adresse schreiben:

```c
_xpc_int64_set_value(address - 0x18, value);
```

Mit diesen etablierten Primitiven sind die Voraussetzungen für die Einrichtung von Shared Memory geschaffen – ein wichtiger Fortschritt bei der Kontrolle des Remote-Prozesses.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="4-shared-memory-setup"></span>4. Einrichtung von Shared Memory

Ziel ist es, Shared Memory zwischen lokalen und Remote-Tasks einzurichten, um die Datenübertragung zu vereinfachen und Funktionsaufrufe mit mehreren Argumenten zu ermöglichen. Der Ansatz nutzt `libxpc` und dessen Objekttyp `OS_xpc_shmem`, der auf Mach-Speichereinträgen basiert.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="process-overview"></span>Prozessübersicht

1. **Speicherzuweisung**
   * Weisen Sie mithilfe von `mach_vm_allocate()` Speicher für die gemeinsame Nutzung zu.  
   * Erstellen Sie mit `xpc_shmem_create()` ein `OS_xpc_shmem`-Objekt für den zugewiesenen Speicherbereich.
2. **Shared Memory im Remote-Prozess erstellen**
   * Weisen Sie im Remote-Prozess Speicher für das `OS_xpc_shmem`-Objekt zu (`remote_malloc`).  
   * Kopieren Sie das lokale Vorlagenobjekt; der eingebettete Mach-Send-Right am Offset `0x18` muss noch korrigiert werden.
3. **Mach-Speichereintrag korrigieren**
   * Fügen Sie mit `thread_set_special_port()` einen Send-Right ein und überschreiben Sie das Feld `0x18` mit dem Namen des Remote-Eintrags.
4. **Abschließen**
   * Validieren Sie das Remote-Objekt und ordnen Sie es mit einem Remote-Aufruf von `xpc_shmem_remote()` zu.

## <span class="translation-source-anchor" id="5-achieving-full-control"></span>5. Vollständige Kontrolle erlangen

Sobald beliebige Codeausführung und ein Rückkanal über gemeinsam genutzten Speicher verfügbar sind, haben Sie den Zielprozess praktisch vollständig unter Kontrolle:<sup>[[1]](#references)</sup>

* **Beliebiges Lesen und Schreiben im Speicher** — verwenden Sie `memcpy()` zwischen lokalen und gemeinsam genutzten Speicherbereichen.  
* **Funktionsaufrufe mit mehr als 8 Argumenten** — legen Sie die zusätzlichen Argumente gemäß der arm64-Aufrufkonvention auf dem Stack ab.  
* **Übertragung von Mach-Ports** — übergeben Sie Rechte in Mach-Nachrichten über die eingerichteten Ports.  
* **Übertragung von Dateideskriptoren** — nutzen Sie Fileports (siehe *triple_fetch*).

All dies ist in der Bibliothek [`threadexec`](https://github.com/bazad/threadexec) gekapselt und lässt sich dadurch leicht wiederverwenden.

---

## <span class="translation-source-anchor" id="6-apple-silicon-arm64e-nuances"></span>6. Besonderheiten von Apple Silicon (arm64e)

Auf Apple-Silicon-Geräten (arm64e) schützen **Pointer Authentication Codes (PAC)** alle Rücksprungadressen und viele Funktionszeiger. Thread-Hijacking-Techniken, die *vorhandenen Code wiederverwenden* , funktionieren weiterhin, da die ursprünglichen Werte in `lr`/`pc` bereits gültige PAC-Signaturen tragen. Probleme entstehen, wenn Sie versuchen, zu durch einen Angreifer kontrolliertem Speicher zu springen:

1. Weisen Sie ausführbaren Speicher im Zielprozess zu (remote `mach_vm_allocate` + `mprotect(PROT_EXEC)`).
2. Kopieren Sie Ihre Payload.
3. Signieren Sie den Zeiger im *Remote-* Prozess:

```c
uint64_t ptr = (uint64_t)payload;
ptr = ptrauth_sign_unauthenticated((void*)ptr, ptrauth_key_asia, 0);
```

4. Setzen Sie `pc = ptr` im Zustand des gekaperten Threads.

Alternativ können Sie PAC-konform bleiben, indem Sie vorhandene Gadgets/Funktionen verketten (klassisches ROP).

## <span class="translation-source-anchor" id="7-detection--hardening-with-endpointsecurity"></span>7. Erkennung und Härtung mit EndpointSecurity

Das Framework **EndpointSecurity (ES)** stellt Kernelereignisse bereit, mit denen Verteidiger Thread-Injection-Versuche beobachten oder blockieren können:

* `ES_EVENT_TYPE_AUTH_GET_TASK` – wird ausgelöst, wenn ein Prozess den Port eines anderen Tasks anfordert (z. B. `task_for_pid()`).
* `ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE` – wird ausgegeben, wenn ein Thread in einem *anderen* Task erstellt wird.<sup>[[3]](#references)</sup>
* `ES_EVENT_TYPE_NOTIFY_THREAD_SET_STATE` (in macOS 14 Sonoma hinzugefügt) – weist auf die Manipulation von Registern eines vorhandenen Threads hin.

Ein minimalistischer Swift-Client, der Ereignisse zu Remote-Threads ausgibt:

```swift
import EndpointSecurity

let client = try! ESClient(subscriptions: [.notifyRemoteThreadCreate]) {
    (_, msg) in
    if let evt = msg.remoteThreadCreate {
        print("[ALERT] remote thread in pid \(evt.target.pid) by pid \(evt.thread.pid)")
    }
}
RunLoop.main.run()
```

Abfragen mit **osquery** ≥ 5.8:

```sql
SELECT target_pid, source_pid, target_path
FROM es_process_events
WHERE event_type = 'REMOTE_THREAD_CREATE';
```

### <span class="translation-source-anchor" id="hardened-runtime-considerations"></span>Überlegungen zur gehärteten Laufzeitumgebung

Wenn Sie Ihre Anwendung **ohne** die Berechtigung `com.apple.security.get-task-allow` verteilen, können Angreifer ohne Root-Rechte keinen Zugriff auf ihren Task-Port erhalten. Der Systemintegritätsschutz (SIP) blockiert weiterhin den Zugriff auf viele Apple-Binärdateien, Software von Drittanbietern muss sich jedoch ausdrücklich davon ausnehmen.

## <span class="translation-source-anchor" id="8-recent-public-tooling-2023-2025"></span>8. Aktuelle öffentliche Tools (2023–2025)

| Werkzeug | Jahr | Anmerkungen |
|------|------|---------|
| [`task_vaccine`](https://github.com/rodionovd/task_vaccine) | 2023 | Kompakter PoC, der PAC-bewusstes Hijacking von Threads unter Ventura/Sonoma demonstriert<sup>[[2]](#references)</sup> |
| `remote_thread_es` | 2024 | EndpointSecurity-Hilfsprogramm, das von mehreren EDR-Anbietern verwendet wird, um `REMOTE_THREAD_CREATE`-Ereignisse sichtbar zu machen |

> Das Lesen des Quellcodes dieser Projekte hilft dabei, die mit macOS 13/14 eingeführten API-Änderungen zu verstehen und die Kompatibilität zwischen Intel und Apple Silicon sicherzustellen.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Umgehen der Beschränkungen für Plattform-Binärdateien mit task_threads() – bazad.github.io](https://bazad.github.io/2018/10/bypassing-platform-binary-task-threads/)
- [2] [rodionovd/task_vaccine – GitHub](https://github.com/rodionovd/task_vaccine)
- [3] [ES_EVENT_TYPE_NOTIFY_REMOTE_THREAD_CREATE – Apple-Entwicklerdokumentation](https://developer.apple.com/documentation/endpointsecurity/es_event_type_notify_remote_thread_create)

{{#include ../../../../banners/hacktricks-training.md}}
