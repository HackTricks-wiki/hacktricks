# <span class="translation-source-anchor" id="macos-xpc_connection_get_audit_token-attack"></span>macOS-Angriff auf xpc_connection_get_audit_token

{{#include ../../../../../../banners/hacktricks-training.md}}

**Weitere Informationen finden Sie im Originalbeitrag:** [**https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/**](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/). Dies ist eine Zusammenfassung:<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mach-messages-basic-info"></span>Grundlegende Informationen zu Mach-Nachrichten

Wenn Sie nicht wissen, was Mach-Nachrichten sind, sehen Sie sich zunächst diese Seite an:


{{#ref}}
../../
{{#endref}}

Denken Sie vorerst daran ( [Definition von hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>\
Mach-Nachrichten werden über einen _Mach-Port_ gesendet. Dabei handelt es sich um einen im Mach-Kernel integrierten Kommunikationskanal mit **einem Empfänger und mehreren Sendern** . **Mehrere Prozesse können Nachrichten** an einen Mach-Port senden, aber zu jedem Zeitpunkt kann **nur ein einzelner Prozess daraus lesen**. Genau wie Dateideskriptoren und Sockets werden Mach-Ports vom Kernel zugewiesen und verwaltet. Prozesse sehen lediglich eine Ganzzahl, mit der sie dem Kernel mitteilen können, welchen ihrer Mach-Ports sie verwenden möchten.

## <span class="translation-source-anchor" id="xpc-connection"></span>XPC-Verbindung

Wenn Sie nicht wissen, wie eine XPC-Verbindung hergestellt wird, sehen Sie sich Folgendes an:


{{#ref}}
../
{{#endref}}

## <span class="translation-source-anchor" id="vuln-summary"></span>Zusammenfassung der Sicherheitslücke

Wichtig zu wissen ist, dass **die Abstraktion von XPC eine Eins-zu-eins-Verbindung ist**, sie aber auf einer Technologie basiert, die **mehrere Sender haben kann. Daher gilt:**

- Mach-Ports haben einen Empfänger und **mehrere Sender**.
- Das Audit-Token einer XPC-Verbindung ist das Audit-Token, das **aus der zuletzt empfangenen Nachricht kopiert wurde**.
- Das **Audit-Token** einer XPC-Verbindung abzurufen, ist für viele **Sicherheitsprüfungen** entscheidend.<sup>[[1]](#references)</sup>

Auch wenn die vorherige Situation vielversprechend klingt, gibt es einige Szenarien, in denen sie keine Probleme verursacht ([von hier](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing)):<sup>[[1]](#references)</sup>

- Audit-Tokens werden häufig für eine Autorisierungsprüfung verwendet, um zu entscheiden, ob eine Verbindung angenommen werden soll. Da dies mithilfe einer Nachricht an den Dienstport geschieht, **ist noch keine Verbindung hergestellt**. Weitere Nachrichten an diesen Port werden einfach als zusätzliche Verbindungsanfragen behandelt. Daher sind **Prüfungen vor dem Annehmen einer Verbindung nicht anfällig** (das bedeutet auch, dass das Audit-Token innerhalb von `-listener:shouldAcceptNewConnection:` sicher ist). Wir **suchen daher nach XPC-Verbindungen, die bestimmte Aktionen überprüfen**.
- XPC-Ereignishandler werden synchron ausgeführt. Das bedeutet, dass der Ereignishandler für eine Nachricht abgeschlossen sein muss, bevor er für die nächste aufgerufen wird – auch bei nebenläufigen Dispatch-Warteschlangen. Innerhalb eines **XPC-Ereignishandlers kann das Audit-Token also nicht** durch andere normale Nachrichten (keine Antwortnachrichten!) überschrieben werden.<sup>[[1]](#references)</sup>

Zwei verschiedene Methoden, mit denen sich dies ausnutzen lässt:

1. Variant1:
   - **Der Exploit** **verbindet sich** mit Dienst **A** und Dienst **B**
     - Dienst **B** kann eine **privilegierte Funktion** in Dienst A aufrufen, die dem Benutzer nicht zur Verfügung steht
   - Dienst **A** ruft **`xpc_connection_get_audit_token`** auf, während er sich _**nicht**_ im **Ereignishandler** für eine Verbindung innerhalb eines **`dispatch_async`** befindet.
     - So könnte eine **andere** Nachricht das **Audit-Token überschreiben** , da sie außerhalb des Ereignishandlers asynchron verarbeitet wird.
   - Der Exploit übergibt **Dienst B das SEND-Recht für Dienst A**.
     - Dienst **B** wird also tatsächlich die **Nachrichten** an Dienst **A** **senden** .
   - Der **Exploit** versucht, die **privilegierte Aktion** **aufzurufen.** In einem RC prüft Dienst **A** die **Berechtigung** für diese **Aktion** , während **Dienst B das Audit-Token überschrieben hat** (wodurch der Exploit Zugriff erhält, um die privilegierte Aktion aufzurufen).
2. Variante 2:
   - Dienst **B** kann eine **privilegierte Funktion** in Dienst A aufrufen, die dem Benutzer nicht zur Verfügung steht
   - Der Exploit verbindet sich über einen bestimmten **Replay** -**Port** mit **Dienst A** , der dem Exploit eine **Nachricht, auf die eine Antwort erwartet wird** , **sendet** .
   - Der Exploit sendet Dienst **B** eine Nachricht und übergibt dabei **diesen Antwort-Port**.
   - Wenn Dienst **B antwortet**, **sendet er die Nachricht an Dienst A**, **während** der **Exploit** eine andere **Nachricht an Dienst A** sendet, um eine **privilegierte Funktion** aufzurufen, und darauf setzt, dass die Antwort von Dienst B das Audit-Token genau im richtigen Moment überschreibt (Race Condition).

## Variante 1: xpc_connection_get_audit_token außerhalb eines Ereignishandlers aufrufen <a href="#variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler" id="variant-1-calling-xpc_connection_get_audit_token-outside-of-an-event-handler"></a>

Scenario:

- Zwei Mach-Dienste **`A`** und **`B`** , mit denen wir uns beiden verbinden können (abhängig vom Sandbox-Profil und den Berechtigungsprüfungen vor dem Akzeptieren der Verbindung).
- _**A**_ muss eine **Berechtigungsprüfung** für eine bestimmte Aktion durchführen, die **`B`** bestehen kann (unsere App jedoch nicht).
  - Wenn B beispielsweise über bestimmte **Berechtigungen** verfügt oder als **root** ausgeführt wird, kann er A möglicherweise auffordern, eine privilegierte Aktion auszuführen.
- Für diese Berechtigungsprüfung ruft **`A`** das Audit-Token asynchron ab, beispielsweise durch den Aufruf von `xpc_connection_get_audit_token` innerhalb von **`dispatch_async`**.

> [!CAUTION]
> In diesem Fall könnte ein Angreifer eine **Race Condition** auslösen und einen **Exploit** erstellen, der **A auffordert, eine Aktion auszuführen** mehrmals, während **B Nachrichten an `A` sendet**. Wenn die RC **erfolgreich** ist, wird das **Audit-Token** von **B** in den Speicher kopiert, **während** die Anfrage unseres **Exploits** von A **verarbeitet** wird, wodurch der Exploit **Zugriff auf die privilegierte Aktion erhält, die nur B anfordern kann**.

Dies geschah mit **`A`** als `smd` und **`B`** als `diagnosticd`. Die Funktion [`SMJobBless`](https://developer.apple.com/documentation/servicemanagement/1431078-smjobbless?language=objc) aus smb kann zum Installieren eines neuen privilegierten Hilfsprogramms (als **root**) verwendet werden. Wenn ein **als root ausgeführter Prozess Kontakt zu** **smd** aufnimmt, werden keine weiteren Prüfungen durchgeführt.

Daher ist der Dienst **B** **`diagnosticd`** , da er als **root** ausgeführt wird und zum **Überwachen** eines Prozesses verwendet werden kann, sodass er nach Beginn der Überwachung **mehrere Nachrichten pro Sekunde sendet.**

So führen Sie den Angriff aus:

1. Stellen Sie über das standardmäßige XPC-Protokoll eine **Verbindung** zum Dienst `smd` her.
2. Stellen Sie eine zweite **Verbindung** zu `diagnosticd` her. Anders als beim normalen Vorgehen werden nicht zwei neue Mach-Ports erstellt und gesendet. Stattdessen wird das Senderecht des Client-Ports durch eine Kopie des **Senderechts** ersetzt, das mit der Verbindung zu `smd` verknüpft ist.
3. Dadurch können XPC-Nachrichten an `diagnosticd` zugestellt werden, Antworten von `diagnosticd` werden jedoch an `smd` umgeleitet. Für `smd` sieht es so aus, als stammten die Nachrichten sowohl des Benutzers als auch von `diagnosticd` aus derselben Verbindung.

![Abbildung des Exploit-Ablaufs](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/exploit.png)

4. Im nächsten Schritt wird `diagnosticd` angewiesen, die Überwachung eines ausgewählten Prozesses zu starten (möglicherweise des Prozesses des Benutzers selbst). Gleichzeitig wird eine Flut routinemäßiger Nachrichten des Typs 1004 an `smd` gesendet. Damit soll ein Werkzeug mit erhöhten Berechtigungen installiert werden.
5. Diese Aktion löst eine Race Condition in der Funktion `handle_bless` aus. Der genaue Zeitpunkt ist entscheidend: Der Aufruf der Funktion `xpc_connection_get_pid` muss die PID des Benutzerprozesses zurückgeben (da sich das privilegierte Werkzeug im App-Bundle des Benutzers befindet). Die Funktion `xpc_connection_get_audit_token` muss sich jedoch, und zwar speziell innerhalb der Unterroutine `connection_is_authorized`, auf das Audit-Token von `diagnosticd` beziehen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="variant-2-reply-forwarding"></span>Variante 2: Weiterleitung von Antworten

In einer XPC-Umgebung (Cross-Process Communication) werden Ereignishandler zwar nicht gleichzeitig ausgeführt, die Verarbeitung von Antwortnachrichten weist jedoch ein besonderes Verhalten auf. Genauer gesagt gibt es zwei verschiedene Methoden zum Senden von Nachrichten, für die eine Antwort erwartet wird:

1. **`xpc_connection_send_message_with_reply`**: Hier wird die XPC-Nachricht in einer bestimmten Warteschlange empfangen und verarbeitet.
2. **`xpc_connection_send_message_with_reply_sync`**: Bei dieser Methode wird die XPC-Nachricht dagegen in der aktuellen Dispatch-Warteschlange empfangen und verarbeitet.

Dieser Unterschied ist entscheidend, da dadurch die Möglichkeit besteht, dass **Antwortpakete gleichzeitig mit der Ausführung eines XPC-Ereignishandlers analysiert werden**. Bemerkenswert ist, dass `_xpc_connection_set_creds` zwar Sperren verwendet, um ein teilweises Überschreiben des Audit-Tokens zu verhindern, dieser Schutz jedoch nicht auf das gesamte Verbindungsobjekt ausgeweitet wird. Dadurch entsteht eine Schwachstelle, durch die das Audit-Token in dem Zeitraum zwischen der Analyse eines Pakets und der Ausführung seines Ereignishandlers ersetzt werden kann.

Um diese Schwachstelle auszunutzen, ist folgende Konfiguration erforderlich:

- Zwei Mach-Dienste, bezeichnet als **`A`** und **`B`**, die beide eine Verbindung herstellen können.
- Dienst **`A`** sollte eine Autorisierungsprüfung für eine bestimmte Aktion enthalten, die nur **`B`** ausführen kann (nicht jedoch die Anwendung des Benutzers).
- Dienst **`A`** sollte eine Nachricht senden, für die eine Antwort erwartet wird.
- Der Benutzer kann eine Nachricht an **`B`** senden, auf die dieser antworten wird.

Der Exploit-Ablauf umfasst die folgenden Schritte:

1. Warten Sie, bis Dienst **`A`** eine Nachricht sendet, die eine Antwort erwartet.
2. Anstatt direkt an **`A`** zu antworten, wird der Antwort-Port gekapert und verwendet, um eine Nachricht an Dienst **`B`** zu senden.
3. Anschließend wird eine Nachricht mit der verbotenen Aktion gesendet, in der Erwartung, dass sie parallel zur Antwort von **`B`** verarbeitet wird.<sup>[[1]](#references)</sup>

Unten sehen Sie eine grafische Darstellung des beschriebenen Angriffsszenarios:

<figure><img src="../../../../../../images/image (33).png" alt="https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/variant2.png" width="563"><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="discovery-problems"></span>Probleme bei der Erkennung

- **Schwierigkeiten beim Auffinden von Instanzen**: Die Suche nach Instanzen der Verwendung von `xpc_connection_get_audit_token` war sowohl statisch als auch dynamisch schwierig.
- **Methodik**: Frida wurde verwendet, um die Funktion `xpc_connection_get_audit_token` abzufangen und Aufrufe herauszufiltern, die nicht von Ereignis-Handlern ausgingen. Diese Methode war jedoch auf den abgefangenen Prozess beschränkt und erforderte eine aktive Nutzung.
- **Analysetools**: Tools wie IDA/Ghidra wurden zur Untersuchung erreichbarer Mach-Dienste verwendet. Der Prozess war jedoch zeitaufwendig und wurde durch Aufrufe erschwert, die den dyld Shared Cache einbezogen.
- **Einschränkungen beim Skripting**: Versuche, die Analyse von Aufrufen an `xpc_connection_get_audit_token` aus `dispatch_async`-Blöcken zu skripten, wurden durch die komplexe Analyse von Blöcken und deren Interaktionen mit dem dyld Shared Cache erschwert.<sup>[[1]](#references)</sup>

## Die Behebung <a href="#the-fix" id="the-fix"></a>

- **Gemeldete Probleme**: Apple wurde ein Bericht vorgelegt, in dem die allgemeinen und spezifischen Probleme in `smd` beschrieben wurden.
- **Reaktion von Apple**: Apple behob das Problem in `smd`, indem `xpc_connection_get_audit_token` durch `xpc_dictionary_get_audit_token` ersetzt wurde.<sup>[[1]](#references)[[2]](#references)</sup>
- **Art der Behebung**: Die Funktion `xpc_dictionary_get_audit_token` gilt als sicher, da sie das Audit-Token direkt aus der Mach-Nachricht abruft, die mit der empfangenen XPC-Nachricht verknüpft ist. Sie gehört jedoch, ähnlich wie `xpc_connection_get_audit_token`, nicht zur öffentlichen API.
- **Keine umfassendere Behebung**: Es ist weiterhin unklar, warum Apple keine umfassendere Behebung implementiert hat, etwa indem Nachrichten verworfen werden, die nicht mit dem gespeicherten Audit-Token der Verbindung übereinstimmen. Möglicherweise spielen legitime Änderungen des Audit-Tokens in bestimmten Szenarien (z. B. bei Verwendung von `setuid`) eine Rolle.
- **Aktueller Status**: Das Problem besteht in iOS 17 und macOS 14 weiterhin und erschwert es, das Problem zu erkennen und zu verstehen.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="finding-vulnerable-code-paths-in-practice-20242025"></span>In der Praxis anfällige Codepfade finden (2024–2025)

Wenn Sie XPC-Dienste auf diese Fehlerklasse untersuchen, konzentrieren Sie sich auf Autorisierungsprüfungen, die außerhalb des Ereignis-Handlers der Nachricht oder parallel zur Verarbeitung der Antwort erfolgen.

Hinweise für die statische Vorprüfung:
- Suchen Sie nach Aufrufen von `xpc_connection_get_audit_token`, die über Blöcke erreichbar sind, die mit `dispatch_async`/`dispatch_after` oder anderen Worker-Warteschlangen ausgeführt werden, also außerhalb des Nachrichten-Handlers.
- Achten Sie auf Autorisierungs-Hilfsfunktionen, die Verbindungs- und Nachrichtenzustand vermischen (z. B. PID über `xpc_connection_get_pid`, aber das Audit-Token über `xpc_connection_get_audit_token` abrufen).
- Prüfen Sie bei NSXPC-Code, ob die Überprüfungen in `-listener:shouldAcceptNewConnection:` erfolgen oder ob bei nachrichtenbezogenen Prüfungen eine nachrichtenbezogene Audit-Token-Funktion verwendet wird (z. B. das Dictionary der Nachricht über `xpc_dictionary_get_audit_token` in Code auf niedrigerer Ebene).

Tipps für die dynamische Vorprüfung:
- Haken Sie `xpc_connection_get_audit_token` ein und markieren Sie Aufrufe, deren Benutzer-Stack den Ereigniszustellungspfad (z. B. `_xpc_connection_mach_event`) nicht enthält. Beispiel für einen Frida-Hook:

```javascript
Interceptor.attach(Module.getExportByName(null, 'xpc_connection_get_audit_token'), {
  onEnter(args) {
    const bt = Thread.backtrace(this.context, Backtracer.ACCURATE)
      .map(DebugSymbol.fromAddress).join('\n');
    if (!bt.includes('_xpc_connection_mach_event')) {
      console.log('[!] xpc_connection_get_audit_token outside handler\n' + bt);
    }
  }
});
```

Notes:
- Unter macOS kann die Instrumentierung geschützter Apple-Binärdateien erfordern, dass SIP deaktiviert ist oder eine Entwicklungsumgebung verwendet wird. Testen Sie vorzugsweise Ihre eigenen Builds oder Userland-Dienste.
- Überwachen Sie bei Rennen durch die Weiterleitung von Antworten (Variante 2) das gleichzeitige Parsen von Antwortpaketen, indem Sie die Zeitpunkte von `xpc_connection_send_message_with_reply` gegenüber normalen Anfragen variieren und prüfen, ob das für die Autorisierung verwendete effektive Audit-Token beeinflusst werden kann.

## <span class="translation-source-anchor" id="exploitation-primitives-you-will-likely-need"></span>Wahrscheinlich benötigte Exploit-Primitiven

- Einrichtung mit mehreren Sendern (Variante 1): Erstellen Sie Verbindungen zu A und B, duplizieren Sie das Senderecht des Client-Ports von A und verwenden Sie es als Client-Port von B, sodass die Antworten von B an A zugestellt werden.

```c
// Duplicate a SEND right you already hold
mach_port_t dup;
mach_port_insert_right(mach_task_self(), a_client, a_client, MACH_MSG_TYPE_MAKE_SEND);
dup = a_client; // use `dup` when crafting B’s connect packet instead of a fresh client port
```

- Antwort-Hijacking (Variante 2): Fangen Sie das Send-once-Recht der ausstehenden Anfrage von A (Antwort-Port) ab und senden Sie dann eine präparierte Nachricht an B, die diesen Antwort-Port verwendet, sodass die Antwort von B bei A eintrifft, während Ihre privilegierte Anfrage geparst wird.

Dafür müssen Mach-Nachrichten auf niedriger Ebene für die XPC-Bootstrap- und Nachrichtenformate erstellt werden. Die Mach/XPC-Einführungsseiten in diesem Abschnitt enthalten die genauen Paketlayouts und Flags.

## <span class="translation-source-anchor" id="useful-tooling"></span>Nützliche Tools

- XPC-Sniffing/dynamische Inspektion: gxpc (ein Open-Source-XPC-Sniffer) kann dabei helfen, Verbindungen aufzulisten und den Datenverkehr zu beobachten, um Setups mit mehreren Sendern und das Timing zu überprüfen. Beispiel: `gxpc -p <PID> --whitelist <service-name>`.
- Klassisches dyld-Interposing für libxpc: Interponieren Sie `xpc_connection_send_message*` und `xpc_connection_get_audit_token`, um bei Black-Box-Tests Aufrufstellen und Stacks zu protokollieren.



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Sektor 7 – Nicht alle auf einmal sprechen! Privilegienerweiterung unter macOS durch Spoofing von Audit-Tokens](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [2] [Apple – Informationen zum Sicherheitsinhalt von macOS Ventura 13.4 (CVE‑2023‑32405)](https://support.apple.com/en-us/106333)


{{#include ../../../../../../banners/hacktricks-training.md}}

