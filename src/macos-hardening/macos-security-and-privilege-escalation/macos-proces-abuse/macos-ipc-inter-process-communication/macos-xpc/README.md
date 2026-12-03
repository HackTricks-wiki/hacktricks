# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Grundlegende Informationen

XPC ist ein Framework für die **Kommunikation zwischen Prozessen** unter macOS und iOS. Es bietet Mechanismen für **sichere, asynchrone Aufrufe zwischen Prozessen**. XPC unterstützt **Anwendungen mit getrennten Berechtigungen**, bei denen jede **Komponente** mit **nur den erforderlichen Berechtigungen** ausgeführt wird. Dadurch wird der potenzielle Schaden durch einen kompromittierten Prozess begrenzt.<sup>[[1]](#references)</sup>

XPC verwendet eine Form der Interprozesskommunikation (IPC), einer Reihe von Methoden, mit denen verschiedene Programme, die auf demselben System laufen, Daten austauschen können.

Zu den wichtigsten Vorteilen von XPC gehören:

1. **Sicherheit**: Wird die Arbeit auf verschiedene Prozesse verteilt, kann jedem Prozess nur die Berechtigung erteilt werden, die er benötigt. Das bedeutet, dass ein kompromittierter Prozess nur begrenzten Schaden anrichten kann.
2. **Stabilität**: XPC hilft dabei, Abstürze auf die Komponente zu beschränken, in der sie auftreten. Stürzt ein Prozess ab, kann er neu gestartet werden, ohne den Rest des Systems zu beeinträchtigen.
3. **Leistung**: XPC ermöglicht eine einfache Nebenläufigkeit, da verschiedene Aufgaben gleichzeitig in unterschiedlichen Prozessen ausgeführt werden können.

Der größte **Nachteil** besteht darin, dass das **Aufteilen einer Anwendung in mehrere Prozesse** und deren Kommunikation über XPC zusätzlichen Aufwand verursacht. Auf modernen Systemen ist dieser Aufwand im Vergleich zu den Vorteilen für Sicherheit und Stabilität meist gering.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>Anwendungsspezifische XPC-Dienste

Die XPC-Komponenten einer Anwendung befinden sich **in der Anwendung selbst**. In Safari beispielsweise befinden sie sich unter **`/Applications/Safari.app/Contents/XPCServices`**. Sie haben die Erweiterung **`.xpc`** (wie **`com.apple.Safari.SandboxBroker.xpc`**) und sind **ebenfalls Bundles**, die die Hauptdatei und eine `Info.plist` enthalten. Zum Beispiel: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` und `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`.<sup>[[2]](#references)</sup>

Eine **XPC-Komponente kann andere Berechtigungen und Privilegien haben** als andere XPC-Komponenten oder die Hauptdatei der Anwendung. Eine Ausnahme ist ein XPC-Dienst, der so konfiguriert ist, dass **`JoinExistingSession`** in seiner Datei **Info.plist** auf `true` gesetzt ist. In diesem Fall tritt der XPC-Dienst derselben **Sicherheitssitzung wie die Anwendung** bei, die ihn aufgerufen hat.<sup>[[4]](#references)</sup>

XPC-Dienste werden bei Bedarf von **launchd** **gestartet** und können nach **Abschluss** ihrer Aufgaben **beendet** werden, um Systemressourcen freizugeben. **Anwendungsspezifische XPC-Komponenten können nur von der Anwendung verwendet werden, zu der sie gehören**, wodurch das Risiko potenzieller Sicherheitslücken verringert wird.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>Systemweite XPC-Dienste

Im Gegensatz zu anwendungsspezifischen Diensten sind systemweite XPC-Dienste nicht auf die Anwendung beschränkt, zu der sie gehören. Je nach launchd-Domäne und den eigenen Autorisierungsprüfungen des Dienstes können Clients mehrerer Benutzer auf sie zugreifen. Diese von launchd verwalteten Mach-Dienste müssen **in plist-Dateien definiert** sein, die sich in Verzeichnissen wie **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`**, oder **`/Library/LaunchAgents`**.<sup>[[2]](#references)[[3]](#references)</sup>

Diese plist-Dateien enthalten einen Schlüssel **`MachServices`** mit dem Dienstnamen und einen Schlüssel **`Program`** mit dem Pfad zur Binärdatei:

```xml
cat /Library/LaunchDaemons/com.jamf.management.daemon.plist

<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Program</key>
	<string>/Library/Application Support/JAMF/Jamf.app/Contents/MacOS/JamfDaemon.app/Contents/MacOS/JamfDaemon</string>
	<key>AbandonProcessGroup</key>
	<true/>
	<key>KeepAlive</key>
	<true/>
	<key>Label</key>
	<string>com.jamf.management.daemon</string>
	<key>MachServices</key>
	<dict>
		<key>com.jamf.management.daemon.aad</key>
		<true/>
		<key>com.jamf.management.daemon.agent</key>
		<true/>
		<key>com.jamf.management.daemon.binary</key>
		<true/>
		<key>com.jamf.management.daemon.selfservice</key>
		<true/>
		<key>com.jamf.management.daemon.service</key>
		<true/>
	</dict>
	<key>RunAtLoad</key>
	<true/>
</dict>
</plist>
```

Dienste in **`LaunchDaemons`** werden üblicherweise als Root ausgeführt. Wenn daher ein nicht privilegierter Prozess eine verwundbare Methode erreichen kann, die von einem dieser Dienste bereitgestellt wird, kann er möglicherweise seine Berechtigungen erweitern.

## <span class="translation-source-anchor" id="xpc-objects"></span>XPC-Objekte

- **`xpc_object_t`**

XPC-Anfrage- und Antwort-Payloads sind üblicherweise Wörterbuchobjekte, was die Serialisierung und Deserialisierung vereinfacht. `libxpc.dylib` deklariert außerdem die Datentypen, die benötigt werden, um zu überprüfen, ob empfangene Daten den erwarteten Typ haben. In der C-API ist jedes Objekt ein `xpc_object_t` (und sein Typ kann mit `xpc_get_type(object)` überprüft werden).<sup>[[2]](#references)</sup>\
Außerdem kann die Funktion `xpc_copy_description(object)` verwendet werden, um eine Zeichenfolgendarstellung des Objekts abzurufen, die beim Debuggen hilfreich sein kann.\
Diese Objekte bieten außerdem einige Methoden zum Aufrufen, etwa `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

Die `xpc_object_t`-Objekte werden durch Aufrufen einer `xpc_<objectType>_create`-Funktion erstellt, die intern `_xpc_base_create(Class, Size)` aufruft und dabei die Klasse des Objekts (eine von `XPC_TYPE_*`) sowie seine Größe angibt. Für Metadaten werden zusätzlich 40 Byte hinzugefügt, sodass die Objektdaten bei Offset 40 Byte beginnen.\
Daher ist `xpc_<objectType>_t` eine Art Unterklasse von `xpc_object_t`, das wiederum eine Unterklasse von `os_object_t*` wäre.

> [!WARNING]
> Beachten Sie, dass der Entwickler `xpc_dictionary_[get/set]_<objectType>` verwenden sollte, um den Typ und den tatsächlichen Wert eines Schlüssels abzurufen oder festzulegen.

- **`xpc_pipe`**

Ein **`xpc_pipe`** ist eine FIFO-Pipe, über die Prozesse kommunizieren können (die Kommunikation erfolgt über Mach-Nachrichten).\
Ein XPC-Server lässt sich mit `xpc_pipe_create()` oder `xpc_pipe_create_from_port()` erstellen, wobei für Letzteres ein bestimmter Mach-Port verwendet wird. Zum Empfangen von Nachrichten können anschließend `xpc_pipe_receive` und `xpc_pipe_try_receive` aufgerufen werden.

Beachten Sie, dass das **`xpc_pipe`** -Objekt ein **`xpc_object_t`** ist, dessen Struktur Informationen zu den beiden verwendeten Mach-Ports und zum Namen (falls vorhanden) enthält. Der Name wird beispielsweise in der plist des Daemons `secinitd` festgelegt: `/System/Library/LaunchDaemons/com.apple.secinitd.plist` konfiguriert die Pipe mit dem Namen `com.apple.secinitd`.

Ein Beispiel für eine **`xpc_pipe`** ist die von **`launchd`** erstellte **Bootstrap-Pipe** , über die Mach-Ports gemeinsam genutzt werden können.

- **`NSXPC*`**

Dabei handelt es sich um hochrangige Objective-C-Objekte, die XPC-Verbindungen abstrahieren.\
Außerdem lassen sich diese Objekte mit DTrace leichter debuggen als die vorherigen.

- **`GCD Queues`**

XPC verwendet GCD zum Übertragen von Nachrichten und erstellt außerdem bestimmte Dispatch-Warteschlangen wie `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance`...

## <span class="translation-source-anchor" id="xpc-services"></span>XPC-Dienste

Dies sind **Bundles mit der Erweiterung `.xpc`** , die sich im Ordner **`XPCServices`** anderer Projekte befinden. In der Datei `Info.plist` ist `CFBundlePackageType` auf **`XPC!`** gesetzt.\
Diese Datei enthält weitere Konfigurationsschlüssel, etwa `ServiceType`, dessen Wert Application, User oder System sein kann; `_SandboxProfile`, mit dem eine Sandbox definiert werden kann; und `_AllowedClients`, das die Berechtigungen oder die Identität angeben kann, die zum Kontaktieren des Dienstes erforderlich sind. Diese und weitere Optionen konfigurieren den Dienst beim Start.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>Einen Dienst starten

Die App versucht, mithilfe von `xpc_connection_create_mach_service` eine Verbindung zu einem XPC-Dienst **herzustellen** ; launchd sucht daraufhin den Daemon und startet **`xpcproxy`**. **`xpcproxy`** setzt die konfigurierten Beschränkungen durch und startet den Dienst mit den bereitgestellten Dateideskriptoren und Mach-Ports.<sup>[[3]](#references)</sup>

Um die Suche nach dem XPC-Dienst zu beschleunigen, wird ein Cache verwendet.

Die Aktionen von `xpcproxy` lassen sich mit folgendem Befehl nachverfolgen:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

Die XPC-Bibliothek verwendet `kdebug`, um Aktionen zu protokollieren, indem sie `xpc_ktrace_pid0` und `xpc_ktrace_pid1` aufruft. Die verwendeten Codes sind nicht dokumentiert und müssen daher zu `/usr/share/misc/trace.codes` hinzugefügt werden. Sie haben das Präfix `0x29`; zum Beispiel steht `0x29000004` für `XPC_serializer_pack`.\
Das Dienstprogramm `xpcproxy` verwendet das Präfix `0x22`, zum Beispiel: `0x2200001c: xpcproxy:will_do_preexec`.

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>XPC-Hilfsdienste vom Typ Application überprüfen

Ein `XPCService.ServiceType` mit dem Wert `Application` ist ein guter Ausgangspunkt, um von Frameworks bereitgestellte Hilfsdienste zu überprüfen: die Bundles auflisten, die laufenden Dienste ermitteln und die Kennung sowie die Berechtigungen des Hilfsdienstes untersuchen. Durchsuche sowohl `/System/Library/Frameworks` als auch `/System/Library/PrivateFrameworks`; der genaue Bestand ändert sich mit den macOS-Versionen.<sup>[[7]](#references)</sup>

```bash
find /System/Library/Frameworks /System/Library/PrivateFrameworks \
  -type d -name '*.xpc' -print0 2>/dev/null |
while IFS= read -r -d '' bundle; do
    plist="$bundle/Contents/Info.plist"
    [ "$(plutil -extract XPCService.ServiceType raw -o - "$plist" 2>/dev/null)" = Application ] || continue

    exe=$(plutil -extract CFBundleExecutable raw -o - "$plist" 2>/dev/null) || continue
    bin="$bundle/Contents/MacOS/$exe"
    ps -axo comm= | awk -v b="$bin" '{sub(/^[[:space:]]+/, ""); if ($0==b) found=1} END {exit !found}' || continue

    printf '\n%s\n  id: %s\n' "$bundle" \
      "$(plutil -extract CFBundleIdentifier raw -o - "$plist" 2>/dev/null)"
    codesign -d --entitlements :- "$bundle" 2>&1
done
```

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>Den Listener untersuchen und ein minimales Protokoll rekonstruieren

Finde `-[<delegate> listener:shouldAcceptNewConnection:]` im Hilfsdienst. Ein Codepfad, der `exportedInterface` und `exportedObject` setzt, die Verbindung fortsetzt und `YES`/`1` zurückgibt, ohne das Audit-Token, die Code-Anforderung oder die Berechtigung des Gegenübers zu prüfen, macht die RPC-Schnittstelle für jeden Client zugänglich, der den Dienst finden kann. Dies belegt lediglich die **Erreichbarkeit**: Für Auswirkungen ist weiterhin eine exportierte Methode erforderlich, die ohne ausreichende Autorisierung pro Client bzw. Methode eine privilegierte Operation ausführt oder nicht vertrauenswürdige Eingaben unsicher verarbeitet.<sup>[[7]](#references)</sup>

Rekonstruiere nur die Selektoren, die für Tests erforderlich sind. Die Metadaten der Objective-C-Selektoren geben die Anzahl der Argumente an; anhand der Argumentverwendungen im Decompiler lassen sich die Typen meist genauer bestimmen (beispielsweise sind die an `-[EKEvent setStartDate:]` und `setEndDate:` übergebenen Werte vom Typ `NSDate *`), während der indirekte Aufruf am Ende der Methode die Parameter des Antwort-Blocks offenbart. Für `NSXPCInterface` genügt ein unvollständiges lokales Protokoll; das vollständige private Protokoll muss nicht rekonstruiert werden.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>Mit der rekonstruierten Schnittstelle verbinden

Lade bei einem XPC-Anwendungsdienst zunächst alle Frameworks, die benötigte private Klassen definieren, erstelle die Verbindung mit `initWithServiceName:`, weise ihr die rekonstruierte Remote-Schnittstelle zu und richte Handler für Fehler, Unterbrechungen und Ungültigmachung ein, bevor du sie fortsetzt. Halte die Runloop für asynchrone Antworten aktiv. Führe den Client beim Testen einer Sandbox-Grenze erneut innerhalb einer Sandbox-Anwendung aus – ein erfolgreicher eigenständiger Client ist kein Beleg für einen Sandbox-Ausbruch.<sup>[[7]](#references)</sup>

<details>
<summary>Minimaler Objective-C-Client</summary>

```objectivec
@protocol RecoveredProtocol
- (void)createEventIntentWithStartDate:(NSDate *)start
                               endDate:(NSDate *)end
                             withReply:(void (^)(id object, id error))reply;
@end

[[NSBundle bundleWithPath:@"/System/Library/PrivateFrameworks/AppPredictionFoundation.framework"] load];
NSXPCConnection *c = [[NSXPCConnection alloc]
    initWithServiceName:@"com.apple.proactive.AppPredictionIntentsHelperService"];
c.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
c.interruptionHandler = ^{ NSLog(@"interrupted"); };
c.invalidationHandler = ^{ NSLog(@"invalidated"); };
[c resume];
id proxy = [c remoteObjectProxyWithErrorHandler:^(NSError *e) { NSLog(@"%@", e); }];
[proxy createEventIntentWithStartDate:[NSDate date]
                              endDate:[NSDate dateWithTimeIntervalSinceNow:3600]
                            withReply:^(id obj, id err) { NSLog(@"%@ %@", obj, err); }];
[[NSRunLoop currentRunLoop] run];
```

Kompilieren mit `clang -fblocks -framework Foundation -o xpc_client xpc_client.m`.<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>Fehler bei der sicheren Codierung als Typorakel verwenden

Ein Fehler in `NSCocoaErrorDomain`, etwa mit dem Code `4101`, kann die nützliche Serialisierungsausnahme verbergen. Durchsuche das vereinheitlichte macOS-Protokoll bzw. die Konsole nach dem Dienstnamen: Die Ausnahme nennt sowohl die unerwartete Klasse als auch die für dieses Selektorargument zulässigen Klassen. Erweitere bei einer Antwort die Allowlist der **Clientseite** -Schnittstelle mit `setClasses:forSelector:argumentIndex:ofReply:`; bei `ofReply:YES` bedeutet Index `0` den ersten Parameter des Antwortblocks und nicht den ersten Methodenparameter.<sup>[[7]](#references)</sup>

Konfiguriere die Schnittstelle, bevor du sie der Verbindung zuweist und `[c resume]` aufrufst:<sup>[[7]](#references)</sup>

```objectivec
NSXPCInterface *iface = [NSXPCInterface interfaceWithProtocol:@protocol(RecoveredProtocol)];
NSMutableSet *classes = [NSMutableSet setWithArray:@[
    NSDate.class, NSString.class, NSNumber.class,
    NSDictionary.class, NSArray.class, NSData.class
]];
Class intentClass = NSClassFromString(@"INIntent");
if (intentClass) [classes addObject:intentClass];
[iface setClasses:classes
      forSelector:@selector(createEventIntentWithStartDate:endDate:withReply:)
    argumentIndex:0
          ofReply:YES];
c.remoteObjectInterface = iface;
```

Auch der umgekehrte Fall ist nützlich: Wenn der Server eine Foundation-Eingabe zurückweist und eine einzelne zulässige private Klasse protokolliert, verrät das Protokoll den erwarteten Wire-Typ und sein Framework. Lade dieses Framework, prüfe die Methoden/Eigenschaften der Klasse, um generische `id`-Typen genauer zu bestimmen, und erstelle das private Objekt dynamisch. Die Argumente von `NSInvocation` beginnen bei Index `2`, da die Indizes `0` und `1` die verborgenen Argumente `self` und `_cmd` sind.<sup>[[7]](#references)</sup>

<details>
<summary>Ein privates Argument mit NSInvocation erstellen</summary>

```objectivec
Class cls = NSClassFromString(@"LNStaticDeferredLocalizedString");
id allocated = [cls alloc];
SEL initializer = NSSelectorFromString(@"initWithKey:table:bundleURL:");
NSMethodSignature *signature = [allocated methodSignatureForSelector:initializer];
NSInvocation *invocation = [NSInvocation invocationWithMethodSignature:signature];
[invocation setTarget:allocated];
[invocation setSelector:initializer];

NSString *key = @"KEY";
NSString *table = @"Localizable";
NSURL *bundleURL = NSBundle.mainBundle.bundleURL;
[invocation setArgument:&key atIndex:2];
[invocation setArgument:&table atIndex:3];
[invocation setArgument:&bundleURL atIndex:4];
[invocation invoke];

__unsafe_unretained id privateObject = nil;
[invocation getReturnValue:&privateObject];
```

</details>

Den zugehörigen Workflow für launchd-registrierte, systemweite Mach-Dienste findest du hier:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>XPC-Ereignismeldungen

Anwendungen können verschiedene Ereignis**nachrichten** **abonnieren** , sodass sie bei solchen Ereignissen **bei Bedarf gestartet** werden können. Die **Einrichtung** dieser Dienste erfolgt in l**aunchd-Plist-Dateien**, die sich in **denselben Verzeichnissen wie die vorherigen** befinden und einen zusätzlichen Schlüssel **`LaunchEvent`** enthalten.

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Prüfung des XPC-Verbindungsprozesses

Wenn ein Prozess versucht, über eine XPC-Verbindung eine Methode aufzurufen, sollte der **XPC-Dienst überprüfen, ob der Prozess eine Verbindung herstellen darf**. Hier sind gängige Überprüfungsmethoden und ihre Fallstricke:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>XPC-Autorisierung

Apple ermöglicht Apps außerdem, **Berechtigungsrechte und deren Erteilung an Aufrufer zu konfigurieren**, sodass ein Prozess mit den erforderlichen Rechten **eine vom XPC-Dienst bereitgestellte Methode aufrufen darf** :


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## XPC-Sniffer

Zum Mitschneiden von XPC-Nachrichten kannst du **xpcspy** verwenden, das **Frida** nutzt.<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

Ein weiteres mögliches Tool ist **XPoCe2**.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>C-Codebeispiel für XPC-Kommunikation

{{#tabs}}
{{#tab name="xpc_server.c"}}

```c
// gcc xpc_server.c -o xpc_server

#include <xpc/xpc.h>

static void handle_event(xpc_object_t event) {
    if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
        // Print received message
        const char* received_message = xpc_dictionary_get_string(event, "message");
        printf("Received message: %s\n", received_message);

        // Create a response dictionary
        xpc_object_t response = xpc_dictionary_create(NULL, NULL, 0);
        xpc_dictionary_set_string(response, "received", "received");

        // Send response
        xpc_connection_t remote = xpc_dictionary_get_remote_connection(event);
        xpc_connection_send_message(remote, response);

        // Clean up
        xpc_release(response);
    }
}

static void handle_connection(xpc_connection_t connection) {
    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        handle_event(event);
    });
    xpc_connection_resume(connection);
}

int main(int argc, const char *argv[]) {
    xpc_connection_t service = xpc_connection_create_mach_service("xyz.hacktricks.service",
                                                                   dispatch_get_main_queue(),
                                                                   XPC_CONNECTION_MACH_SERVICE_LISTENER);
    if (!service) {
        fprintf(stderr, "Failed to create service.\n");
        exit(EXIT_FAILURE);
    }

    xpc_connection_set_event_handler(service, ^(xpc_object_t event) {
        xpc_type_t type = xpc_get_type(event);
        if (type == XPC_TYPE_CONNECTION) {
            handle_connection(event);
        }
    });

    xpc_connection_resume(service);
    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xpc_client.c"}}

```c
// gcc xpc_client.c -o xpc_client

#include <xpc/xpc.h>

int main(int argc, const char *argv[]) {
    xpc_connection_t connection = xpc_connection_create_mach_service("xyz.hacktricks.service", NULL, XPC_CONNECTION_MACH_SERVICE_PRIVILEGED);

    xpc_connection_set_event_handler(connection, ^(xpc_object_t event) {
        if (xpc_get_type(event) == XPC_TYPE_DICTIONARY) {
            // Print received message
            const char* received_message = xpc_dictionary_get_string(event, "received");
            printf("Received message: %s\n", received_message);
        }
    });

    xpc_connection_resume(connection);

    xpc_object_t message = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_string(message, "message", "Hello, Server!");

    xpc_connection_send_message(connection, message);

    dispatch_main();

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.service.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.service</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.service</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc xpc_server.c -o xpc_server
gcc xpc_client.c -o xpc_client

# Save the server in its configured location
cp xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.service.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.service.plist

# Call client
./xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.service.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.service.plist /tmp/xpc_server
```

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>Objective-C-Codebeispiel für XPC-Kommunikation

{{#tabs}}
{{#tab name="oc_xpc_server.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

@interface MyXPCObject : NSObject <MyXPCProtocol>
@end


@implementation MyXPCObject
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply {
    NSLog(@"Received message: %@", some_string);
    NSString *response = @"Received";
    reply(response);
}
@end

@interface MyDelegate : NSObject <NSXPCListenerDelegate>
@end


@implementation MyDelegate

- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    newConnection.exportedInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];

    MyXPCObject *my_object = [MyXPCObject new];

    newConnection.exportedObject = my_object;

    [newConnection resume];
    return YES;
}
@end

int main(void) {

    NSXPCListener *listener = [[NSXPCListener alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc"];

    id <NSXPCListenerDelegate> delegate = [MyDelegate new];
    listener.delegate = delegate;
    [listener resume];

    sleep(10); // Fake something is done and then it ends
}
```

{{#endtab}}

{{#tab name="oc_xpc_client.m"}}

```objectivec
// gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client
#include <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

int main(void) {
    NSXPCConnection *connection = [[NSXPCConnection alloc] initWithMachServiceName:@"xyz.hacktricks.svcoc" options:NSXPCConnectionPrivileged];
    connection.remoteObjectInterface = [NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)];
    [connection resume];

    [[connection remoteObjectProxy] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
        NSLog(@"Received response: %@", response);
    }];

    [[NSRunLoop currentRunLoop] run];

    return 0;
}
```

{{#endtab}}

{{#tab name="xyz.hacktricks.svcoc.plist"}}

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd"> <plist version="1.0">
<dict>
<key>Label</key>
<string>xyz.hacktricks.svcoc</string>
<key>MachServices</key>
    <dict>
        <key>xyz.hacktricks.svcoc</key>
        <true/>
    </dict>
<key>Program</key>
    <string>/tmp/oc_xpc_server</string>
    <key>ProgramArguments</key>
    <array>
        <string>/tmp/oc_xpc_server</string>
    </array>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

```bash
# Compile the server & client
gcc -framework Foundation oc_xpc_server.m -o oc_xpc_server
gcc -framework Foundation oc_xpc_client.m -o oc_xpc_client

# Save server on it's location
cp oc_xpc_server /tmp

# Load daemon
sudo cp xyz.hacktricks.svcoc.plist /Library/LaunchDaemons
sudo launchctl load /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist

# Call client
./oc_xpc_client

# Clean
sudo launchctl unload /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist
sudo rm /Library/LaunchDaemons/xyz.hacktricks.svcoc.plist /tmp/oc_xpc_server
```

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Client innerhalb einer Dylib

```objectivec
// gcc -dynamiclib -framework Foundation oc_xpc_client.m -o oc_xpc_client.dylib
// gcc injection example:
// DYLD_INSERT_LIBRARIES=oc_xpc_client.dylib /path/to/vuln/bin

#import <Foundation/Foundation.h>

@protocol MyXPCProtocol
- (void)sayHello:(NSString *)some_string withReply:(void (^)(NSString *))reply;
@end

__attribute__((constructor))
static void customConstructor(int argc, const char **argv)
{
        NSString*  _serviceName = @"xyz.hacktricks.svcoc";

        NSXPCConnection* _agentConnection = [[NSXPCConnection alloc] initWithMachServiceName:_serviceName options:4096];

        [_agentConnection setRemoteObjectInterface:[NSXPCInterface interfaceWithProtocol:@protocol(MyXPCProtocol)]];

        [_agentConnection resume];

        [[_agentConnection remoteObjectProxyWithErrorHandler:^(NSError* error) {
            (void)error;
            NSLog(@"Connection Failure");
        }] sayHello:@"Hello, Server!" withReply:^(NSString *response) {
            NSLog(@"Received response: %@", response);
    }    ];
        NSLog(@"Done!");

    return;
}
```

## Remote-XPC

Die von `RemoteXPC.framework` (aus `libxpc`) bereitgestellte Funktionalität ermöglicht XPC-Kommunikation zwischen verschiedenen Hosts.\
Dienste, die Remote XPC unterstützen, haben den Schlüssel `UsesRemoteXPC` in ihrer Plist-Datei, wie es bei `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist` der Fall ist. Obwohl der Dienst bei `launchd` registriert ist, stellen `UserEventAgent` und seine Plugins `com.apple.remoted.plugin` und `com.apple.remoteservicediscovery.events.plugin` die Funktionalität bereit.

Darüber hinaus bezieht `RemoteServiceDiscovery.framework` Informationen von `com.apple.remoted.plugin` und stellt Funktionen wie `get_device`, `get_unique_device` und `connect` bereit.

Sobald `connect` den Socket-Dateideskriptor des Dienstes zurückgegeben hat, lässt sich die Klasse `remote_xpc_connection_*` verwenden.

Mit der CLI `/usr/libexec/remotectl` und Befehlen wie den folgenden lassen sich Informationen über entfernte Dienste abrufen:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

Die Kommunikation zwischen bridgeOS und dem Host erfolgt über eine dedizierte IPv6-Schnittstelle. `MultiverseSupport.framework` richtet Sockets ein, deren Dateideskriptoren für die Kommunikation verwendet werden.\
Diese Kommunikation lässt sich mit `netstat`, `nettop` oder der Open-Source-Alternative `netbottom` finden.

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple-Entwickler – XPC](https://developer.apple.com/documentation/xpc)
- [2] [Apple Developer Archive — XPC-Dienste erstellen](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple Developer — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple Developer — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society – macOS-XPC-Helfer angreifen: Reverse Engineering von Protokollen](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
