# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Informazioni di base

XPC è un framework per la **comunicazione tra processi** su macOS e iOS. Fornisce meccanismi per effettuare **chiamate asincrone sicure tra processi**. XPC supporta le **applicazioni con privilegi separati**, in cui ogni **componente** viene eseguito con **solo i permessi necessari**, limitando così i potenziali danni causati dalla compromissione di un processo.<sup>[[1]](#references)</sup>

XPC utilizza una forma di comunicazione tra processi (IPC), ovvero un insieme di metodi che consentono a programmi diversi in esecuzione sullo stesso sistema di scambiarsi dati.

I principali vantaggi di XPC sono:

1. **Sicurezza**: suddividendo il lavoro tra processi diversi, a ciascun processo possono essere concessi solo i permessi necessari. Ciò significa che, anche se un processo viene compromesso, la sua capacità di causare danni è limitata.
2. **Stabilità**: XPC contribuisce a isolare gli arresti anomali nel componente in cui si verificano. Se un processo si arresta in modo anomalo, può essere riavviato senza ripercussioni sul resto del sistema.
3. **Prestazioni**: XPC consente di gestire facilmente la concorrenza, poiché attività diverse possono essere eseguite contemporaneamente in processi separati.

Il principale **svantaggio** è che **suddividere un'applicazione in più processi** e farli comunicare tramite XPC comporta un sovraccarico. Nei sistemi moderni questo sovraccarico è in genere ridotto rispetto ai vantaggi in termini di sicurezza e stabilità.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>Servizi XPC specifici delle applicazioni

I componenti XPC di un'applicazione si trovano **all'interno dell'applicazione stessa**. Ad esempio, in Safari si trovano in **`/Applications/Safari.app/Contents/XPCServices`**. Hanno l'estensione **`.xpc`** (come **`com.apple.Safari.SandboxBroker.xpc`**) e sono **anch'essi bundle**, che contengono il binario principale e un file `Info.plist`. Ad esempio: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` e `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`.<sup>[[2]](#references)</sup>

Un **componente XPC può avere diritti e privilegi diversi** rispetto agli altri componenti XPC o al binario principale dell'applicazione. Un'eccezione è costituita da un servizio XPC configurato con **`JoinExistingSession`** impostato su `true` nel suo file **Info.plist** . In questo caso, il servizio XPC entra nella **stessa sessione di sicurezza dell'applicazione** che lo ha chiamato.<sup>[[4]](#references)</sup>

I servizi XPC vengono **avviati** da **launchd** quando necessario e possono essere **arrestati** una volta **completate** le loro attività, per liberare risorse di sistema. I **componenti XPC specifici di un'applicazione possono essere utilizzati solo dall'applicazione che li contiene**, riducendo così l'esposizione a potenziali vulnerabilità.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>Servizi XPC a livello di sistema

A differenza dei servizi specifici delle applicazioni, i servizi XPC a livello di sistema non sono limitati all'applicazione che li contiene. A seconda del dominio di launchd e dei controlli di autorizzazione del servizio, possono essere raggiungibili da client appartenenti a più utenti. Questi servizi Mach gestiti da launchd devono essere **definiti in file plist** collocati in directory come **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`**, oppure **`/Library/LaunchAgents`**.<sup>[[2]](#references)[[3]](#references)</sup>

Questi file plist contengono una chiave **`MachServices`** che include il nome del servizio e una chiave **`Program`** che contiene il percorso del binario:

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

I servizi in **`LaunchDaemons`** vengono comunemente eseguiti come root. Pertanto, se un processo senza privilegi riesce a raggiungere un metodo vulnerabile esposto da uno di questi servizi, potrebbe essere in grado di aumentare i propri privilegi.

## <span class="translation-source-anchor" id="xpc-objects"></span>Oggetti XPC

- **`xpc_object_t`**

I payload delle richieste e delle risposte XPC sono comunemente oggetti dizionario, che semplificano la serializzazione e la deserializzazione. Anche `libxpc.dylib` dichiara i tipi di dati necessari per verificare che i dati ricevuti siano del tipo previsto. Nell'API C ogni oggetto è un `xpc_object_t` (e il suo tipo può essere verificato usando `xpc_get_type(object)`).<sup>[[2]](#references)</sup>\
Inoltre, la funzione `xpc_copy_description(object)` può essere usata per ottenere una rappresentazione dell'oggetto sotto forma di stringa, utile per il debugging.\
Questi oggetti hanno anche alcuni metodi da chiamare, come `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

Gli oggetti `xpc_object_t` vengono creati chiamando una funzione `xpc_<objectType>_create`, che internamente chiama `_xpc_base_create(Class, Size)`, indicando la classe dell'oggetto (una tra `XPC_TYPE_*`) e la dimensione. Vengono aggiunti altri 40 byte per i metadati, quindi i dati dell'oggetto iniziano all'offset di 40 byte.\
Pertanto, `xpc_<objectType>_t` è una sorta di sottoclasse di `xpc_object_t`, che a sua volta sarebbe una sottoclasse di `os_object_t*`.

> [!WARNING]
> Si noti che spetta allo sviluppatore usare `xpc_dictionary_[get/set]_<objectType>` per ottenere o impostare il tipo e il valore effettivo di una chiave.

- **`xpc_pipe`**

Un **`xpc_pipe`** è una pipe FIFO che i processi possono usare per comunicare (la comunicazione avviene tramite messaggi Mach).\
È possibile creare un server XPC chiamando `xpc_pipe_create()` oppure `xpc_pipe_create_from_port()` per crearlo usando una porta Mach specifica. Quindi, per ricevere messaggi, è possibile chiamare `xpc_pipe_receive` e `xpc_pipe_try_receive`.

Si noti che l'oggetto **`xpc_pipe`** è un **`xpc_object_t`** con informazioni nella sua struct sulle due porte Mach usate e sul nome (se presente). Il nome, ad esempio, il daemon `secinitd` nel suo plist `/System/Library/LaunchDaemons/com.apple.secinitd.plist` configura la pipe denominata `com.apple.secinitd`.

Un esempio di **`xpc_pipe`** è la **pipe bootstrap** creata da **`launchd`**, che consente di condividere le porte Mach.

- **`NSXPC*`**

Si tratta di oggetti Objective-C di alto livello che astraggono le connessioni XPC.\
Inoltre, è più facile eseguire il debugging di questi oggetti con DTrace rispetto ai precedenti.

- **`GCD Queues`**

XPC usa GCD per passare i messaggi; inoltre, genera determinate code di dispatch, come `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance`...

## <span class="translation-source-anchor" id="xpc-services"></span>Servizi XPC

Si tratta di **bundle con estensione `.xpc`** collocati all'interno della cartella **`XPCServices`** di altri progetti e, nel file `Info.plist`, hanno `CFBundlePackageType` impostato su **`XPC!`**.\
Questo file contiene altre chiavi di configurazione, come `ServiceType`, che può essere Application, User o System; `_SandboxProfile`, che può definire una sandbox; e `_AllowedClients`, che può indicare i diritti o l’identità richiesti per contattare il servizio. Queste e altre opzioni configurano il servizio al momento dell’avvio.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>Avvio di un servizio

L’app tenta di **connettersi** a un servizio XPC usando `xpc_connection_create_mach_service`; launchd individua quindi il demone e avvia **`xpcproxy`**. **`xpcproxy`** applica le restrizioni configurate e avvia il servizio con i descrittori di file e le porte Mach forniti.<sup>[[3]](#references)</sup>

Per velocizzare la ricerca del servizio XPC, viene usata una cache.

È possibile tracciare le azioni di `xpcproxy` usando:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

La libreria XPC usa `kdebug` per registrare le azioni chiamando `xpc_ktrace_pid0` e `xpc_ktrace_pid1`. I codici utilizzati non sono documentati, quindi devono essere aggiunti a `/usr/share/misc/trace.codes`. Hanno il prefisso `0x29`; ad esempio, `0x29000004` è `XPC_serializer_pack`.\
L’utility `xpcproxy` usa il prefisso `0x22`, ad esempio: `0x2200001c: xpcproxy:will_do_preexec`.

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Verifica degli helper XPC di tipo Application

Un `XPCService.ServiceType` di tipo `Application` è un utile punto di partenza per verificare gli helper forniti dai framework: enumerare i bundle, individuare i servizi in esecuzione e controllare l’identificatore e i diritti dell’helper. Cerca sia in `/System/Library/Frameworks` sia in `/System/Library/PrivateFrameworks`; l’inventario esatto cambia da una versione di macOS all’altra.<sup>[[7]](#references)</sup>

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

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>Esamina il listener e ricostruisci un protocollo minimo

Individua `-[<delegate> listener:shouldAcceptNewConnection:]` nell’helper. Un percorso che imposta `exportedInterface` e `exportedObject`, riprende la connessione e restituisce `YES`/`1` senza verificare il token di audit, il requisito di firma del codice o i diritti del peer espone l’interfaccia RPC a qualsiasi client in grado di risolvere il servizio. Questo dimostra solo la **raggiungibilità**: per determinare l’impatto serve comunque un metodo esposto che esegua un’operazione privilegiata senza un’autorizzazione adeguata per client e metodo, oppure che elabori in modo non sicuro input controllati da un utente malintenzionato.<sup>[[7]](#references)</sup>

Ricostruisci solo i selettori necessari per i test. I metadati dei selettori Objective-C rivelano il numero di argomenti; l’uso degli argomenti nel decompilatore consente di solito di precisarne i tipi (ad esempio, i valori passati a `-[EKEvent setStartDate:]` e `setEndDate:` sono `NSDate *`), mentre l’invocazione indiretta alla fine del metodo rivela i parametri del blocco di risposta. Per `NSXPCInterface` è sufficiente un protocollo locale parziale; non è necessario ricostruire l’intero protocollo privato.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>Connettiti con l’interfaccia ricostruita

Per un servizio XPC di un’applicazione, carica i framework che definiscono le classi private necessarie, crea la connessione con `initWithServiceName:`, assegna l’interfaccia remota ricostruita, installa i gestori di errori, interruzioni e invalidazioni e solo allora riprendila. Mantieni attivo il run loop per le risposte asincrone. Per verificare un confine della sandbox, esegui di nuovo il client all’interno di un’applicazione sandbox: il successo di un client autonomo non dimostra che sia stata superata la sandbox.<sup>[[7]](#references)</sup>

<details>
<summary>Client Objective-C minimale</summary>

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

Compila con `clang -fblocks -framework Foundation -o xpc_client xpc_client.m`.<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>Usa gli errori di codifica sicura come oracoli di tipo

Un errore `NSCocoaErrorDomain`, come il codice `4101`, potrebbe nascondere l'eccezione di serializzazione utile. Cerca nel log unificato di macOS/Console il nome del servizio: l'eccezione identifica sia la classe imprevista sia le classi consentite per quell'argomento del selettore. Per una risposta, estendi l'elenco di classi consentite dell'interfaccia **lato client** con `setClasses:forSelector:argumentIndex:ofReply:`; con `ofReply:YES`, l'indice `0` indica il primo parametro del blocco di risposta, non il primo parametro del metodo.<sup>[[7]](#references)</sup>

Configura l'interfaccia prima di assegnarla alla connessione e chiamare `[c resume]`:<sup>[[7]](#references)</sup>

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

È utile anche il caso inverso: se il server rifiuta un input Foundation e registra una sola classe privata consentita, il log rivela il tipo previsto sul wire e il relativo framework. Carica quel framework, esamina i metodi/le proprietà della classe per specificare meglio i tipi generici `id` e crea dinamicamente l'oggetto privato. Gli argomenti di `NSInvocation` iniziano dall'indice `2`, perché gli indici `0` e `1` corrispondono agli argomenti nascosti `self` e `_cmd`.<sup>[[7]](#references)</sup>

<details>
<summary>Crea un argomento privato con NSInvocation</summary>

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

Per il flusso di lavoro correlato ai servizi Mach registrati in launchd e a livello di sistema, vedi:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>Messaggi di eventi XPC

Le applicazioni possono **iscriversi** a diversi **messaggi** di evento, consentendo loro di essere **avviate su richiesta** quando si verificano tali eventi. La **configurazione** di questi servizi avviene nei **file plist di launchd**, situati nelle **stesse directory dei precedenti** e contenenti una chiave aggiuntiva **`LaunchEvent`** .

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Controllo del processo di connessione XPC

Quando un processo tenta di chiamare un metodo tramite una connessione XPC, il **servizio XPC dovrebbe verificare se quel processo è autorizzato a connettersi**. Ecco alcuni metodi di verifica comuni e le relative insidie:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>Autorizzazione XPC

Apple consente inoltre alle app di **configurare i diritti di autorizzazione e le modalità con cui i chiamanti li ottengono**, così che un processo con i diritti richiesti sia **autorizzato a chiamare un metodo** esposto dal servizio XPC:


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>Sniffer XPC

Per intercettare i messaggi XPC, puoi usare **xpcspy**, che usa **Frida**.<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

Un altro strumento possibile è **XPoCe2**.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>Esempio di codice C per la comunicazione XPC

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

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>Esempio di codice Objective-C per la comunicazione XPC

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

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Client all'interno di una dylib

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

## <span class="translation-source-anchor" id="remote-xpc"></span>XPC remoto

Le funzionalità fornite da `RemoteXPC.framework` (da `libxpc`) consentono la comunicazione XPC tra host diversi.\
I servizi che supportano XPC remoto hanno la chiave `UsesRemoteXPC` nel proprio plist, come nel caso di `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist`. Sebbene il servizio sia registrato con `launchd`, le funzionalità sono fornite da `UserEventAgent` e dai suoi plugin `com.apple.remoted.plugin` e `com.apple.remoteservicediscovery.events.plugin`.

Inoltre, `RemoteServiceDiscovery.framework` ottiene informazioni da `com.apple.remoted.plugin`, esponendo funzioni come `get_device`, `get_unique_device` e `connect`.

Una volta che `connect` ha restituito il descrittore di file del socket del servizio, è possibile usare la classe `remote_xpc_connection_*`.

È possibile ottenere informazioni sui servizi remoti con la CLI `/usr/libexec/remotectl`, usando comandi come:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

La comunicazione tra bridgeOS e l’host avviene tramite un’interfaccia IPv6 dedicata. `MultiverseSupport.framework` crea socket i cui descrittori di file vengono usati per la comunicazione.\
È possibile individuare queste comunicazioni usando `netstat`, `nettop` o l’alternativa open source `netbottom`.

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Apple Developer — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Archivio Apple Developer — Creazione di servizi XPC](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple Developer — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple Developer — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society - Attacco agli helper XPC di macOS: reverse engineering del protocollo](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
