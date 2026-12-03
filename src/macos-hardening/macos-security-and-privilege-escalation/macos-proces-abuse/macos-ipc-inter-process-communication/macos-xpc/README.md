# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Basiese inligting

XPC is ’n raamwerk vir **kommunikasie tussen prosesse** op macOS en iOS. Dit bied meganismes vir **veilige, asinchrone oproepe tussen prosesse**. XPC ondersteun **toepassings met geskeide voorregte**, waar elke **komponent** met **slegs die toestemmings wat dit nodig het** werk en sodoende die moontlike skade van ’n gekompromitteerde proses beperk.<sup>[[1]](#references)</sup>

XPC gebruik ’n vorm van interproseskommunikasie (IPC), ’n stel metodes waarmee verskillende programme wat op dieselfde stelsel loop data heen en weer kan stuur.

Die belangrikste voordele van XPC sluit in:

1. **Sekuriteit**: Deur werk in verskillende prosesse te verdeel, kan elke proses slegs die toestemmings kry wat dit nodig het. Dit beteken dat selfs as ’n proses gekompromitteer word, sy vermoë om skade aan te rig beperk is.
2. **Stabiliteit**: XPC help om omvalle te beperk tot die komponent waarin hulle voorkom. As ’n proses omval, kan dit herbegin word sonder om die res van die stelsel te beïnvloed.
3. **Werkverrigting**: XPC maak gelyktydige verwerking maklik, aangesien verskillende take tegelyk in verskillende prosesse uitgevoer kan word.

Die grootste **nadeel** is dat **die verdeling van ’n toepassing in verskeie prosesse** en die kommunikasie tussen hulle deur XPC ekstra oorhoofse las meebring. Op moderne stelsels is hierdie las gewoonlik klein in vergelyking met die voordele vir sekuriteit en stabiliteit.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>Toepassingspesifieke XPC-dienste

Die XPC-komponente van ’n toepassing is **binne die toepassing self**. Byvoorbeeld, in Safari kan jy hulle vind in **`/Applications/Safari.app/Contents/XPCServices`**. Hulle het die uitbreiding **`.xpc`** (soos **`com.apple.Safari.SandboxBroker.xpc`**) en is **ook bondels**, met die hoofbinêre lêer en ’n `Info.plist` daarin. Byvoorbeeld: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` en `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`.<sup>[[2]](#references)</sup>

’n **XPC-komponent kan ander toestemmings en voorregte hê** as ander XPC-komponente of die hoofbinêre lêer van die toepassing. Een uitsondering is ’n XPC-diens wat met **`JoinExistingSession`** ingestel is op `true` in sy **Info.plist** -lêer. In dié geval sluit die XPC-diens aan by **dieselfde sekuriteitsessie as die toepassing** wat dit aangeroep het.<sup>[[4]](#references)</sup>

XPC-dienste word deur **launchd** **begin** wanneer dit nodig is en kan **afgeskakel** word sodra hul take **voltooi** is om stelselhulpbronne vry te stel. **Toepassingspesifieke XPC-komponente kan slegs deur die toepassing wat hulle bevat, gebruik word**, en sodoende die blootstelling aan moontlike kwesbaarhede verminder.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>Stelselwye XPC-dienste

Anders as toepassingspesifieke dienste, is stelselwye XPC-dienste nie beperk tot die toepassing waarin hulle vervat is nie. Afhangend van die launchd-domein en die diens se eie magtigingskontroles kan kliënte van verskeie gebruikers moontlik toegang daartoe kry. Hierdie launchd-bestuurde Mach-dienste moet in plist-lêers **gedefinieer word** wat in gidse soos **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`**, of **`/Library/LaunchAgents`**.<sup>[[2]](#references)[[3]](#references)</sup>

Hierdie plist-lêers het ’n **`MachServices`** -sleutel wat die diensnaam bevat en ’n **`Program`** -sleutel wat die pad na die binêre lêer bevat:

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

Dienste in **`LaunchDaemons`** loop gewoonlik as root. As ’n onbevoorregte proses dus ’n kwesbare metode kan bereik wat deur een van hierdie dienste blootgestel word, kan dit moontlik voorregte eskaleer.

## <span class="translation-source-anchor" id="xpc-objects"></span>XPC-objekte

- **`xpc_object_t`**

XPC-versoek- en antwoordlading is gewoonlik woordeboekobjekte, wat serialisering en deserialisering vereenvoudig. `libxpc.dylib` verklaar ook die datatipes wat nodig is om te verifieer dat ontvangde data die verwagte tipe het. In die C-API is elke objek ’n `xpc_object_t` (en die tipe daarvan kan nagegaan word met `xpc_get_type(object)`).<sup>[[2]](#references)</sup>\
Boonop kan die funksie `xpc_copy_description(object)` gebruik word om ’n stringvoorstelling van die objek te verkry, wat nuttig kan wees vir ontfouting.\
Hierdie objekte het ook sekere metodes wat aangeroep kan word, soos `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

Die `xpc_object_t`-objekte word geskep deur ’n `xpc_<objectType>_create`-funksie aan te roep, wat intern `_xpc_base_create(Class, Size)` aanroep en die objek se klas (een van `XPC_TYPE_*`) en grootte aandui. ’n Bykomende 40 grepe word vir metadata bygevoeg, dus begin die objekdata by ’n verskuiwing van 40 grepe.\
Die `xpc_<objectType>_t` is dus soort van ’n subklas van die `xpc_object_t`, wat self ’n subklas van `os_object_t*` sou wees.

> [!WARNING]
> Let daarop dat die ontwikkelaar `xpc_dictionary_[get/set]_<objectType>` moet gebruik om die tipe en werklike waarde van ’n sleutel te verkry of in te stel.

- **`xpc_pipe`**

’n **`xpc_pipe`** is ’n FIFO-pyp wat prosesse kan gebruik om te kommunikeer (die kommunikasie geskied met Mach-boodskappe).\
Dit is moontlik om ’n XPC-bediener te skep deur `xpc_pipe_create()` aan te roep, of `xpc_pipe_create_from_port()` om dit met ’n spesifieke Mach-poort te skep. Om boodskappe te ontvang, kan `xpc_pipe_receive` en `xpc_pipe_try_receive` aangeroep word.

Let daarop dat die **`xpc_pipe`** -objek ’n **`xpc_object_t`** is, met inligting in sy struktuur oor die twee Mach-poorte wat gebruik word en die naam (indien enige). Die naam word byvoorbeeld deur die daemon `secinitd` in sy plist `/System/Library/LaunchDaemons/com.apple.secinitd.plist` ingestel; dit konfigureer die pyp genaamd `com.apple.secinitd`.

’n Voorbeeld van ’n **`xpc_pipe`** is die **bootstrap-pyp** wat deur **`launchd`** geskep word en dit moontlik maak om Mach-poorte te deel.

- **`NSXPC*`**

Dit is hoëvlak-Objective-C-objekte wat XPC-verbindings abstraheer.\
Boonop is dit makliker om hierdie objekte met DTrace te ontfout as die vorige objekte.

- **`GCD Queues`**

XPC gebruik GCD om boodskappe deur te stuur; daarbenewens skep dit sekere dispatch-toue soos `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance`...

## <span class="translation-source-anchor" id="xpc-services"></span>XPC-dienste

Dit is **bundels met die `.xpc`** -uitbreiding, wat binne die **`XPCServices`** -lêergids van ander projekte geleë is; in die `Info.plist` het hulle `CFBundlePackageType` op **`XPC!`** gestel.\
Hierdie lêer bevat ander konfigurasiesleutels, soos `ServiceType`, wat Application, User of System kan wees; `_SandboxProfile`, wat ’n sandbox kan definieer; en `_AllowedClients`, wat die regte of identiteit kan aandui wat nodig is om die diens te kontak. Hierdie en ander opsies konfigureer die diens wanneer dit begin word.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>’n Diens begin

Die app probeer met `xpc_connection_create_mach_service` aan ’n XPC-diens **koppel** ; launchd soek dan die daemon op en begin **`xpcproxy`**. **`xpcproxy`** dwing die gekonfigureerde beperkings af en begin die diens met die verskafte lêerbeskrywers en Mach-poorte.<sup>[[3]](#references)</sup>

Om die soektog na die XPC-diens te bespoedig, word ’n kas gebruik.

Dit is moontlik om die handelinge van `xpcproxy` na te spoor met:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

Die XPC-biblioteek gebruik `kdebug` om handelinge aan te teken deur `xpc_ktrace_pid0` en `xpc_ktrace_pid1` aan te roep. Die kodes wat dit gebruik, is nie gedokumenteer nie, en moet dus by `/usr/share/misc/trace.codes` gevoeg word. Hulle het die voorvoegsel `0x29`; byvoorbeeld, `0x29000004` is `XPC_serializer_pack`.\
Die hulpprogram `xpcproxy` gebruik die voorvoegsel `0x22`, byvoorbeeld: `0x2200001c: xpcproxy:will_do_preexec`.

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Ouditering van XPC-hulpprogramme van die Application-tipe

’n `XPCService.ServiceType` van `Application` is ’n nuttige beginpunt wanneer raamwerkverskafte hulpprogramme geoudit word: tel die bondels op, behou die lopende dienste en ondersoek die hulpprogram se identifiseerder en regte. Soek in beide `/System/Library/Frameworks` en `/System/Library/PrivateFrameworks`; die presiese inventaris verander tussen macOS-vrystellings.<sup>[[7]](#references)</sup>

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

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>Triageer die luisteraar en herwin ’n minimale protokol

Soek `-[<delegate> listener:shouldAcceptNewConnection:]` in die hulpprogram. ’n Pad wat `exportedInterface` en `exportedObject` instel, die verbinding hervat en `YES`/`1` teruggee sonder om die eweknie se oudittoken, kodevereiste of regte na te gaan, stel die RPC-koppelvlak bloot aan enige kliënt wat die diens kan opspoor. Dit bewys slegs **bereikbaarheid**: vir impak moet daar steeds ’n uitgevoerde metode wees wat ’n bevoorregte handeling sonder voldoende magtiging per kliënt/per metode uitvoer, of wat aanvallerbeheerde invoer onveilig verwerk.<sup>[[7]](#references)</sup>

Herwin slegs die selektore wat nodig is vir toetsing. Objective-C-selektormetadata onthul die aantal argumente; die gebruik van argumente in die dekompileerder verfyn gewoonlik die tipes (byvoorbeeld, waardes wat aan `-[EKEvent setStartDate:]` en `setEndDate:` deurgegee word, is `NSDate *`), terwyl die indirekte aanroep aan die einde van die metode die parameters van die antwoordblok onthul. ’n Gedeeltelike plaaslike protokol is voldoende vir `NSXPCInterface`; dit is onnodig om die volledige private protokol te rekonstrueer.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>Koppel met die gerekonstrueerde koppelvlak

Laai vir ’n toepassing-XPC-diens enige raamwerk wat vereiste private klasse definieer, skep die verbinding met `initWithServiceName:`, ken die gerekonstrueerde afgeleë koppelvlak toe, installeer fout-/onderbrekings-/ongeldigverklaringshanteerders en hervat dit eers daarna. Hou die gebeurtenislus aan die gang vir asynchrone antwoorde. Laat die kliënt weer binne ’n sandbox-toepassing loop wanneer ’n sandboxgrens getoets word—’n suksesvolle selfstandige kliënt is nie bewys van ’n sandbox-ontsnapping nie.<sup>[[7]](#references)</sup>

<details>
<summary>Minimale Objective-C-kliënt</summary>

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

Kompileer met `clang -fblocks -framework Foundation -o xpc_client xpc_client.m`.<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>Gebruik foute met veilige kodering as tipe-orakels

’n Fout in `NSCocoaErrorDomain`, soos kode `4101`, kan die nuttige serialiseringsuitsondering verberg. Soek in die macOS-eenvormige log/Console vir die diensnaam: die uitsondering identifiseer sowel die onverwagte klas as die klasse wat vir daardie selektorargument toegelaat word. Vir ’n antwoord, brei die **kliëntkant** -koppelvlak se toegelate lys uit met `setClasses:forSelector:argumentIndex:ofReply:`; wanneer `ofReply:YES` gebruik word, beteken indeks `0` die eerste parameter van die antwoordblok, nie die eerste metodeparameter nie.<sup>[[7]](#references)</sup>

Stel die koppelvlak op voordat jy dit aan die verbinding toewys en `[c resume]` aanroep:<sup>[[7]](#references)</sup>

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

Die omgekeerde geval is ook nuttig: as die bediener ’n Foundation-invoer verwerp en ’n enkele toegelate private klas aanteken, verklap die log die verwagte draertipe en sy raamwerk. Laai daardie raamwerk, ondersoek die klas se metodes/eienskappe om generiese `id`-tipes te verfyn, en bou die private objek dinamies. `NSInvocation`-argumente begin by indeks `2`, omdat indekse `0` en `1` die versteekte argumente `self` en `_cmd` is.<sup>[[7]](#references)</sup>

<details>
<summary>Bou ’n private argument met NSInvocation</summary>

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

Vir die verwante werkvloei teen Mach-dienste wat by launchd geregistreer is en stelselwyd beskikbaar is, sien:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>XPC-gebeurtenisboodskappe

Toepassings kan op verskillende gebeurtenis**boodskappe** **inteken** , sodat hulle **op aanvraag geïnisieer** kan word wanneer sulke gebeurtenisse plaasvind. Die **opstelling** vir hierdie dienste word in l**aunchd-plistlêers** gedoen, wat in **dieselfde gidse as die voriges** geleë is en ’n ekstra sleutel **`LaunchEvent`** bevat.

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC-verbindingsproseskontrole

Wanneer ’n proses ’n metode deur ’n XPC-verbinding probeer aanroep, behoort die **XPC-diens na te gaan of daardie proses toegelaat word om te koppel**. Hier is algemene verifikasiemetodes en hul slaggate:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>XPC-magtiging

Apple laat toepassings ook toe om **magtigingsregte op te stel en te bepaal hoe oproepers dit verkry**, sodat ’n proses met die vereiste regte **’n metode mag aanroep** wat deur die XPC-diens blootgestel word:


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>XPC-snuffelaar

Om XPC-boodskappe te onderskep, kan jy **xpcspy** gebruik, wat **Frida** gebruik.<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

Nog ’n moontlike hulpmiddel is **XPoCe2**.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>C-kodevoorbeeld van XPC-kommunikasie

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

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>Objective-C-kodevoorbeeld van XPC-kommunikasie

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

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Kliënt binne ’n dylib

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

## <span class="translation-source-anchor" id="remote-xpc"></span>Afgeleë XPC

Die funksionaliteit wat `RemoteXPC.framework` (van `libxpc`) verskaf, maak XPC-kommunikasie tussen verskillende gashere moontlik.\
Dienste wat afgeleë XPC ondersteun, het die sleutel `UsesRemoteXPC` in hul plist, soos die geval is met `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist`. Hoewel die diens by `launchd` geregistreer is, verskaf `UserEventAgent` en sy inproppe `com.apple.remoted.plugin` en `com.apple.remoteservicediscovery.events.plugin` die funksionaliteit.

Daarbenewens verkry `RemoteServiceDiscovery.framework` inligting van `com.apple.remoted.plugin`, wat funksies soos `get_device`, `get_unique_device` en `connect` beskikbaar stel.

Sodra `connect` die diens se sokkel-lêerbeskrywer teruggestuur het, is dit moontlik om die `remote_xpc_connection_*`-klas te gebruik.

Dit is moontlik om inligting oor afgeleë dienste te verkry met die `/usr/libexec/remotectl`-CLI, deur opdragte soos die volgende te gebruik:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

Kommunikasie tussen bridgeOS en die gasheer vind deur ’n toegewyde IPv6-koppelvlak plaas. `MultiverseSupport.framework` vestig sokkels waarvan die lêerbeskrywers vir kommunikasie gebruik word.\
Dit is moontlik om hierdie kommunikasie op te spoor met `netstat`, `nettop` of die oopbron-alternatief `netbottom`.

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [Apple-ontwikkelaar — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Apple Developer Archive — Skep XPC-dienste](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple-ontwikkelaar — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple-ontwikkelaar — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society - Aanvalle op macOS XPC-helpers: omgekeerde protokol-ingenieurswese](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
