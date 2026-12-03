# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Temel Bilgiler

XPC, macOS ve iOS'te **işlemler arası iletişim** için kullanılan bir çerçevedir. **İşlemler arasında güvenli, eşzamansız çağrılar** yapmaya yönelik mekanizmalar sağlar. XPC, her **bileşenin** **yalnızca ihtiyaç duyduğu izinlerle** çalıştığı **yetki ayrımlı uygulamaları** destekler ve böylece güvenliği ihlal edilmiş bir işlemin yol açabileceği olası zararı sınırlar.<sup>[[1]](#references)</sup>

XPC, aynı sistemde çalışan farklı programların karşılıklı olarak veri gönderip almasını sağlayan yöntemler kümesi olan İşlemler Arası İletişim (IPC) biçimlerinden birini kullanır.

XPC'nin başlıca avantajları şunlardır:

1. **Güvenlik**: İşleri farklı işlemlere ayırarak her işleme yalnızca ihtiyaç duyduğu izinler verilebilir. Bu, bir işlemin güvenliği ihlal edilse bile zarar verme kapasitesinin sınırlı olduğu anlamına gelir.
2. **Kararlılık**: XPC, çökmelerin meydana geldikleri bileşenle sınırlı kalmasına yardımcı olur. Bir işlem çökerse sistemin geri kalanını etkilemeden yeniden başlatılabilir.
3. **Performans**: XPC, farklı görevlerin farklı işlemlerde aynı anda çalıştırılabilmesi sayesinde eşzamanlılığı kolaylaştırır.

Başlıca **dezavantajı** , **bir uygulamayı birden fazla işleme ayırmanın** ve bu işlemleri XPC aracılığıyla iletişim kuracak şekilde düzenlemenin ek yük oluşturmasıdır. Modern sistemlerde bu ek yük, güvenlik ve kararlılık avantajlarıyla karşılaştırıldığında genellikle küçüktür.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>Uygulamaya Özel XPC Hizmetleri

Bir uygulamanın XPC bileşenleri **uygulamanın kendisinin içindedir**. Örneğin, Safari'de bunları **`/Applications/Safari.app/Contents/XPCServices`** konumunda bulabilirsiniz. **`.xpc`** uzantısına sahiptirler (örneğin **`com.apple.Safari.SandboxBroker.xpc`**) ve ana ikili dosyayı ve bir `Info.plist` dosyasını içeren **paketlerdir**. Örneğin: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` ve `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`.<sup>[[2]](#references)</sup>

Bir **XPC bileşeninin yetkileri ve ayrıcalıkları** , diğer XPC bileşenlerinden veya ana uygulama ikili dosyasından farklı olabilir. Bunun bir istisnası, **`JoinExistingSession`** değeri kendi **Info.plist** dosyasında `true` olarak ayarlanmış bir XPC hizmetidir. Bu durumda XPC hizmeti, onu çağıran uygulamayla **aynı güvenlik oturumuna** katılır.<sup>[[4]](#references)</sup>

XPC hizmetleri gerektiğinde **launchd** tarafından **başlatılır** ve sistem kaynaklarını serbest bırakmak için görevleri **tamamlandığında** **durdurulabilir** . **Uygulamaya özel XPC bileşenleri yalnızca onları içeren uygulama tarafından kullanılabilir**, böylece olası güvenlik açıklarının ortaya çıkma riski azaltılır.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>Sistem Genelindeki XPC Hizmetleri

Uygulamaya özel hizmetlerin aksine, sistem genelindeki XPC hizmetleri onları içeren uygulamayla sınırlı değildir. launchd etki alanına ve hizmetin kendi yetkilendirme denetimlerine bağlı olarak, birden fazla kullanıcının istemcileri tarafından erişilebilir olabilirler. launchd tarafından yönetilen bu Mach hizmetlerinin, **plist** dosyalarında tanımlanması gerekir; bu dosyalar **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`** gibi dizinlerde bulunur; veya **`/Library/LaunchAgents`**.<sup>[[2]](#references)[[3]](#references)</sup>

Bu plist dosyalarında hizmet adını içeren bir **`MachServices`** anahtarı ve ikili dosyanın yolunu içeren bir **`Program`** anahtarı bulunur:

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

**`LaunchDaemons`** içindeki hizmetler genellikle root olarak çalışır. Bu nedenle, ayrıcalıksız bir süreç bu hizmetlerden birinin sunduğu güvenlik açığı bulunan bir yönteme erişebiliyorsa ayrıcalıklarını yükseltebilir.

## <span class="translation-source-anchor" id="xpc-objects"></span>XPC nesneleri

- **`xpc_object_t`**

XPC istek ve yanıt yükleri genellikle serileştirme ve seriden çıkarma işlemlerini kolaylaştıran sözlük nesneleridir. `libxpc.dylib` ayrıca alınan verinin beklenen türde olduğunu doğrulamak için gereken veri türlerini de tanımlar. C API'sinde her nesne bir `xpc_object_t`'dir (türü `xpc_get_type(object)` kullanılarak denetlenebilir).<sup>[[2]](#references)</sup>\
Ayrıca, `xpc_copy_description(object)` işlevi, hata ayıklama amacıyla yararlı olabilecek nesnenin bir dize gösterimini elde etmek için kullanılabilir.\
Bu nesnelerin ayrıca çağrılabilecek bazı yöntemleri vardır: `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

`xpc_object_t` nesneleri, nesnenin sınıfını (`XPC_TYPE_*` türlerinden biri) ve boyutunu belirten ve dahili olarak `_xpc_base_create(Class, Size)` işlevini çağıran bir `xpc_<objectType>_create` işlevi çağrılarak oluşturulur. Meta veriler için fazladan 40 bayt eklenir; bu nedenle nesne verileri 40 baytlık ofsette başlar.\
Dolayısıyla `xpc_<objectType>_t`, `xpc_object_t`'nin bir tür alt sınıfıdır; bu da `os_object_t*`'nin alt sınıfıdır.

> [!WARNING]
> Anahtarın türünü ve gerçek değerini almak veya ayarlamak için `xpc_dictionary_[get/set]_<objectType>` kullanması gereken kişinin geliştirici olduğunu unutmayın.

- **`xpc_pipe`**

**`xpc_pipe`** , süreçlerin iletişim kurmak için kullanabileceği bir FIFO hattıdır (iletişimde Mach iletileri kullanılır).\
Belirli bir Mach portunu kullanarak bir XPC sunucusu oluşturmak için `xpc_pipe_create()` veya `xpc_pipe_create_from_port()` çağrılabilir. Ardından, ileti almak için `xpc_pipe_receive` ve `xpc_pipe_try_receive` çağrılabilir.

**`xpc_pipe`** nesnesinin, kullanılan iki Mach portu ve (varsa) adı hakkında bilgileri yapısında barındıran bir **`xpc_object_t`** olduğunu unutmayın. Örneğin, `secinitd` arka plan programı, plist dosyası `/System/Library/LaunchDaemons/com.apple.secinitd.plist` içinde `com.apple.secinitd` adlı hattı yapılandırır.

Bir **`xpc_pipe`** örneği, Mach portlarının paylaşılmasını sağlayan **`launchd`** tarafından oluşturulan **bootstrap hattıdır** .

- **`NSXPC*`**

Bunlar, XPC bağlantılarını soyutlayan üst düzey Objective-C nesneleridir.\
Ayrıca, bu nesnelerde hata ayıklamak DTrace ile öncekilere kıyasla daha kolaydır.

- **`GCD Queues`**

XPC, iletileri aktarmak için GCD kullanır; ayrıca `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance` gibi belirli dispatch kuyrukları oluşturur...

## <span class="translation-source-anchor" id="xpc-services"></span>XPC hizmetleri

Bunlar, diğer projelerin **`XPCServices`** klasöründe bulunan ve uzantısı **`.xpc`** olan paketlerdir; `Info.plist` dosyalarında `CFBundlePackageType` değeri **`XPC!`** olarak ayarlanmıştır.\
Bu dosyada ayrıca `ServiceType` gibi; Application, User veya System olabilen yapılandırma anahtarları, bir korumalı alan tanımlayabilen `_SandboxProfile` ve hizmetle iletişim kurmak için gereken yetkileri veya kimliği belirtebilen `_AllowedClients` bulunur. Bu ve diğer seçenekler, hizmet başlatıldığında yapılandırılır.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>Bir Hizmeti Başlatma

Uygulama, `xpc_connection_create_mach_service` kullanarak bir XPC hizmetine **bağlanmaya** çalışır; ardından launchd arka plan programını bulur ve **`xpcproxy`**'yi başlatır. **`xpcproxy`** , yapılandırılmış kısıtlamaları uygular ve hizmeti sağlanan dosya tanımlayıcıları ile Mach portlarını kullanarak başlatır.<sup>[[3]](#references)</sup>

XPC hizmetinin aranmasını hızlandırmak için bir önbellek kullanılır.

`xpcproxy` eylemlerini şu komutla izlemek mümkündür:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

XPC kitaplığı, `xpc_ktrace_pid0` ve `xpc_ktrace_pid1` çağrılarıyla eylemleri günlüğe kaydetmek için `kdebug` kullanır. Kullanılan kodlar belgelenmemiştir; bu nedenle `/usr/share/misc/trace.codes` dosyasına eklenmeleri gerekir. Kodların öneki `0x29`'dur; örneğin, `0x29000004`, `XPC_serializer_pack` anlamına gelir.\
`xpcproxy` yardımcı programı `0x22` önekini kullanır; örneğin: `0x2200001c: xpcproxy:will_do_preexec`.

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Application türündeki XPC yardımcılarını denetleme

`XPCService.ServiceType` değerinin `Application` olması, çerçeve tarafından sağlanan yardımcıları denetlemek için iyi bir başlangıç noktasıdır: paketleri listeleyin, çalışan hizmetleri belirleyin ve yardımcının tanımlayıcısı ile yetkilerini inceleyin. Hem `/System/Library/Frameworks` hem de `/System/Library/PrivateFrameworks` içinde arama yapın; tam envanter macOS sürümleri arasında değişiklik gösterir.<sup>[[7]](#references)</sup>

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

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>Dinleyiciyi inceleyip asgari bir protokolü ortaya çıkarın

Yardımcıda `-[<delegate> listener:shouldAcceptNewConnection:]` konumunu bulun. `exportedInterface` ve `exportedObject` değerlerini ayarlayan, bağlantıyı sürdüren ve eşin denetim belirtecini, kod gereksinimini veya yetkisini denetlemeden `YES`/`1` döndüren bir yol, hizmeti bulabilen tüm istemcilere RPC arayüzünü açığa çıkarır. Bu yalnızca **erişilebilirliği** kanıtlar: etki için, yeterli istemci/yöntem bazlı yetkilendirme olmadan ayrıcalıklı bir işlem gerçekleştiren veya saldırganın denetlediği girdileri güvenli olmayan biçimde işleyen dışa aktarılmış bir yöntem de gerekir.<sup>[[7]](#references)</sup>

Yalnızca test için gereken seçicileri ortaya çıkarın. Objective-C seçici meta verileri bağımsız değişken sayısını gösterir; derleyici çözümlemesindeki bağımsız değişken kullanımları genellikle türleri netleştirir (örneğin, `-[EKEvent setStartDate:]` ve `setEndDate:` yöntemlerine geçirilen değerler `NSDate *` türündedir), yöntemin sonundaki dolaylı çağrı ise yanıt bloğunun parametrelerini gösterir. `NSXPCInterface` için kısmi bir yerel protokol yeterlidir; özel protokolün tamamını yeniden oluşturmak gerekmez.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>Yeniden oluşturulan arayüzle bağlanın

Bir uygulama XPC hizmeti için gerekli özel sınıfları tanımlayan çerçeveleri yükleyin, bağlantıyı `initWithServiceName:` ile oluşturun, yeniden oluşturulan uzak arayüzü atayın, hata/kesinti/geçersiz kılma işleyicilerini kurun ve ancak bundan sonra bağlantıyı sürdürün. Asenkron yanıtlar için olay döngüsünü çalışır durumda tutun. Bir korumalı alan sınırını test ederken istemciyi korumalı alan içindeki bir uygulamada yeniden çalıştırın; bağımsız çalışan bir istemcinin başarılı olması, korumalı alanın aşıldığını kanıtlamaz.<sup>[[7]](#references)</sup>

<details>
<summary>Minimal Objective-C istemcisi</summary>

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

`clang -fblocks -framework Foundation -o xpc_client xpc_client.m` ile derleyin.<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>Tür oracle'ları olarak güvenli kodlama hatalarından yararlanın

`NSCocoaErrorDomain` hatası, örneğin `4101` kodu, yararlı serileştirme istisnasını gizleyebilir. Hizmet adını macOS birleşik günlüğünde/Konsol'da arayın: istisna, hem beklenmeyen sınıfı hem de o seçici argümanı için izin verilen sınıfları belirtir. Bir yanıt için **istemci tarafındaki** arayüz izin listesine `setClasses:forSelector:argumentIndex:ofReply:` ekleyin; `ofReply:YES` kullanıldığında `0` indeksi, ilk yöntem parametresini değil, yanıt bloğunun ilk parametresini belirtir.<sup>[[7]](#references)</sup>

Arayüzü bağlantıya atamadan ve `[c resume]` çağrısını yapmadan önce yapılandırın:<sup>[[7]](#references)</sup>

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

Tersi de işe yarar: sunucu bir Foundation girdisini reddedip izin verilen tek bir özel sınıfı günlüğe kaydederse, günlük beklenen aktarım türünü ve ait olduğu çerçeveyi gösterir. Bu çerçeveyi yükleyin, genel `id` türlerini netleştirmek için sınıfın yöntemlerini/özelliklerini inceleyin ve özel nesneyi dinamik olarak oluşturun. `NSInvocation` argümanları `2` indeksinden başlar; çünkü `0` ve `1` indeksleri gizli `self` ve `_cmd` argümanlarına aittir.<sup>[[7]](#references)</sup>

<details>
<summary>NSInvocation ile özel bir argüman oluşturma</summary>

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

launchd'ye kayıtlı, sistem genelindeki Mach hizmetlerine yönelik ilgili iş akışı için bkz.:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>XPC Olay İletileri

Uygulamalar farklı olay **iletilerine** **abone** olabilir; böylece bu olaylar gerçekleştiğinde **isteğe bağlı olarak başlatılabilirler** . Bu hizmetlerin **kurulumu** , önceki dosyalarla **aynı dizinlerde** bulunan ve ek bir **`LaunchEvent`** anahtarı içeren l**aunchd plist dosyalarında** yapılır.

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC Bağlanan Süreç Denetimi

Bir süreç, XPC bağlantısı üzerinden bir yöntemi çağırmaya çalıştığında, **XPC hizmeti bu sürecin bağlanmaya yetkili olup olmadığını denetlemelidir**. Yaygın doğrulama yöntemleri ve bunların sakıncaları şunlardır:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>XPC yetkilendirmesi

Apple ayrıca uygulamaların **yetkilendirme haklarını ve çağıranların bu hakları nasıl edineceğini yapılandırmasına** izin verir; böylece gerekli haklara sahip bir süreç, XPC hizmetinin sunduğu bir yöntemi **çağırabilir** :


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>XPC Trafik Dinleyicisi

XPC iletilerini dinlemek için **xpcspy** aracını kullanabilirsiniz; bu araç **Frida**'dan yararlanır.<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

Kullanılabilecek bir diğer araç **XPoCe2**'dir.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>XPC İletişimi C Kodu Örneği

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

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>XPC İletişimi Objective-C Kodu Örneği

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

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Bir dylib İçindeki İstemci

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

## <span class="translation-source-anchor" id="remote-xpc"></span>Uzaktan XPC

`RemoteXPC.framework` (`libxpc` içinden) tarafından sağlanan işlevsellik, farklı ana makineler arasında XPC iletişimine olanak tanır.\
Uzaktan XPC'yi destekleyen hizmetlerin plist dosyalarında `UsesRemoteXPC` anahtarı bulunur; `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist` dosyasında da bu durum geçerlidir. Hizmet `launchd` ile kaydedilmiş olsa da işlevselliği `UserEventAgent` ve `com.apple.remoted.plugin` ile `com.apple.remoteservicediscovery.events.plugin` eklentileri sağlar.

Ayrıca `RemoteServiceDiscovery.framework`, `com.apple.remoted.plugin` üzerinden bilgi alarak `get_device`, `get_unique_device` ve `connect` gibi işlevleri kullanıma sunar.

`connect` hizmetin soket dosya tanımlayıcısını döndürdükten sonra `remote_xpc_connection_*` sınıfını kullanmak mümkündür.

`/usr/libexec/remotectl` CLI'ını kullanarak aşağıdaki gibi komutlarla uzaktaki hizmetler hakkında bilgi edinmek mümkündür:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

bridgeOS ile ana makine arasındaki iletişim, özel bir IPv6 arayüzü üzerinden gerçekleşir. `MultiverseSupport.framework`, dosya tanımlayıcıları iletişim için kullanılan soketler oluşturur.\
`netstat`, `nettop` veya açık kaynaklı alternatif `netbottom` kullanılarak bu iletişimleri bulmak mümkündür.

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Geliştirici — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Apple Geliştirici Arşivi — XPC Hizmetleri Oluşturma](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple Geliştirici — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple Geliştirici — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society - macOS XPC Yardımcılarına Saldırmak: Protokol Tersine Mühendisliği](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
