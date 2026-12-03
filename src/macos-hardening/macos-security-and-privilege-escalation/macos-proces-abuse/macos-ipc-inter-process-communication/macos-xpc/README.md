# macOS XPC

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

XPC — це фреймворк для **міжпроцесної взаємодії** в macOS та iOS. Він надає механізми для **безпечних асинхронних викликів між процесами**. XPC підтримує **застосунки з розмежуванням привілеїв**, у яких кожен **компонент** працює **лише з необхідними йому дозволами**, обмежуючи потенційну шкоду від скомпрометованого процесу.<sup>[[1]](#references)</sup>

XPC використовує різновид міжпроцесної взаємодії (IPC) — набір методів, за допомогою яких різні програми, що працюють в одній системі, можуть обмінюватися даними.

Основні переваги XPC:

1. **Безпека**: розділивши роботу між різними процесами, кожному процесу можна надати лише необхідні йому дозволи. Це означає, що навіть у разі компрометації процес матиме обмежені можливості завдати шкоди.
2. **Стабільність**: XPC допомагає ізолювати збої в компоненті, де вони виникають. Якщо процес завершується аварійно, його можна перезапустити, не впливаючи на решту системи.
3. **Продуктивність**: XPC спрощує паралельне виконання, оскільки різні завдання можна виконувати одночасно в різних процесах.

Головний **недолік** полягає в тому, що **розділення застосунку на кілька процесів** та їхня взаємодія через XPC створюють додаткові витрати. У сучасних системах ці витрати зазвичай невеликі порівняно з перевагами для безпеки й стабільності.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="application-specific-xpc-services"></span>Служби XPC для окремих застосунків

Компоненти XPC застосунку розташовані **у самому застосунку**. Наприклад, у Safari їх можна знайти в **`/Applications/Safari.app/Contents/XPCServices`**. Вони мають розширення **`.xpc`** (наприклад, **`com.apple.Safari.SandboxBroker.xpc`**) і **також є пакетами**, що містять основний виконуваний файл і файл `Info.plist`. Наприклад: `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/MacOS/com.apple.Safari.SandboxBroker` та `/Applications/Safari.app/Contents/XPCServices/com.apple.Safari.SandboxBroker.xpc/Contents/Info.plist`.<sup>[[2]](#references)</sup>

**Компонент XPC може мати інші права та привілеї** , ніж інші компоненти XPC або основний виконуваний файл застосунку. Винятком є служба XPC, налаштована з параметром **`JoinExistingSession`** , установленим у значення `true` у файлі **Info.plist** . У цьому разі служба XPC приєднується до **того самого сеансу безпеки, що й застосунок** , який її викликав.<sup>[[4]](#references)</sup>

Служби XPC **запускає** **launchd** за потреби, а після **завершення** їхніх завдань їх можна **зупинити** , щоб звільнити системні ресурси. **Компоненти XPC для окремих застосунків може використовувати лише застосунок, якому вони належать**, що зменшує ризик використання потенційних вразливостей.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="system-wide-xpc-services"></span>Загальносистемні служби XPC

На відміну від служб для окремих застосунків, загальносистемні служби XPC не обмежені застосунком, якому вони належать. Залежно від домену launchd і власних перевірок авторизації служби, до них можуть мати доступ клієнти з кількох облікових записів користувачів. Ці Mach-сервіси, якими керує launchd, мають бути **визначені у файлах plist** , розташованих у таких каталогах, як **`/System/Library/LaunchDaemons`**, **`/Library/LaunchDaemons`**, **`/System/Library/LaunchAgents`**, або **`/Library/LaunchAgents`**.<sup>[[2]](#references)[[3]](#references)</sup>

У цих файлах plist є ключ **`MachServices`** , що містить назву сервісу, і ключ **`Program`** , що містить шлях до двійкового файла:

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

Сервіси в **`LaunchDaemons`** зазвичай працюють від імені root. Тому, якщо непривілейований процес може звернутися до вразливого методу, доступного через один із цих сервісів, він може підвищити свої привілеї.

## <span class="translation-source-anchor" id="xpc-objects"></span>Об’єкти XPC

- **`xpc_object_t`**

Запити XPC і дані відповіді зазвичай є об’єктами-словниками, що спрощує серіалізацію та десеріалізацію. `libxpc.dylib` також оголошує типи даних, потрібні для перевірки відповідності отриманих даних очікуваному типу. У C API кожен об’єкт має тип `xpc_object_t` (а його тип можна перевірити за допомогою `xpc_get_type(object)`).<sup>[[2]](#references)</sup>\
Крім того, функцію `xpc_copy_description(object)` можна використовувати, щоб отримати текстове представлення об’єкта, корисне для налагодження.\
Ці об’єкти також мають методи, які можна викликати, як-от `xpc_<object>_copy`, `xpc_<object>_equal`, `xpc_<object>_hash`, `xpc_<object>_serialize`, `xpc_<object>_deserialize`...

Об’єкти `xpc_object_t` створюються викликом функції `xpc_<objectType>_create`, яка всередині викликає `_xpc_base_create(Class, Size)`, задаючи клас об’єкта (один із `XPC_TYPE_*`) і його розмір. Для метаданих додається ще 40 байтів, тому дані об’єкта починаються зі зміщення 40 байтів.\
Отже, `xpc_<objectType>_t` — це різновид підкласу `xpc_object_t`, який, своєю чергою, є підкласом `os_object_t*`.

> [!WARNING]
> Зверніть увагу: саме розробник має використовувати `xpc_dictionary_[get/set]_<objectType>`, щоб отримати або встановити тип і фактичне значення ключа.

- **`xpc_pipe`**

**`xpc_pipe`** — це канал FIFO, за допомогою якого процеси можуть обмінюватися даними (обмін відбувається через повідомлення Mach).\
Сервер XPC можна створити, викликавши `xpc_pipe_create()` або `xpc_pipe_create_from_port()`, щоб створити його з використанням певного порту Mach. Щоб отримувати повідомлення, можна викликати `xpc_pipe_receive` або `xpc_pipe_try_receive`.

Зверніть увагу, що об’єкт **`xpc_pipe`** має тип **`xpc_object_t`** , а його структура містить дані про два використовувані порти Mach і назву (якщо вона є). Наприклад, демон `secinitd` у своєму plist-файлі `/System/Library/LaunchDaemons/com.apple.secinitd.plist` налаштовує канал із назвою `com.apple.secinitd`.

Приклад **`xpc_pipe`** — це **bootstrap-канал** , створений **`launchd`**, який дає змогу спільно використовувати порти Mach.

- **`NSXPC*`**

Це високорівневі об’єкти Objective-C, що абстрагують XPC-з’єднання.\
Крім того, налагоджувати ці об’єкти за допомогою DTrace простіше, ніж попередні.

- **`GCD Queues`**

XPC використовує GCD для передавання повідомлень, а також створює певні черги dispatch, як-от `xpc.transactionq`, `xpc.io`, `xpc-events.add-listenerq`, `xpc.service-instance`...

## <span class="translation-source-anchor" id="xpc-services"></span>Сервіси XPC

Це **пакети з розширенням `.xpc`** , розташовані в папці **`XPCServices`** інших проєктів; у файлі `Info.plist` вони мають значення `CFBundlePackageType`, установлене на **`XPC!`**.\
Цей файл містить інші ключі конфігурації, як-от `ServiceType`, значенням якого може бути Application, User або System; `_SandboxProfile`, який може визначати пісочницю; і `_AllowedClients`, який може вказувати права або ідентифікатор, необхідні для підключення до служби. Ці та інші параметри налаштовують службу під час її запуску.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="starting-a-service"></span>Запуск служби

Програма намагається **підключитися** до служби XPC за допомогою `xpc_connection_create_mach_service`; потім launchd знаходить демон і запускає **`xpcproxy`**. **`xpcproxy`** застосовує налаштовані обмеження та запускає службу з наданими файловими дескрипторами й портами Mach.<sup>[[3]](#references)</sup>

Щоб пришвидшити пошук служби XPC, використовується кеш.

Дії `xpcproxy` можна відстежувати за допомогою:

```bash
supraudit S -C -o /tmp/output /dev/auditpipe
```

Бібліотека XPC використовує `kdebug` для запису дій у журнал, викликаючи `xpc_ktrace_pid0` і `xpc_ktrace_pid1`. Коди, які вона використовує, не задокументовано, тому їх потрібно додати до `/usr/share/misc/trace.codes`. Вони мають префікс `0x29`; наприклад, `0x29000004` — це `XPC_serializer_pack`.\
Утиліта `xpcproxy` використовує префікс `0x22`, наприклад: `0x2200001c: xpcproxy:will_do_preexec`.

## <span class="translation-source-anchor" id="auditing-application-type-xpc-helpers"></span>Аудит допоміжних служб XPC типу Application

Значення `XPCService.ServiceType` `Application` — корисна відправна точка для аудиту допоміжних служб, що надаються фреймворками: перелічіть пакети, залиште запущені служби та перевірте ідентифікатор допоміжної служби й її права. Шукайте і в `/System/Library/Frameworks`, і в `/System/Library/PrivateFrameworks`; точний перелік змінюється між випусками macOS.<sup>[[7]](#references)</sup>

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

### <span class="translation-source-anchor" id="triage-the-listener-and-recover-a-minimal-protocol"></span>Визначте слухач і відновіть мінімальний протокол

Знайдіть `-[<delegate> listener:shouldAcceptNewConnection:]` у допоміжній службі. Якщо код задає `exportedInterface` і `exportedObject`, відновлює з’єднання та повертає `YES`/`1`, не перевіряючи токен аудиту, вимоги до коду чи права клієнта, то інтерфейс RPC доступний будь-якому клієнту, який може знайти службу. Це доводить лише **доступність**: для підтвердження впливу потрібен експортований метод, який виконує привілейовану операцію без належної авторизації для конкретного клієнта/методу або небезпечно обробляє дані, контрольовані зловмисником.<sup>[[7]](#references)</sup>

Відновлюйте лише селектори, потрібні для тестування. Метадані селекторів Objective-C показують кількість аргументів; використання аргументів у декомпіляторі зазвичай допомагає уточнити типи (наприклад, значення, передані до `-[EKEvent setStartDate:]` і `setEndDate:`, мають тип `NSDate *`), тоді як опосередкований виклик наприкінці методу показує параметри блоку відповіді. Для `NSXPCInterface` достатньо часткового локального протоколу; відновлювати весь приватний протокол не потрібно.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="connect-with-the-reconstructed-interface"></span>Підключіться за допомогою відновленого інтерфейсу

Для служби XPC програми завантажте будь-який фреймворк, що визначає потрібні приватні класи, створіть з’єднання за допомогою `initWithServiceName:`, призначте відновлений віддалений інтерфейс, установіть обробники помилок, переривання й анулювання, і лише після цього відновіть з’єднання. Підтримуйте цикл обробки подій активним для асинхронних відповідей. Під час перевірки межі пісочниці повторно запустіть клієнт у програмі, обмеженій пісочницею: успішна робота окремого клієнта не свідчить про вихід із пісочниці.<sup>[[7]](#references)</sup>

<details>
<summary>Мінімальний клієнт на Objective-C</summary>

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

Скомпілюйте за допомогою `clang -fblocks -framework Foundation -o xpc_client xpc_client.m`.<sup>[[7]](#references)</sup>

</details>

### <span class="translation-source-anchor" id="use-secure-coding-failures-as-type-oracles"></span>Використовуйте помилки secure coding як оракули типів

Помилка `NSCocoaErrorDomain`, наприклад із кодом `4101`, може приховувати корисний виняток серіалізації. Знайдіть у журналі macOS або в Console назву служби: виняток указує і на неочікуваний клас, і на класи, дозволені для аргументу цього селектора. Для відповіді розширте список дозволених інтерфейсом **на боці клієнта** класів за допомогою `setClasses:forSelector:argumentIndex:ofReply:`; якщо `ofReply:YES`, індекс `0` означає перший параметр блока відповіді, а не перший параметр методу.<sup>[[7]](#references)</sup>

Налаштуйте інтерфейс, перш ніж призначати його з’єднанню й викликати `[c resume]`:<sup>[[7]](#references)</sup>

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

Корисний і зворотний випадок: якщо сервер відхиляє вхідні дані Foundation і записує в журнал єдиний дозволений приватний клас, з журналу можна дізнатися очікуваний тип у протоколі обміну та фреймворк, до якого він належить. Завантажте цей фреймворк, перегляньте методи й властивості класу, щоб уточнити узагальнені типи `id`, а потім динамічно створіть приватний об’єкт. Аргументи `NSInvocation` починаються з індексу `2`, оскільки індекси `0` і `1` відповідають прихованим аргументам `self` і `_cmd`.<sup>[[7]](#references)</sup>

<details>
<summary>Створення приватного аргументу за допомогою NSInvocation</summary>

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

Про пов’язаний робочий процес для загальносистемних сервісів Mach, зареєстрованих у launchd, дивіться:

{{#ref}}
../../macos-xpc-mach-services-abuse.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-event-messages"></span>Повідомлення подій XPC

Програми можуть **підписуватися** на різні **повідомлення** про події, що дає змогу **запускати їх за потреби** , коли такі події відбуваються. **Налаштування** цих служб виконується у файлах plist l**aunchd**, розташованих у **тих самих каталогах, що й попередні** , і містить додатковий ключ **`LaunchEvent`** .

### <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Перевірка процесу, що підключається до XPC

Коли процес намагається викликати метод через з’єднання XPC, **служба XPC має перевірити, чи дозволено цьому процесу підключатися**. Ось поширені методи перевірки та їхні недоліки:


{{#ref}}
macos-xpc-connecting-process-check/
{{#endref}}

## <span class="translation-source-anchor" id="xpc-authorization"></span>Авторизація XPC

Apple також дозволяє програмам **налаштовувати права авторизації та спосіб їх отримання викликачами**, щоб процес із потрібними правами **міг викликати метод** , доступний у службі XPC:


{{#ref}}
macos-xpc-authorization.md
{{#endref}}

## <span class="translation-source-anchor" id="xpc-sniffer"></span>Перехоплення XPC

Для перехоплення повідомлень XPC можна скористатися **xpcspy**, який використовує **Frida**.<sup>[[5]](#references)</sup>

```bash
# Install
pip3 install xpcspy
pip3 install xpcspy --no-deps # To not make xpcspy install Frida 15 and downgrade your Frida installation

# Start sniffing
xpcspy -U -r -W <bundle-id>
## Using filters (i: for input, o: for output)
xpcspy -U <prog-name> -t 'i:com.apple.*' -t 'o:com.apple.*' -r
```

Ще один можливий інструмент — **XPoCe2**.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="xpc-communication-c-code-example"></span>Приклад коду взаємодії з XPC мовою C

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

## <span class="translation-source-anchor" id="xpc-communication-objective-c-code-example"></span>Приклад коду взаємодії з XPC мовою Objective-C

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

## <span class="translation-source-anchor" id="client-inside-a-dylib"></span>Клієнт усередині dylib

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

## <span class="translation-source-anchor" id="remote-xpc"></span>Віддалений XPC

Функціональність, яку надає `RemoteXPC.framework` (із `libxpc`), дає змогу здійснювати обмін даними XPC між різними вузлами.\
Служби, що підтримують віддалений XPC, мають у своєму plist ключ `UsesRemoteXPC`, як-от `/System/Library/LaunchDaemons/com.apple.SubmitDiagInfo.plist`. Хоча службу зареєстровано в `launchd`, функціональність забезпечують `UserEventAgent` і його плагіни `com.apple.remoted.plugin` та `com.apple.remoteservicediscovery.events.plugin`.

Крім того, `RemoteServiceDiscovery.framework` отримує інформацію від `com.apple.remoted.plugin`, надаючи такі функції, як `get_device`, `get_unique_device` і `connect`.

Коли `connect` повертає дескриптор сокета служби, стає можливим використовувати клас `remote_xpc_connection_*`.

Інформацію про віддалені служби можна отримати за допомогою CLI `/usr/libexec/remotectl`, використовуючи, зокрема, такі команди:

```bash
/usr/libexec/remotectl list # Get bridge devices
/usr/libexec/remotectl show ...# Get device properties and services
/usr/libexec/remotectl dumpstate # Like dump without indicating a service
/usr/libexec/remotectl [netcat|relay] ... # Expose a service in a port
...
```

Обмін даними між bridgeOS і хостом відбувається через спеціальний інтерфейс IPv6. `MultiverseSupport.framework` створює сокети, дескриптори файлів яких використовуються для обміну даними.\
Ці з’єднання можна виявити за допомогою `netstat`, `nettop` або альтернативи з відкритим кодом `netbottom`.

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Розробник Apple — XPC](https://developer.apple.com/documentation/xpc)
- [2] [Архів Apple Developer — Створення служб XPC](https://developer.apple.com/library/archive/documentation/MacOSX/Conceptual/BPSystemStartup/Chapters/CreatingXPCServices.html)
- [3] [Apple Developer — `xpc_connection_create_mach_service`](https://developer.apple.com/documentation/xpc/xpc_connection_create_mach_service(_:_:_:))
- [4] [Apple Developer — `JoinExistingSession`](https://developer.apple.com/documentation/bundleresources/information_property_list/xpcservice/joinexistingsession)
- [5] [hot3eed/xpcspy](https://github.com/hot3eed/xpcspy)
- [6] [NewOSXBook — XPoCe2](https://newosxbook.com/tools/XPoCe2.html)
- [7] [Reverse Society — Атака на помічники XPC у macOS: зворотне проєктування протоколу](https://blog.reversesociety.co/blog/2025/how-to-attack-macos-application-xpc-helpers)

{{#include ../../../../../banners/hacktricks-training.md}}
