# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Перевірка процесу підключення macOS XPC

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Перевірка процесу підключення XPC

Коли встановлюється з’єднання зі службою XPC, сервер перевіряє, чи дозволено це з’єднання. Зазвичай він виконує такі перевірки:

1. Перевірити, чи **процес, що підключається, підписаний сертифікатом, виданим Apple** (який видає лише Apple).
   - Якщо це **не перевірити**, зловмисник може створити **підроблений сертифікат** , який відповідатиме будь-якій іншій перевірці.
2. Перевірити, чи процес, що підключається, підписаний **сертифікатом організації** (перевірка ідентифікатора команди).
   - Якщо це **не перевірити**, для підписання можна використати **будь-який сертифікат розробника** від Apple і підключитися до служби.
3. Перевірити, чи **процес, що підключається, має належний ідентифікатор пакета**.
   - Якщо це **не перевірити**, для взаємодії зі службою XPC можна використати будь-який інструмент, **підписаний тією самою організацією** .
4. (4 або 5) Перевірити, чи має процес, що підключається, **належний номер версії програмного забезпечення**.
   - Якщо це **не перевірити**, до служби XPC можна підключити старий, незахищений клієнт, вразливий до впровадження процесу, навіть якщо решту перевірок виконано.
5. (4 або 5) Перевірити, чи процес, що підключається, використовує посилений режим виконання без небезпечних прав (наприклад, тих, що дозволяють завантажувати довільні бібліотеки або використовувати змінні середовища DYLD).
   1. Якщо це **не перевірити,** клієнт може бути **вразливим до впровадження коду**.
6. Перевірити, чи має процес, що підключається, **право доступу** , яке дозволяє йому підключатися до служби. Це стосується бінарних файлів Apple.
7. **Перевірка** має **ґрунтуватися** на **токені аудиту клієнта** , що підключається, **а не** на його ідентифікаторі процесу (**PID**), оскільки перший запобігає **атакам із повторним використанням PID**.
   - Розробники **рідко використовують виклик API токена аудиту** , оскільки він **приватний** і Apple може **змінити** його будь-коли. Крім того, використання приватних API заборонено в програмах Mac App Store.
     - Якщо використовується метод **`processIdentifier`** , він може бути вразливим.
     - Замість **`xpc_connection_get_audit_token`** слід використовувати **`xpc_dictionary_get_audit_token`** , оскільки останній також може бути [вразливим за певних обставин](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Атаки на комунікацію

Докладніше про атаку з повторним використанням PID:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Докладніше про атаку на **`xpc_connection_get_audit_token`** :


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache — запобігання атакам зі зниженням версії

Trustcache — це захисний механізм, запроваджений у пристроях Apple Silicon. Він зберігає базу даних CDHSAH бінарних файлів Apple, щоб можна було виконувати лише дозволені незмінені бінарні файли. Це запобігає виконанню версій зі зниженням рівня.

### <span class="translation-source-anchor" id="code-examples"></span>Приклади коду

Сервер реалізує цю **перевірку** у функції з назвою **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Об’єкт `NSXPCConnection` має **приватну** властивість **`auditToken`** (саме її слід використовувати, хоча приватний API може змінитися) і **публічну** властивість **`processIdentifier`** (яку не слід використовувати для автентифікації).

Процес, що встановлює з’єднання, можна перевірити приблизно так:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```objectivec
[...]
SecRequirementRef requirementRef = NULL;
NSString requirementString = @"anchor apple generic and identifier \"xyz.hacktricks.service\" and certificate leaf [subject.CN] = \"TEAMID\" and info [CFBundleShortVersionString] >= \"1.0\"";
/* Check:
- Signed by a cert signed by Apple
- Check the bundle ID
- Check the TEAMID of the signing cert
- Check the version used
*/

// Check the requirements with the PID (vulnerable)
SecRequirementCreateWithString(requirementString, kSecCSDefaultFlags, &requirementRef);
SecCodeCheckValidity(code, kSecCSDefaultFlags, requirementRef);

// Check the requirements wuing the auditToken (secure)
SecTaskRef taskRef = SecTaskCreateWithAuditToken(NULL, ((ExtendedNSXPCConnection*)newConnection).auditToken);
SecTaskValidateForRequirement(taskRef, (__bridge CFStringRef)(requirementString))
```

Якщо розробник не хоче перевіряти версію клієнта, він принаймні може перевірити, чи не вразливий клієнт до впровадження коду в процес:

```objectivec
[...]
CFDictionaryRef csInfo = NULL;
SecCodeCopySigningInformation(code, kSecCSDynamicInformation, &csInfo);
uint32_t csFlags = [((__bridge NSDictionary *)csInfo)[(__bridge NSString *)kSecCodeInfoStatus] intValue];
const uint32_t cs_hard = 0x100;        // don't load invalid page.
const uint32_t cs_kill = 0x200;        // Kill process if page is invalid
const uint32_t cs_restrict = 0x800;    // Prevent debugging
const uint32_t cs_require_lv = 0x2000; // Library Validation
const uint32_t cs_runtime = 0x10000;   // hardened runtime
if ((csFlags & (cs_hard | cs_require_lv)) {
    return Yes; // Accept connection
}
```

Константи `cs_*`, наведені вище, — це прапорці підписування коду, визначені у файлі XNU `osfmk/kern/cs_blobs.h`, тож їх можна звірити з вихідним кодом, а не вгадувати:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Apple Developer — мова опису вимог до підписування коду](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (прапорці підписування коду `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — підміна токена аудиту XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
