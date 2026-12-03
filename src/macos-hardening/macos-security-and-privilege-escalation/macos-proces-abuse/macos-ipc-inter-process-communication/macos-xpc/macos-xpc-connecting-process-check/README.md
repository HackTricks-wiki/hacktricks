# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Prüfung des macOS-XPC-Verbindungsprozesses

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Prüfung des XPC-Verbindungsprozesses

Wenn eine Verbindung zu einem XPC-Dienst hergestellt wird, prüft der Server, ob die Verbindung zulässig ist. Dies sind die Prüfungen, die üblicherweise durchgeführt werden:

1. Prüfen, ob der verbindende **Prozess mit einem von Apple signierten** Zertifikat signiert ist (das nur von Apple ausgegeben wird).
   - Wenn dies **nicht überprüft wird**, könnte ein Angreifer ein **gefälschtes Zertifikat** erstellen, das jede andere Prüfung besteht.
2. Prüfen, ob der verbindende Prozess mit dem **Zertifikat der Organisation** signiert ist (Überprüfung der Team-ID).
   - Wenn dies **nicht überprüft wird**, kann **jedes Entwicklerzertifikat** von Apple zum Signieren verwendet werden, um eine Verbindung zum Dienst herzustellen.
3. Prüfen, ob der verbindende Prozess eine **gültige Bundle-ID enthält**.
   - Wenn dies **nicht überprüft wird**, könnte jedes **von derselben Organisation signierte** Tool verwendet werden, um mit dem XPC-Dienst zu interagieren.
4. (4 oder 5) Prüfen, ob der verbindende Prozess eine **gültige Softwareversionsnummer** hat.
   - Wenn dies **nicht überprüft wird**, könnte ein alter, unsicherer Client, der für Prozessinjektionen anfällig ist, trotz der übrigen Prüfungen eine Verbindung zum XPC-Dienst herstellen.
5. (4 oder 5) Prüfen, ob der verbindende Prozess über eine gehärtete Laufzeitumgebung ohne gefährliche Berechtigungen verfügt (etwa solche, die das Laden beliebiger Bibliotheken oder die Verwendung von DYLD-Umgebungsvariablen ermöglichen).
   1. Wenn dies **nicht überprüft wird,** könnte der Client **für Codeinjektionen anfällig** sein.
6. Prüfen, ob der verbindende Prozess über eine **Berechtigung** verfügt, die ihm die Verbindung zum Dienst erlaubt. Dies gilt für Apple-Binärdateien.
7. Die **Überprüfung** muss **auf Grundlage** des **Audit-Tokens des verbindenden Clients** **statt** anhand seiner Prozess-ID erfolgen (**PID**), da Ersteres **Angriffe durch Wiederverwendung von PIDs** verhindert.
   - Entwickler **verwenden den Audit-Token-API-Aufruf selten** , da er **privat** ist und Apple ihn jederzeit **ändern** könnte. Außerdem ist die Verwendung privater APIs in Mac-App-Store-Apps nicht zulässig.
     - Wird die Methode **`processIdentifier`** verwendet, ist sie möglicherweise anfällig.
     - Stattdessen sollte **`xpc_dictionary_get_audit_token`** verwendet werden, nicht **`xpc_connection_get_audit_token`**, da Letzteres in bestimmten Situationen ebenfalls [anfällig sein kann](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Angriffe auf die Kommunikation

Weitere Informationen zu Angriffen durch Wiederverwendung von PIDs finden Sie hier:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Weitere Informationen zum Angriff auf **`xpc_connection_get_audit_token`** finden Sie hier:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache – Schutz vor Downgrade-Angriffen

Trustcache ist eine Schutzmethode, die auf Apple-Silicon-Geräten eingeführt wurde. Sie speichert eine Datenbank mit CDHSAH-Werten von Apple-Binärdateien, sodass nur zulässige, unveränderte Binärdateien ausgeführt werden können. Dadurch wird die Ausführung von Versionen verhindert, auf die ein Downgrade durchgeführt wurde.

### <span class="translation-source-anchor" id="code-examples"></span>Codebeispiele

Der Server implementiert diese **Überprüfung** in einer Funktion namens **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Das `NSXPCConnection`-Objekt hat eine **private** Eigenschaft **`auditToken`** (die verwendet werden sollte, obwohl sich eine private API ändern kann) und eine **öffentliche** Eigenschaft **`processIdentifier`** (die nicht zur Authentifizierung verwendet werden sollte).

Der verbindende Prozess könnte etwa so überprüft werden:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Wenn ein Entwickler die Version des Clients nicht überprüfen möchte, könnte er zumindest prüfen, ob der Client nicht für eine Prozessinjektion anfällig ist:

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

Die obigen `cs_*`-Konstanten sind die in XNUs `osfmk/kern/cs_blobs.h` definierten Codesignierungsflags. Sie können daher anhand des Quellcodes überprüft werden, statt sie zu erraten:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Apple Developer — Sprache für Codesignierungsanforderungen](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (`CS_*`-Codesignierungsflags)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Spoofing von XPC-Audit-Tokens](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
