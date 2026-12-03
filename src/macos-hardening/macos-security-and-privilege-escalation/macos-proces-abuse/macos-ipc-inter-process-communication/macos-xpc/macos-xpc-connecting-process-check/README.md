# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Controllo del processo di connessione XPC in macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Controllo del processo di connessione XPC

Quando viene stabilita una connessione a un servizio XPC, il server verifica se la connessione è consentita. Di solito esegue i seguenti controlli:

1. Verificare che il **processo che si connette sia firmato con un certificato firmato da Apple** (rilasciato solo da Apple).
   - Se questo **non viene verificato**, un aggressore potrebbe creare un **certificato falso** che superi qualsiasi altro controllo.
2. Verificare che il processo che si connette sia firmato con il **certificato dell’organizzazione** (verifica del team ID).
   - Se questo **non viene verificato**, è possibile usare **qualsiasi certificato per sviluppatori** rilasciato da Apple per firmare il processo e connettersi al servizio.
3. Verificare che il processo che si connette **contenga un ID bundle valido**.
   - Se questo **non viene verificato**, è possibile usare qualsiasi strumento **firmato dalla stessa organizzazione** per interagire con il servizio XPC.
4. (4 o 5) Verificare che il processo che si connette abbia un **numero di versione software valido**.
   - Se questo **non viene verificato**, per connettersi al servizio XPC potrebbe essere usato un client vecchio e non sicuro, vulnerabile all’iniezione di processi, anche se gli altri controlli sono stati eseguiti.
5. (4 o 5) Verificare che il processo che si connette abbia il runtime hardened e non disponga di entitlement pericolosi (come quelli che consentono di caricare librerie arbitrarie o di usare variabili d’ambiente DYLD).
   1. Se questo **non viene verificato,** il client potrebbe essere **vulnerabile all’iniezione di codice**
6. Verificare che il processo che si connette disponga di un **entitlement** che gli consenta di connettersi al servizio. Questo controllo è applicabile ai binari Apple.
7. La **verifica** deve **basarsi** sul **token di audit del client** che si connette, **anziché** sul suo ID di processo (**PID**), poiché il primo impedisce gli **attacchi di riutilizzo del PID**.
   - Gli sviluppatori **raramente usano la chiamata API del token di audit** , perché è **privata** e Apple potrebbe **modificarla** in qualsiasi momento. Inoltre, l’uso di API private non è consentito nelle app del Mac App Store.
     - Se si usa il metodo **`processIdentifier`** , potrebbe essere vulnerabile
     - È preferibile usare **`xpc_dictionary_get_audit_token`** anziché **`xpc_connection_get_audit_token`**, poiché quest’ultimo potrebbe anche essere [vulnerabile in determinate situazioni](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Attacchi alle comunicazioni

Per ulteriori informazioni sull’attacco di riutilizzo del PID, consulta:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Per ulteriori informazioni sull’attacco **`xpc_connection_get_audit_token`** , consulta:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - Prevenzione degli attacchi di downgrade

Trustcache è un metodo difensivo introdotto nei dispositivi con Apple Silicon, che archivia un database dei CDHSAH dei binari Apple, in modo che possano essere eseguiti solo i binari consentiti e non modificati. Ciò impedisce l’esecuzione di versioni precedenti.

### <span class="translation-source-anchor" id="code-examples"></span>Esempi di codice

Il server implementerà questa **verifica** in una funzione chiamata **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

L'oggetto `NSXPCConnection` ha una proprietà **privata** **`auditToken`** (quella da usare, anche se un'API privata può cambiare) e una proprietà **pubblica** **`processIdentifier`** (che non dovrebbe essere usata per l'autenticazione).

Il processo che si connette potrebbe essere verificato con qualcosa del genere:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Se uno sviluppatore non vuole controllare la versione del client, potrebbe almeno verificare che il client non sia vulnerabile all'iniezione di processi:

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

Le costanti `cs_*` qui sopra sono i flag di firma del codice definiti in `osfmk/kern/cs_blobs.h` di XNU, quindi è possibile verificarle nel codice sorgente invece di indovinarle:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Apple Developer — Linguaggio dei requisiti di firma del codice](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (flag di firma del codice `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Falsificazione del token di audit XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
