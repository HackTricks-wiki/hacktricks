# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Comprobación del proceso de conexión XPC en macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Comprobación del proceso de conexión XPC

Cuando se establece una conexión con un servicio XPC, el servidor comprueba si la conexión está permitida. Estas son las comprobaciones que suele realizar:

1. Comprobar si el **proceso que se conecta está firmado con un** certificado firmado por Apple (que solo emite Apple).
   - Si esto **no se verifica**, un atacante podría crear un **certificado falso** que supere cualquier otra comprobación.
2. Comprobar si el proceso que se conecta está firmado con el **certificado de la organización** (verificación del ID de equipo).
   - Si esto **no se verifica**, se puede usar **cualquier certificado de desarrollador** de Apple para firmar y conectarse al servicio.
3. Comprobar si el proceso que se conecta **contiene un ID de paquete válido**.
   - Si esto **no se verifica**, se podría usar cualquier herramienta **firmada por la misma organización** para interactuar con el servicio XPC.
4. (4 o 5) Comprobar si el proceso que se conecta tiene un **número de versión de software válido**.
   - Si esto **no se verifica**, se podría usar un cliente antiguo e inseguro, vulnerable a la inyección de procesos, para conectarse al servicio XPC incluso si se realizan las demás comprobaciones.
5. (4 o 5) Comprobar si el proceso que se conecta tiene el entorno de ejecución reforzado y carece de derechos peligrosos (como los que permiten cargar bibliotecas arbitrarias o usar variables de entorno DYLD).
   1. Si esto **no se verifica,** el cliente podría ser **vulnerable a la inyección de código**.
6. Comprobar si el proceso que se conecta tiene un **derecho** que le permita conectarse al servicio. Esto se aplica a los binarios de Apple.
7. La **verificación** debe **basarse** en el **token de auditoría del cliente** que se conecta **en lugar de** en su ID de proceso (**PID**), ya que el primero evita los **ataques de reutilización de PID**.
   - Los desarrolladores **rara vez usan la llamada a la API del token de auditoría** porque es **privada**, así que Apple podría **cambiarla** en cualquier momento. Además, el uso de API privadas no está permitido en las aplicaciones de Mac App Store.
     - Si se usa el método **`processIdentifier`** , podría ser vulnerable.
     - Se debería usar **`xpc_dictionary_get_audit_token`** en lugar de **`xpc_connection_get_audit_token`**, ya que este último también podría ser [vulnerable en ciertas situaciones](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Ataques a la comunicación

Para obtener más información sobre el ataque de reutilización de PID, consulta:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Para obtener más información sobre el ataque **`xpc_connection_get_audit_token`** , consulta:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache: prevención de ataques de degradación

Trustcache es un método defensivo introducido en los equipos Apple Silicon que almacena una base de datos de CDHSAH de los binarios de Apple para que solo se puedan ejecutar los binarios permitidos que no hayan sido modificados. Esto impide la ejecución de versiones degradadas.

### <span class="translation-source-anchor" id="code-examples"></span>Ejemplos de código

El servidor implementará esta **verificación** en una función llamada **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

El objeto `NSXPCConnection` tiene una propiedad **privada** **`auditToken`** (la que debe usarse, aunque una API privada puede cambiar) y una propiedad **pública** **`processIdentifier`** (que no debe usarse para la autenticación).

El proceso que se conecta podría verificarse con algo como:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Si un desarrollador no quiere comprobar la versión del cliente, al menos podría comprobar que el cliente no sea vulnerable a la inyección de procesos:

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

Las constantes `cs_*` anteriores son las marcas de firma de código definidas en `osfmk/kern/cs_blobs.h` de XNU, por lo que pueden comprobarse en el código fuente en lugar de adivinarlas:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [Apple Developer — Lenguaje de requisitos de firma de código](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (marcas de firma de código `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Suplantación del token de auditoría de XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
