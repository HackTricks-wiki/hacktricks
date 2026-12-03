# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Vérification du processus de connexion XPC sous macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Vérification du processus de connexion XPC

Lorsqu’une connexion est établie à un service XPC, le serveur vérifie si elle est autorisée. Voici les vérifications qu’il effectue généralement :

1. Vérifier que le **processus de connexion est signé avec un** certificat signé par Apple (délivré uniquement par Apple).
   - Si cela **n’est pas vérifié**, un attaquant pourrait créer un **faux certificat** correspondant à n’importe quelle autre vérification.
2. Vérifier que le processus de connexion est signé avec le **certificat de l’organisation** (vérification de l’identifiant d’équipe).
   - Si cela **n’est pas vérifié**, **n’importe quel certificat de développeur** délivré par Apple peut être utilisé pour signer le processus et se connecter au service.
3. Vérifier que le processus de connexion **contient un identifiant de bundle approprié**.
   - Si cela **n’est pas vérifié**, n’importe quel outil **signé par la même organisation** pourrait être utilisé pour interagir avec le service XPC.
4. (4 ou 5) Vérifier que le processus de connexion possède un **numéro de version logicielle approprié**.
   - Si cela **n’est pas vérifié**, un ancien client non sécurisé, vulnérable à l’injection de processus, pourrait être utilisé pour se connecter au service XPC, même si les autres vérifications sont en place.
5. (4 ou 5) Vérifier que le processus de connexion utilise l’environnement d’exécution renforcé, sans droits dangereux (comme ceux qui permettent de charger des bibliothèques arbitraires ou d’utiliser des variables d’environnement DYLD).
   1. Si cela **n’est pas vérifié,** le client pourrait être **vulnérable à l’injection de code**.
6. Vérifier que le processus de connexion possède un **droit** qui l’autorise à se connecter au service. Cette vérification s’applique aux binaires Apple.
7. La **vérification** doit être **basée** sur le **jeton d’audit du client** qui se connecte **plutôt** que sur son identifiant de processus (**PID**), car le premier empêche les **attaques par réutilisation de PID**.
   - Les développeurs **utilisent rarement l’appel d’API du jeton d’audit** , car il est **privé** et Apple pourrait le **modifier** à tout moment. De plus, l’utilisation d’API privées n’est pas autorisée dans les apps du Mac App Store.
     - Si la méthode **`processIdentifier`** est utilisée, le système pourrait être vulnérable.
     - Il faut utiliser **`xpc_dictionary_get_audit_token`** plutôt que **`xpc_connection_get_audit_token`**, car cette dernière peut également être [vulnérable dans certaines situations](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Attaques contre les communications

Pour en savoir plus sur l’attaque par réutilisation de PID, consultez :


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Pour en savoir plus sur l’attaque **`xpc_connection_get_audit_token`** , consultez :


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache – Prévention des attaques par rétrogradation

Trustcache est une méthode défensive introduite sur les machines Apple Silicon. Elle stocke une base de données de CDHSAH des binaires Apple afin que seuls les binaires autorisés et non modifiés puissent être exécutés. Cela empêche l’exécution de versions rétrogradées.

### <span class="translation-source-anchor" id="code-examples"></span>Exemples de code

Le serveur implémentera cette **vérification** dans une fonction appelée **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

L’objet `NSXPCConnection` possède une propriété **privée** **`auditToken`** (celle qu’il faut utiliser, bien qu’une API privée puisse changer) et une propriété **publique** **`processIdentifier`** (qui ne doit pas être utilisée pour l’authentification).

Le processus qui se connecte pourrait être vérifié avec quelque chose comme ceci :<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Si un développeur ne veut pas vérifier la version du client, il peut au moins vérifier que le client n’est pas vulnérable à l’injection de processus :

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

Les constantes `cs_*` ci-dessus sont les indicateurs de signature de code définis dans `osfmk/kern/cs_blobs.h` de XNU ; on peut donc les vérifier dans le code source au lieu de les deviner :<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Apple Developer — Langage des exigences de signature de code](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (indicateurs de signature de code `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Usurpation du jeton d’audit XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
