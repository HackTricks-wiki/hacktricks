# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Verificação do processo de conexão XPC do macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Verificação do processo de conexão XPC

Quando uma conexão é estabelecida com um serviço XPC, o servidor verifica se a conexão é permitida. Estas são as verificações que normalmente realiza:

1. Verificar se o **processo que está se conectando está assinado com um** certificado assinado pela Apple (emitido somente pela Apple).
   - Se isso **não for verificado**, um invasor poderá criar um **certificado falso** para corresponder a qualquer outra verificação.
2. Verificar se o processo que está se conectando está assinado com o **certificado da organização** (verificação do ID da equipe).
   - Se isso **não for verificado**, **qualquer certificado de desenvolvedor** da Apple poderá ser usado para assinar e se conectar ao serviço.
3. Verificar se o processo que está se conectando **contém um ID de pacote válido**.
   - Se isso **não for verificado**, qualquer ferramenta **assinada pela mesma organização** poderá ser usada para interagir com o serviço XPC.
4. (4 ou 5) Verificar se o processo que está se conectando tem um **número de versão de software válido**.
   - Se isso **não for verificado**, um cliente antigo e inseguro, vulnerável à injeção de processos, poderá ser usado para se conectar ao serviço XPC, mesmo com as outras verificações em vigor.
5. (4 ou 5) Verificar se o processo que está se conectando tem o runtime reforçado, sem direitos perigosos (como os que permitem carregar bibliotecas arbitrárias ou usar variáveis de ambiente DYLD).
   1. Se isso **não for verificado** , o cliente poderá estar **vulnerável à injeção de código**.
6. Verificar se o processo que está se conectando tem um **direito** que lhe permite se conectar ao serviço. Isso se aplica a binários da Apple.
7. A **verificação** deve **se basear** no **token de auditoria do cliente** que está se conectando, **em vez** do ID do processo (**PID**), pois o primeiro impede **ataques de reutilização de PID**.
   - Os desenvolvedores **raramente usam a chamada de API do token de auditoria** , pois ela é **privada** e a Apple pode **alterá-la** a qualquer momento. Além disso, o uso de APIs privadas não é permitido em apps da Mac App Store.
     - Se o método **`processIdentifier`** for usado, poderá haver vulnerabilidade.
     - Deve-se usar **`xpc_dictionary_get_audit_token`** em vez de **`xpc_connection_get_audit_token`**, pois este último também pode ser [vulnerável em certas situações](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Ataques de comunicação

Para obter mais informações sobre o ataque de reutilização de PID, consulte:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Para obter mais informações sobre o ataque **`xpc_connection_get_audit_token`** , consulte:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache — prevenção de ataques de downgrade

O Trustcache é um método de defesa introduzido nos computadores com Apple Silicon. Ele armazena um banco de dados de CDHSAH dos binários da Apple, para que somente binários permitidos e não modificados possam ser executados. Isso impede a execução de versões antigas.

### <span class="translation-source-anchor" id="code-examples"></span>Exemplos de código

O servidor implementará essa **verificação** em uma função chamada **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

O objeto `NSXPCConnection` tem uma propriedade **privada** **`auditToken`** (a que deve ser usada, embora uma API privada possa mudar) e uma propriedade **pública** **`processIdentifier`** (que não deve ser usada para autenticação).

O processo que está se conectando poderia ser verificado com algo como:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Se um desenvolvedor não quiser verificar a versão do cliente, ele poderia pelo menos verificar se o cliente não está vulnerável à injeção de processos:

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

As constantes `cs_*` acima são os sinalizadores de assinatura de código definidos em `osfmk/kern/cs_blobs.h` do XNU, então podem ser consultadas no código-fonte em vez de serem deduzidas:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [Apple Developer — Linguagem de requisitos de assinatura de código](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (sinalizadores de assinatura de código `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Falsificação de token de auditoria do XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
