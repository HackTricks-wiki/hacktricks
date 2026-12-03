# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>macOS XPC Bağlanan Süreç Denetimi

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC Bağlanan Süreç Denetimi

Bir XPC hizmetine bağlantı kurulduğunda sunucu, bağlantıya izin verilip verilmediğini denetler. Genellikle şu kontrolleri yapar:

1. Bağlanan **sürecin Apple tarafından imzalanmış bir** sertifikayla (yalnızca Apple'ın verdiği) imzalanıp imzalanmadığını denetler.
   - Bu **doğrulanmazsa** bir saldırgan, diğer tüm denetimleri geçebilecek **sahte bir sertifika** oluşturabilir.
2. Bağlanan sürecin **kuruluşun sertifikasıyla** imzalanıp imzalanmadığını denetler (takım kimliği doğrulaması).
   - Bu **doğrulanmazsa** hizmetle bağlantı kurmak için Apple tarafından verilen **herhangi bir geliştirici sertifikası** kullanılabilir.
3. Bağlanan sürecin **geçerli bir paket kimliği içerip içermediğini** denetler.
   - Bu **doğrulanmazsa** **aynı kuruluş tarafından imzalanmış** herhangi bir araç, XPC hizmetiyle etkileşim kurmak için kullanılabilir.
4. (4 veya 5) Bağlanan sürecin **geçerli bir yazılım sürüm numarasına** sahip olup olmadığını denetler.
   - Bu **doğrulanmazsa** diğer denetimler yapılmış olsa bile, süreç enjeksiyonuna karşı savunmasız eski ve güvensiz bir istemci XPC hizmetine bağlanmak için kullanılabilir.
5. (4 veya 5) Bağlanan sürecin, rastgele kitaplıkların yüklenmesine veya DYLD ortam değişkenlerinin kullanılmasına izin verenler gibi tehlikeli yetkilere sahip olmayan, sıkılaştırılmış çalışma zamanına sahip olup olmadığını denetler.
   1. Bu **doğrulanmazsa** istemci **kod enjeksiyonuna karşı savunmasız** olabilir.
6. Bağlanan sürecin hizmete bağlanmasına izin veren bir **yetkiye** sahip olup olmadığını denetler. Bu, Apple ikili dosyaları için geçerlidir.
7. **Doğrulama** , işlem kimliği yerine bağlanan **istemcinin denetim belirtecine** **dayanmalı** **yerine** işlem kimliği (**PID**) çünkü ilki **PID'nin yeniden kullanım saldırılarını** önler.
   - Geliştiriciler, **denetim belirteci API çağrısını nadiren kullanır** ; çünkü bu API **gizlidir** ve Apple tarafından herhangi bir zamanda **değiştirilebilir** . Ayrıca Mac App Store uygulamalarında gizli API kullanımı yasaktır.
     - **`processIdentifier`** yöntemi kullanılırsa güvenlik açığına neden olabilir.
     - **`xpc_dictionary_get_audit_token`** , **`xpc_connection_get_audit_token`** yerine kullanılmalıdır; çünkü ikincisi de [bazı durumlarda güvenlik açığına neden olabilir](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>İletişim Saldırıları

PID'nin yeniden kullanım saldırısı hakkında daha fazla bilgi için şuraya bakın:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

**`xpc_connection_get_audit_token`** saldırısı hakkında daha fazla bilgi için şuraya bakın:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - Sürüm Düşürme Saldırılarını Önleme

Trustcache, Apple Silicon makinelerde kullanıma sunulan ve Apple ikili dosyalarının CDHSAH veritabanını saklayan bir savunma yöntemidir; böylece yalnızca izin verilen, değiştirilmemiş ikili dosyalar çalıştırılabilir. Bu yöntem, sürümü düşürülmüş sürümlerin çalıştırılmasını önler.

### <span class="translation-source-anchor" id="code-examples"></span>Kod Örnekleri

Sunucu bu **doğrulamayı** **`shouldAcceptNewConnection`** adlı bir işlevde gerçekleştirecektir.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

`NSXPCConnection` nesnesinin **private** **`auditToken`** özelliği vardır (kullanılması gereken özellik budur; ancak özel bir API değişebilir) ve bir **public** **`processIdentifier`** özelliği vardır (kimlik doğrulama için kullanılmamalıdır).

Bağlanan süreç şu şekilde bir yöntemle doğrulanabilir:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Bir geliştirici istemcinin sürümünü denetlemek istemiyorsa, en azından istemcinin süreç enjeksiyonuna karşı savunmasız olmadığını denetleyebilir:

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

Yukarıdaki `cs_*` sabitleri, XNU'nun `osfmk/kern/cs_blobs.h` dosyasında tanımlanan kod imzalama bayraklarıdır; bu nedenle tahmin etmek yerine kaynak koddan doğrulanabilirler:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [Apple Developer — Kod İmzalama Gereksinimi Dili](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (`CS_*` kod imzalama bayrakları)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — XPC denetim belirteci sahteciliği](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
