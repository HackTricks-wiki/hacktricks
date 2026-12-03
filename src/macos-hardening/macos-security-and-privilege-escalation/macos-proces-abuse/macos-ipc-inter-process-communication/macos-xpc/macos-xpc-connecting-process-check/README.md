# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Kontrola procesu łączącego się przez XPC w macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Kontrola procesu łączącego się przez XPC

Gdy zostanie nawiązane połączenie z usługą XPC, serwer sprawdzi, czy połączenie jest dozwolone. Zazwyczaj przeprowadza następujące kontrole:

1. Sprawdź, czy łączący się **proces jest podpisany certyfikatem podpisanym przez Apple** (wydawanym wyłącznie przez Apple).
   - Jeśli **nie zostanie to zweryfikowane**, osoba atakująca może utworzyć **fałszywy certyfikat** , który przejdzie dowolną inną kontrolę.
2. Sprawdź, czy łączący się proces jest podpisany **certyfikatem organizacji** (weryfikacja identyfikatora zespołu).
   - Jeśli **nie zostanie to zweryfikowane**, do podpisania i połączenia się z usługą można użyć **dowolnego certyfikatu deweloperskiego** wydanego przez Apple.
3. Sprawdź, czy łączący się proces **zawiera prawidłowy identyfikator pakietu**.
   - Jeśli **nie zostanie to zweryfikowane**, do komunikacji z usługą XPC można użyć dowolnego narzędzia **podpisanego przez tę samą organizację** .
4. (4 lub 5) Sprawdź, czy łączący się proces ma **prawidłowy numer wersji oprogramowania**.
   - Jeśli **nie zostanie to zweryfikowane**, do połączenia z usługą XPC można użyć starego, niezabezpieczonego klienta podatnego na wstrzykiwanie do procesu, nawet jeśli pozostałe kontrole są przeprowadzane.
5. (4 lub 5) Sprawdź, czy łączący się proces ma włączone wzmocnione środowisko uruchomieniowe i nie ma niebezpiecznych uprawnień (takich jak zezwalające na ładowanie dowolnych bibliotek lub używanie zmiennych środowiskowych DYLD).
   1. Jeśli **nie zostanie to zweryfikowane,** klient może być **podatny na wstrzykiwanie kodu**.
6. Sprawdź, czy łączący się proces ma **uprawnienie** umożliwiające mu połączenie się z usługą. Dotyczy to plików binarnych Apple.
7. **Weryfikacja** musi **opierać się** na **tokenie audytu klienta** nawiązującego połączenie, **a nie** na jego identyfikatorze procesu (**PID**), ponieważ to pierwsze zapobiega **atakom polegającym na ponownym użyciu PID**.
   - Deweloperzy **rzadko używają wywołania API tokenu audytu** , ponieważ jest ono **prywatne**, a Apple może je w każdej chwili **zmienić** . Ponadto używanie prywatnych interfejsów API jest niedozwolone w aplikacjach dostępnych w Mac App Store.
     - Użycie metody **`processIdentifier`** może wiązać się z podatnością.
     - Zamiast **`xpc_dictionary_get_audit_token`** należy użyć **`xpc_connection_get_audit_token`**, ponieważ ta ostatnia może być również [podatna na atak w określonych sytuacjach](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Ataki na komunikację

Więcej informacji o ataku polegającym na ponownym użyciu PID:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Więcej informacji o ataku **`xpc_connection_get_audit_token`** :


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache — zapobieganie atakom polegającym na obniżeniu wersji

Trustcache to mechanizm obronny wprowadzony w komputerach z układami Apple Silicon, który przechowuje bazę danych CDHSAH plików binarnych Apple, dzięki czemu można uruchamiać wyłącznie dozwolone, niezmodyfikowane pliki binarne. Zapobiega to uruchamianiu starszych wersji.

### <span class="translation-source-anchor" id="code-examples"></span>Przykłady kodu

Serwer zaimplementuje tę **weryfikację** w funkcji o nazwie **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Obiekt `NSXPCConnection` ma właściwość **prywatną** **`auditToken`** (tej należy używać, choć prywatne API może ulec zmianie) oraz właściwość **publiczną** **`processIdentifier`** (której nie należy używać do uwierzytelniania).

Proces łączący się można zweryfikować na przykład w następujący sposób:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Jeśli programista nie chce sprawdzać wersji klienta, może przynajmniej sprawdzić, czy klient nie jest podatny na wstrzyknięcie procesu:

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

Powyższe stałe `cs_*` to flagi podpisywania kodu zdefiniowane w pliku `osfmk/kern/cs_blobs.h` w XNU, więc można je sprawdzić w kodzie źródłowym, zamiast zgadywać:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Apple Developer — język wymagań podpisywania kodu](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (flagi podpisywania kodu `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — fałszowanie tokenu audytu XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
