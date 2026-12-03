# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Provera procesa povezivanja macOS XPC-a

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Provera procesa povezivanja XPC-a

Kada se uspostavi veza sa XPC servisom, server će proveriti da li je povezivanje dozvoljeno. Ovo su provere koje se obično obavljaju:

1. Proverite da li je **proces koji se povezuje potpisan sertifikatom koji je potpisao Apple** (koji izdaje isključivo Apple).
   - Ako ovo **nije potvrđeno**, napadač bi mogao da napravi **lažni sertifikat** koji bi zadovoljio sve ostale provere.
2. Proverite da li je proces koji se povezuje potpisan **sertifikatom organizacije** (provera ID-a tima).
   - Ako ovo **nije potvrđeno**, za potpisivanje i povezivanje sa servisom može da se koristi **bilo koji sertifikat programera** koji je izdao Apple.
3. Proverite da li proces koji se povezuje **sadrži ispravan ID paketa**.
   - Ako ovo **nije potvrđeno**, bilo koji alat **koji je potpisala ista organizacija** mogao bi da se koristi za interakciju sa XPC servisom.
4. (4 ili 5) Proverite da li proces koji se povezuje ima **ispravan broj verzije softvera**.
   - Ako ovo **nije potvrđeno**, za povezivanje sa XPC servisom mogao bi da se koristi stari, nebezbedni klijent ranjiv na ubacivanje procesa, čak i kada su ostale provere obavljene.
5. (4 ili 5) Proverite da li proces koji se povezuje koristi ojačano izvršno okruženje bez opasnih prava (kao što su ona koja dozvoljavaju učitavanje proizvoljnih biblioteka ili korišćenje promenljivih okruženja DYLD).
   1. Ako ovo **nije potvrđeno,** klijent bi mogao da bude **ranjiv na ubacivanje koda**
6. Proverite da li proces koji se povezuje ima **pravo** koje mu dozvoljava da se poveže sa servisom. Ovo se primenjuje na Apple binarne datoteke.
7. **Provera** mora da se **zasniva** na **revizorskom tokenu klijenta koji se povezuje** **umesto** na njegovom ID-u procesa (**PID**), jer prethodno sprečava **napade ponovnom upotrebom PID-a**.
   - Programeri **retko koriste poziv API-ja za revizorski token** zato što je **privatan**, pa bi Apple mogao da ga **promeni** u bilo kom trenutku. Pored toga, korišćenje privatnih API-ja nije dozvoljeno u aplikacijama za Mac App Store.
     - Ako se koristi metod **`processIdentifier`** , sistem bi mogao da bude ranjiv
     - Umesto **`xpc_dictionary_get_audit_token`** trebalo bi koristiti **`xpc_connection_get_audit_token`**, jer i poslednji može biti [ranjiv u određenim situacijama](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Napadi na komunikaciju

Više informacija o napadu ponovnom upotrebom PID-a potražite na:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Više informacija o napadu **`xpc_connection_get_audit_token`** potražite na:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache – sprečavanje napada vraćanjem na stariju verziju

Trustcache je odbrambeni mehanizam uveden na računarima sa Apple Silicon čipovima. On čuva bazu podataka CDHSAH podataka o Apple binarnim datotekama, tako da mogu da se izvršavaju samo dozvoljene i neizmenjene binarne datoteke. Time se sprečava izvršavanje starijih verzija.

### <span class="translation-source-anchor" id="code-examples"></span>Primeri koda

Server će implementirati ovu **proveru** u funkciji pod nazivom **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Objekat `NSXPCConnection` ima **privatno** svojstvo **`auditToken`** (ono koje treba koristiti, iako se privatni API može promeniti) i **javno** svojstvo **`processIdentifier`** (koje ne treba koristiti za autentifikaciju).

Proces koji uspostavlja vezu mogao bi da se proveri na primer ovako:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Ako programer ne želi da proverava verziju klijenta, mogao bi barem da proveri da klijent nije ranjiv na ubrizgavanje procesa:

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

Konstante `cs_*` navedene iznad su zastavice za potpisivanje koda definisane u XNU datoteci `osfmk/kern/cs_blobs.h`, pa se mogu proveriti u izvornom kodu umesto da se nagađaju:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [Apple Developer — jezik zahteva za potpisivanje koda](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (zastavice `CS_*` za potpisivanje koda)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — lažiranje XPC revizijskog tokena](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
