# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Ukaguzi wa Mchakato Unaounganisha wa macOS XPC

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Ukaguzi wa Mchakato Unaounganisha wa XPC

Muunganisho unapoanzishwa na huduma ya XPC, seva hukagua ikiwa muunganisho huo unaruhusiwa. Hizi ndizo ukaguzi ambazo kwa kawaida hufanywa:

1. Hakikisha kuwa **mchakato unaounganisha umetiwa saini kwa cheti kilichotiwa saini na Apple** (kinachotolewa na Apple pekee).
   - Ikiwa hili **halijathibitishwa**, mshambuliaji anaweza kuunda **cheti bandia** kitakacholingana na ukaguzi mwingine wowote.
2. Hakikisha kuwa mchakato unaounganisha umetia saini kwa **cheti cha shirika** (uthibitishaji wa kitambulisho cha timu).
   - Ikiwa hili **halijathibitishwa**, **cheti chochote cha msanidi programu** kutoka Apple kinaweza kutumiwa kutia saini na kuunganisha kwenye huduma.
3. Hakikisha kuwa mchakato unaounganisha **una kitambulisho sahihi cha kifurushi**.
   - Ikiwa hili **halijathibitishwa**, zana yoyote **iliyotiwa saini na shirika hilo hilo** inaweza kutumiwa kuwasiliana na huduma ya XPC.
4. (4 au 5) Hakikisha kuwa mchakato unaounganisha una **nambari sahihi ya toleo la programu**.
   - Ikiwa hili **halijathibitishwa**, kiteja cha zamani kisicho salama na kilicho hatarini kwa udungaji wa michakato kinaweza kutumiwa kuunganisha kwenye huduma ya XPC hata kama ukaguzi mwingine umefanywa.
5. (4 au 5) Hakikisha kuwa mchakato unaounganisha una mazingira ya utekelezaji yaliyoimarishwa bila haki hatari (kama zile zinazoruhusu kupakia maktaba zozote au kutumia vigezo vya mazingira vya DYLD).
   1. Ikiwa hili **halijathibitishwa,** kiteja kinaweza kuwa **hatarini kwa udungaji wa msimbo**.
6. Hakikisha kuwa mchakato unaounganisha una **haki maalum** inayouruhusu kuunganisha kwenye huduma. Hili linatumika kwa programu-tendaji za Apple.
7. **Uthibitishaji** lazima **utegemee** **tokeni ya ukaguzi ya kiteja** kinachounganisha **badala ya** kitambulisho cha mchakato (**PID**), kwa kuwa njia ya kwanza huzuia **mashambulizi ya kutumia tena PID**.
   - Wasanidi programu **hawatumii mara nyingi mwito wa API wa tokeni ya ukaguzi** kwa kuwa ni **API ya faragha**, hivyo Apple inaweza **kuibadilisha** wakati wowote. Zaidi ya hayo, matumizi ya API za faragha hayaruhusiwi katika programu za Mac App Store.
     - Ikiwa mbinu ya **`processIdentifier`** itatumiwa, inaweza kuwa hatarini.
     - **`xpc_dictionary_get_audit_token`** inapaswa kutumiwa badala ya **`xpc_connection_get_audit_token`**, kwa kuwa ya pili inaweza pia kuwa [hatarini katika hali fulani](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Mashambulizi ya Mawasiliano

Kwa maelezo zaidi kuhusu shambulio la kutumia tena PID, angalia:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Kwa maelezo zaidi kuhusu shambulio la **`xpc_connection_get_audit_token`** , angalia:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - Kuzuia Mashambulizi ya Kushusha Toleo

Trustcache ni mbinu ya ulinzi iliyoletwa katika mashine za Apple Silicon inayohifadhi hifadhidata ya CDHSAH za programu-tendaji za Apple, ili programu-tendaji zisizobadilishwa na zinazoruhusiwa pekee ziweze kutekelezwa. Hii huzuia utekelezaji wa matoleo ya zamani.

### <span class="translation-source-anchor" id="code-examples"></span>Mifano ya Msimbo

Seva itatekeleza **uthibitishaji** huu katika chaguo za kukokotoa liitwalo **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Kipengee cha `NSXPCConnection` kina sifa **binafsi** ya **`auditToken`** (ile inayopaswa kutumika, ingawa API binafsi inaweza kubadilika) na sifa **ya umma** ya **`processIdentifier`** (ambayo haipaswi kutumika kwa uthibitishaji).

Mchakato unaounganisha unaweza kuthibitishwa kwa kitu kama hiki:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

Ikiwa msanidi programu hataki kuangalia toleo la mteja, anaweza angalau kuangalia kwamba mteja hawezi kushambuliwa kwa kudungwa kwa mchakato:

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

Konstanti za `cs_*` zilizo hapo juu ni alama za kutia saini msimbo zilizofafanuliwa katika `osfmk/kern/cs_blobs.h` ya XNU, kwa hivyo zinaweza kukaguliwa kwenye msimbo chanzo badala ya kubashiri:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Apple Developer — Lugha ya Mahitaji ya Kutia Saini Msimbo](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (alama za kutia saini msimbo za `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Kudanganya tokeni ya ukaguzi ya XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
