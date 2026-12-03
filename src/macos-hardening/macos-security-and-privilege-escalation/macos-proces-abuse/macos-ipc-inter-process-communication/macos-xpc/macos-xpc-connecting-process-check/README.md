# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>macOS XPC कनेक्टिंग प्रोसेस की जाँच

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>XPC कनेक्टिंग प्रोसेस की जाँच

जब किसी XPC सेवा से कनेक्शन स्थापित किया जाता है, तो सर्वर जाँचता है कि कनेक्शन की अनुमति है या नहीं। आम तौर पर वह ये जाँच करता है:

1. जाँचें कि कनेक्ट होने वाली **प्रोसेस पर Apple द्वारा हस्ताक्षरित** प्रमाणपत्र (जो केवल Apple जारी करता है) से हस्ताक्षर किए गए हैं या नहीं।
   - यदि इसका **सत्यापन नहीं किया जाता**, तो हमलावर किसी भी अन्य जाँच से मेल खाने वाला **नकली प्रमाणपत्र** बना सकता है।
2. जाँचें कि कनेक्ट होने वाली प्रोसेस पर **संगठन के प्रमाणपत्र** से हस्ताक्षर किए गए हैं या नहीं (टीम ID सत्यापन)।
   - यदि इसका **सत्यापन नहीं किया जाता**, तो Apple के **किसी भी डेवलपर प्रमाणपत्र** का उपयोग हस्ताक्षर करने और सेवा से कनेक्ट होने के लिए किया जा सकता है।
3. जाँचें कि कनेक्ट होने वाली प्रोसेस में **उचित बंडल ID** है या नहीं।
   - यदि इसका **सत्यापन नहीं किया जाता**, तो **उसी संगठन द्वारा हस्ताक्षरित** कोई भी टूल XPC सेवा के साथ इंटरैक्ट करने के लिए इस्तेमाल किया जा सकता है।
4. (4 या 5) जाँचें कि कनेक्ट होने वाली प्रोसेस में **उचित सॉफ़्टवेयर संस्करण संख्या** है या नहीं।
   - यदि इसका **सत्यापन नहीं किया जाता**, तो प्रोसेस इंजेक्शन के प्रति संवेदनशील पुराना, असुरक्षित क्लाइंट XPC सेवा से कनेक्ट होने के लिए इस्तेमाल किया जा सकता है, भले ही अन्य जाँचें लागू हों।
5. (4 या 5) जाँचें कि कनेक्ट होने वाली प्रोसेस में खतरनाक एंटाइटलमेंट (जैसे मनमानी लाइब्रेरी लोड करने या DYLD env vars का उपयोग करने की अनुमति देने वाले एंटाइटलमेंट) के बिना हार्डन्ड रनटाइम है या नहीं।
   1. यदि इसका **सत्यापन नहीं किया जाता,** तो क्लाइंट **कोड इंजेक्शन के प्रति संवेदनशील** हो सकता है।
6. जाँचें कि कनेक्ट होने वाली प्रोसेस के पास ऐसी **एंटाइटलमेंट** है या नहीं जो उसे सेवा से कनेक्ट होने की अनुमति देती है। यह Apple बाइनरी पर लागू होता है।
7. **सत्यापन** कनेक्ट हो रहे **क्लाइंट के ऑडिट टोकन** पर **आधारित** होना चाहिए, न कि उसकी प्रोसेस ID **पर** (**PID**), क्योंकि पहला तरीका **PID के दोबारा उपयोग के हमलों** को रोकता है।
   - डेवलपर शायद ही कभी **ऑडिट टोकन** API कॉल का उपयोग करते हैं, क्योंकि यह **निजी** है, इसलिए Apple इसे कभी भी **बदल** सकता है। इसके अतिरिक्त, Mac App Store ऐप्स में निजी API का उपयोग करने की अनुमति नहीं है।
     - यदि **`processIdentifier`** विधि का उपयोग किया जाता है, तो यह असुरक्षित हो सकती है।
     - **`xpc_dictionary_get_audit_token`** का उपयोग **`xpc_connection_get_audit_token`** के बजाय किया जाना चाहिए, क्योंकि बाद वाला कुछ स्थितियों में [असुरक्षित भी हो सकता है](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)।<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>संचार पर हमले

PID के दोबारा उपयोग के हमले के बारे में अधिक जानकारी के लिए देखें:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

**`xpc_connection_get_audit_token`** हमले के बारे में अधिक जानकारी के लिए देखें:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache - डाउनग्रेड हमलों की रोकथाम

Trustcache Apple Silicon मशीनों में शुरू की गई एक रक्षात्मक विधि है, जो Apple बाइनरी के CDHSAH का डेटाबेस संग्रहीत करती है, ताकि केवल अनुमत और संशोधित न की गई बाइनरी ही निष्पादित की जा सकें। इससे डाउनग्रेड किए गए संस्करणों का निष्पादन रुकता है।

### <span class="translation-source-anchor" id="code-examples"></span>कोड उदाहरण

सर्वर इस **सत्यापन** को **`shouldAcceptNewConnection`** नामक फ़ंक्शन में लागू करेगा।

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

`NSXPCConnection` ऑब्जेक्ट में एक **निजी** **`auditToken`** प्रॉपर्टी है (जिसका इस्तेमाल किया जाना चाहिए, हालाँकि निजी API बदल सकता है) और एक **सार्वजनिक** **`processIdentifier`** प्रॉपर्टी है (जिसका इस्तेमाल प्रमाणीकरण के लिए नहीं किया जाना चाहिए)।

कनेक्ट हो रही प्रक्रिया को कुछ इस तरह सत्यापित किया जा सकता है:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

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

अगर डेवलपर क्लाइंट का संस्करण जाँचना नहीं चाहता, तो कम-से-कम यह जाँच सकता है कि क्लाइंट प्रोसेस इंजेक्शन के प्रति संवेदनशील न हो:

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

ऊपर दिए गए `cs_*` कॉन्स्टेंट, XNU के `osfmk/kern/cs_blobs.h` में परिभाषित कोड-साइनिंग फ़्लैग हैं, इसलिए उनका अनुमान लगाने के बजाय स्रोत में देखकर सत्यापन किया जा सकता है:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Apple Developer — कोड साइनिंग रिक्वायरमेंट भाषा](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (`CS_*` कोड-साइनिंग फ़्लैग)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — XPC ऑडिट टोकन स्पूफ़िंग](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
