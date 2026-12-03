# <span class="translation-source-anchor" id="objects-in-memory"></span>मेमोरी में ऑब्जेक्ट

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

CF* ऑब्जेक्ट CoreFoundation से आते हैं, जो `CFString`, `CFNumber` या `CFAllocator` जैसी 50 से अधिक ऑब्जेक्ट क्लास उपलब्ध कराता है।

ये सभी क्लास `CFRuntimeClass` क्लास के इंस्टेंस हैं। इसे कॉल करने पर `__CFRuntimeClassTable` का एक इंडेक्स मिलता है। CFRuntimeClass को [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html) में इस तरह परिभाषित किया गया है:

```objectivec
// Some comments were added to the original code

enum { // Version field constants
    _kCFRuntimeScannedObject =     (1UL << 0),
    _kCFRuntimeResourcefulObject = (1UL << 2),  // tells CFRuntime to make use of the reclaim field
    _kCFRuntimeCustomRefCount =    (1UL << 3),  // tells CFRuntime to make use of the refcount field
    _kCFRuntimeRequiresAlignment = (1UL << 4),  // tells CFRuntime to make use of the requiredAlignment field
};

typedef struct __CFRuntimeClass {
    CFIndex version;  // This is made a bitwise OR with the relevant previous flags

    const char *className; // must be a pure ASCII string, nul-terminated
    void (*init)(CFTypeRef cf);  // Initializer function
    CFTypeRef (*copy)(CFAllocatorRef allocator, CFTypeRef cf); // Copy function, taking CFAllocatorRef and CFTypeRef to copy
    void (*finalize)(CFTypeRef cf); // Finalizer function
    Boolean (*equal)(CFTypeRef cf1, CFTypeRef cf2); // Function to be called by CFEqual()
    CFHashCode (*hash)(CFTypeRef cf); // Function to be called by CFHash()
    CFStringRef (*copyFormattingDesc)(CFTypeRef cf, CFDictionaryRef formatOptions); // Provides a CFStringRef with a textual description of the object// return str with retain
    CFStringRef (*copyDebugDesc)(CFTypeRef cf);	// CFStringRed with textual description of the object for CFCopyDescription

#define CF_RECLAIM_AVAILABLE 1
    void (*reclaim)(CFTypeRef cf); // Or in _kCFRuntimeResourcefulObject in the .version to indicate this field should be used
                                    // It not null, it's called when the last reference to the object is released

#define CF_REFCOUNT_AVAILABLE 1
    // If not null, the following is called when incrementing or decrementing reference count
    uint32_t (*refcount)(intptr_t op, CFTypeRef cf); // Or in _kCFRuntimeCustomRefCount in the .version to indicate this field should be used
        // this field must be non-NULL when _kCFRuntimeCustomRefCount is in the .version field
        // - if the callback is passed 1 in 'op' it should increment the 'cf's reference count and return 0
        // - if the callback is passed 0 in 'op' it should return the 'cf's reference count, up to 32 bits
        // - if the callback is passed -1 in 'op' it should decrement the 'cf's reference count; if it is now zero, 'cf' should be cleaned up and deallocated (the finalize callback above will NOT be called unless the process is running under GC, and CF does not deallocate the memory for you; if running under GC, finalize should do the object tear-down and free the object memory); then return 0
        // remember to use saturation arithmetic logic and stop incrementing and decrementing when the ref count hits UINT32_MAX, or you will have a security bug
        // remember that reference count incrementing/decrementing must be done thread-safely/atomically
        // objects should be created/initialized with a custom ref-count of 1 by the class creation functions
        // do not attempt to use any bits within the CFRuntimeBase for your reference count; store that in some additional field in your CF object

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#define CF_REQUIRED_ALIGNMENT_AVAILABLE 1
    // If not 0, allocation of object must be on this boundary
    uintptr_t requiredAlignment; // Or in _kCFRuntimeRequiresAlignment in the .version field to indicate this field should be used; the allocator to _CFRuntimeCreateInstance() will be ignored in this case; if this is less than the minimum alignment the system supports, you'll get higher alignment; if this is not an alignment the system supports (e.g., most systems will only support powers of two, or if it is too high), the result (consequences) will be up to CF or the system to decide

} CFRuntimeClass;
```

## Objective-C

### <span class="translation-source-anchor" id="memory-sections-used"></span>उपयोग किए गए मेमोरी सेक्शन

Objective‑C रनटाइम द्वारा उपयोग किए जाने वाले अधिकांश डेटा निष्पादन के दौरान बदलते रहते हैं, इसलिए यह मेमोरी में Mach‑O के `__DATA` सेगमेंट परिवार के कई सेक्शन का उपयोग करता है। ऐतिहासिक रूप से, इनमें ये शामिल थे:

- `__objc_msgrefs` (`message_ref_t`): संदेश संदर्भ
- `__objc_ivar` (`ivar`): इंस्टेंस वेरिएबल
- `__objc_data` (`...`): परिवर्तनशील डेटा
- `__objc_classrefs` (`Class`): क्लास संदर्भ
- `__objc_superrefs` (`Class`): सुपरक्लास संदर्भ
- `__objc_protorefs` (`protocol_t *`): प्रोटोकॉल संदर्भ
- `__objc_selrefs` (`SEL`): सेलेक्टर संदर्भ
- `__objc_const` (`...`): क्लास का केवल-पढ़ने योग्य डेटा और अन्य (उम्मीद है) स्थिर डेटा
- `__objc_imageinfo` (`version, flags`): इमेज लोड करते समय उपयोग किया जाता है: वर्तमान संस्करण `0` है; फ़्लैग प्रीऑप्टिमाइज़्ड GC समर्थन आदि निर्दिष्ट करते हैं।
- `__objc_protolist` (`protocol_t *`): प्रोटोकॉल सूची
- `__objc_nlcatlist` (`category_t`): इस बाइनरी में परिभाषित नॉन-लेज़ी कैटेगरी का पॉइंटर
- `__objc_catlist` (`category_t`): इस बाइनरी में परिभाषित कैटेगरी का पॉइंटर
- `__objc_nlclslist` (`classref_t`): इस बाइनरी में परिभाषित नॉन-लेज़ी Objective‑C क्लास का पॉइंटर
- `__objc_classlist` (`classref_t`): इस बाइनरी में परिभाषित सभी Objective‑C क्लास के पॉइंटर

यह स्थिरांक संग्रहीत करने के लिए `__TEXT` सेगमेंट के कुछ सेक्शन का भी उपयोग करता है:

- `__objc_methname` (C‑String): मेथड नाम
- `__objc_classname` (C‑String): क्लास नाम
- `__objc_methtype` (C‑स्ट्रिंग): मेथड टाइप

आधुनिक macOS/iOS (विशेष रूप से Apple Silicon पर) Objective‑C/Swift मेटाडेटा को यहाँ भी रखते हैं:

- `__DATA_CONST`: अपरिवर्तनीय Objective‑C मेटाडेटा, जिसे प्रक्रियाओं के बीच केवल-पढ़ने के लिए साझा किया जा सकता है (उदाहरण के लिए, अब कई `__objc_*` सूचियाँ यहाँ रहती हैं)।
- `__AUTH` / `__AUTH_CONST`: ऐसे सेगमेंट जिनमें ऐसे पॉइंटर होते हैं जिन्हें arm64e पर लोड या उपयोग के समय प्रमाणित करना आवश्यक होता है (Pointer Authentication)। आपको पुराने `__la_symbol_ptr`/`__got` के बजाय `__AUTH_CONST` में `__auth_got` भी दिखाई देगा। इंस्ट्रूमेंटेशन या हुकिंग करते समय, आधुनिक बाइनरी में `__got` और `__auth_got`—दोनों प्रविष्टियों का ध्यान रखना याद रखें।

dyld प्री-ऑप्टिमाइज़ेशन (जैसे, selector uniquing और class/protocol precomputation) की पृष्ठभूमि तथा साझा कैश से आने पर इनमें से कई सेक्शन "पहले से ही फ़िक्स अप" क्यों होते हैं, यह जानने के लिए Apple के `objc-opt` स्रोत और dyld साझा कैश के नोट देखें। इससे यह प्रभावित होता है कि रनटाइम पर आप मेटाडेटा को कहाँ और कैसे पैच कर सकते हैं।

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>टाइप एन्कोडिंग

Objective‑C सरल और जटिल प्रकारों के selector और variable टाइप एन्कोड करने के लिए मैंगलिंग का उपयोग करता है:

- प्रिमिटिव प्रकार, प्रकार के नाम का पहला अक्षर इस्तेमाल करते हैं: `i` `int` के लिए, `c` `char` के लिए, `l` `long` के लिए... और unsigned होने पर बड़े अक्षर का उपयोग करते हैं (`L` `unsigned long` के लिए)।
- अन्य डेटा प्रकारों के लिए दूसरे अक्षर या प्रतीक इस्तेमाल होते हैं, जैसे `q` `long long` के लिए, `b` बिटफ़ील्ड के लिए, `B` बूलियन के लिए, `#` क्लास के लिए, `@` `id` के लिए, `*` `char *` के लिए, `^` सामान्य पॉइंटर के लिए और `?` अपरिभाषित के लिए।
- ऐरे, स्ट्रक्चर और यूनियन के लिए क्रमशः `[`, `{` और `(` इस्तेमाल होते हैं।

#### <span class="translation-source-anchor" id="example-method-declaration"></span>उदाहरण मेथड घोषणा

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

selector होगा `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>एन्कोडेड सिग्नेचर

- `id` को `@` के रूप में एन्कोड किया जाता है
- `char *` को `*` के रूप में एन्कोड किया जाता है

मेथड के लिए पूरा टाइप एन्कोडिंग है:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>विस्तृत विवरण

1. रिटर्न टाइप (`NSString *`): लंबाई 24 के साथ `@` के रूप में एन्कोड किया गया
2. `self` (ऑब्जेक्ट इंस्टेंस): `@` के रूप में एन्कोड किया गया, ऑफ़सेट 0 पर
3. `_cmd` (selector): `:` के रूप में एन्कोड किया गया, ऑफ़सेट 8 पर
4. पहला आर्ग्युमेंट (`char * input`): `*` के रूप में एन्कोड किया गया, ऑफ़सेट 16 पर
5. दूसरा तर्क (`NSDictionary * options`): `@` के रूप में एन्कोड किया गया, ऑफ़सेट 20 पर
6. तीसरा तर्क (`NSError ** error`): `^@` के रूप में एन्कोड किया गया, ऑफ़सेट 24 पर

सेलेक्टर और एन्कोडिंग से आप मेथड को फिर से बना सकते हैं।

### <span class="translation-source-anchor" id="classes"></span>क्लास

Objective‑C में क्लास, प्रॉपर्टी, मेथड पॉइंटर आदि वाले C स्ट्रक्चर होते हैं। [**सोर्स कोड**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html) में `objc_class` स्ट्रक्चर ढूँढ़ना संभव है:

```objectivec
struct objc_class : objc_object {
    // Class ISA;
    Class superclass;
    cache_t cache;             // formerly cache pointer and vtable
    class_data_bits_t bits;    // class_rw_t * plus custom rr/alloc flags

    class_rw_t *data() {
        return bits.data();
    }
    void setData(class_rw_t *newData) {
        bits.setData(newData);
    }

    void setInfo(uint32_t set) {
        assert(isFuture()  ||  isRealized());
        data()->setFlags(set);
    }
[...]
```

यह क्लास, क्लास के बारे में जानकारी दर्शाने के लिए `isa` फ़ील्ड के कुछ बिट्स का उपयोग करती है।

इसके बाद, इस स्ट्रक्चर में डिस्क पर संग्रहित `class_ro_t` स्ट्रक्चर का एक पॉइंटर होता है, जिसमें क्लास के गुण, जैसे उसका नाम, बेस मेथड, प्रॉपर्टी और इंस्टेंस वेरिएबल शामिल होते हैं। रनटाइम के दौरान, एक अतिरिक्त `class_rw_t` स्ट्रक्चर का उपयोग किया जाता है, जिसमें बदले जा सकने वाले मेथड, प्रोटोकॉल और प्रॉपर्टी के पॉइंटर होते हैं।

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>मेमोरी में ऑब्जेक्ट के आधुनिक निरूपण (arm64e, टैग किए गए पॉइंटर, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>नॉन-पॉइंटर `isa` और पॉइंटर ऑथेंटिकेशन (arm64e)

Apple Silicon और हाल के रनटाइम में Objective‑C का `isa` हमेशा रॉ क्लास पॉइंटर नहीं होता। arm64e पर यह एक पैक्ड स्ट्रक्चर होता है, जिसमें पॉइंटर ऑथेंटिकेशन कोड (PAC) भी हो सकता है। प्लैटफ़ॉर्म के आधार पर, इसमें `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` जैसे फ़ील्ड और स्वयं क्लास पॉइंटर (शिफ़्ट किया हुआ या साइन किया हुआ) शामिल हो सकते हैं। इसका अर्थ है कि Objective‑C ऑब्जेक्ट के पहले 8 बाइट को बिना सोचे-समझे डिरेफ़रेंस करने पर हमेशा मान्य `Class` पॉइंटर नहीं मिलेगा।<sup>[[2]](#references)</sup>

arm64e पर डीबग करते समय ध्यान रखने योग्य व्यावहारिक बातें:

- Objective‑C ऑब्जेक्ट को `po` से प्रिंट करते समय LLDB आम तौर पर आपके लिए PAC बिट हटा देता है, लेकिन रॉ पॉइंटर के साथ काम करते समय आपको ऑथेंटिकेशन मैन्युअल रूप से हटाना पड़ सकता है:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Mach‑O में कई फ़ंक्शन/डेटा पॉइंटर `__AUTH`/`__AUTH_CONST` में होंगे और उपयोग से पहले उन्हें ऑथेंटिकेट करना ज़रूरी है। यदि आप इंटरपोज़ या री-बाइंड कर रहे हैं (जैसे fishhook-शैली में), तो पुराने `__got` के अलावा `__auth_got` को भी संभालना सुनिश्चित करें।

भाषा/ABI गारंटियों और Clang/LLVM से उपलब्ध `<ptrauth.h>` इंट्रिन्सिक्स की विस्तृत जानकारी के लिए, इस पेज के अंत में दिया गया संदर्भ देखें।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>टैग किए गए पॉइंटर ऑब्जेक्ट

कुछ Foundation क्लास हीप एलोकेशन से बचने के लिए ऑब्जेक्ट का पेलोड सीधे पॉइंटर वैल्यू में एन्कोड करती हैं (टैग किए गए पॉइंटर)। प्लैटफ़ॉर्म के अनुसार इनका पता लगाने का तरीका अलग होता है (जैसे, arm64 पर सबसे महत्वपूर्ण बिट और x86_64 macOS पर सबसे कम महत्वपूर्ण बिट)। टैग किए गए ऑब्जेक्ट का मेमोरी में सामान्य `isa` नहीं होता; रनटाइम टैग बिट्स से क्लास का पता लगाता है।<sup>[[2]](#references)</sup> मनमानी `id` वैल्यू की जाँच करते समय:

- `isa` फ़ील्ड को सीधे पढ़ने के बजाय रनटाइम API का उपयोग करें: `object_getClass(obj)` / `[obj class]`.
- LLDB में, बस `po (id)0xADDR` लिखने पर टैग किए गए पॉइंटर इंस्टेंस सही ढंग से प्रिंट होंगे, क्योंकि क्लास का पता लगाने के लिए रनटाइम से परामर्श किया जाता है।

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Swift हीप ऑब्जेक्ट और मेटाडेटा

शुद्ध Swift क्लास भी ऐसे ऑब्जेक्ट होते हैं जिनके हेडर Swift मेटाडेटा की ओर संकेत करते हैं (Objective‑C `isa` की ओर नहीं)। बिना बदलाव किए सक्रिय Swift प्रक्रियाओं का निरीक्षण करने के लिए आप Swift टूलचेन के `swift-inspect` का उपयोग कर सकते हैं, जो रनटाइम मेटाडेटा पढ़ने के लिए Remote Mirror लाइब्रेरी का उपयोग करता है:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

मिश्रित Swift/ObjC ऐप्स को रिवर्स करते समय Swift हीप ऑब्जेक्ट और प्रोटोकॉल अनुरूपताओं का मानचित्र बनाने के लिए यह बहुत उपयोगी है।

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>रनटाइम निरीक्षण चीटशीट (LLDB / Frida)

### LLDB

- कच्चे पॉइंटर से ऑब्जेक्ट या क्लास प्रिंट करें:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- ब्रेकपॉइंट पर किसी ऑब्जेक्ट मेथड के `self` की ओर संकेत करने वाले पॉइंटर से Objective‑C क्लास का निरीक्षण करें:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Objective‑C मेटाडेटा वाले सेक्शन डंप करें (ध्यान दें: अब इनमें से कई `__DATA_CONST` / `__AUTH_CONST` में हैं):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- मेथड सूचियों को रिवर्स करते समय `class_ro_t` / `class_rw_t` तक पहुँचने के लिए किसी ज्ञात क्लास ऑब्जेक्ट की मेमोरी पढ़ें:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C और Swift)

Frida उच्च-स्तरीय रनटाइम ब्रिज उपलब्ध कराता है, जो बिना सिंबल के सक्रिय ऑब्जेक्ट खोजने और उन पर इंस्ट्रूमेंटेशन करने में बहुत उपयोगी हैं:

- क्लास और मेथड की गणना करें, रनटाइम पर वास्तविक क्लास नामों का पता लगाएँ और Objective‑C सिलेक्टरों को इंटरसेप्ट करें:

```js
if (ObjC.available) {
  // List a class' methods
  console.log(ObjC.classes.NSFileManager.$ownMethods);

  // Intercept and inspect arguments/return values
  const impl = ObjC.classes.NSFileManager['- fileExistsAtPath:isDirectory:'].implementation;
  Interceptor.attach(impl, {
    onEnter(args) {
      this.path = new ObjC.Object(args[2]).toString();
    },
    onLeave(retval) {
      console.log('fileExistsAtPath:', this.path, '=>', retval);
    }
  });
}
```

- Swift ब्रिज: Swift टाइप की गणना करें और Swift इंस्टेंस के साथ काम करें (इसके लिए Frida का हालिया संस्करण आवश्यक है; Apple Silicon लक्ष्यों पर यह बहुत उपयोगी है)।

---

## <span class="translation-source-anchor" id="references"></span>संदर्भ


- [1] [Clang/LLVM: पॉइंटर प्रमाणीकरण और ptrauth.h इंट्रिन्सिक्स (arm64e ABI)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Apple ओपन सोर्स - Objective-C रनटाइम `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
