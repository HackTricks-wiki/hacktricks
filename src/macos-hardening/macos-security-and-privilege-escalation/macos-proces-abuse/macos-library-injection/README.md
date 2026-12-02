# macOS Library Injection

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> **dyld का कोड ओपन सोर्स है** और इसे [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) पर पाया जा सकता है। **इस तरह के URL** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) से इसे tar फ़ाइल के रूप में डाउनलोड भी किया जा सकता है।

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld प्रक्रिया**

देखें कि Dyld बाइनरी के भीतर लाइब्रेरी कैसे लोड करता है:


{{#ref}}
macos-dyld-process.md
{{#endref}}

यह भी देखें: [Reflective Mach-O लोडिंग](../reflective-mach-o-loading.md)।

## **DYLD_INSERT_LIBRARIES**

यह Linux पर [**LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) जैसा है। इससे चलाए जाने वाले प्रोसेस को किसी निर्दिष्ट पथ से एक लाइब्रेरी लोड करने का निर्देश दिया जा सकता है (यदि पर्यावरण चर सक्षम हो)<sup>[[4]](#references)</sup>

इस तकनीक को **ASEP तकनीक के रूप में भी इस्तेमाल किया जा सकता है**, क्योंकि हर इंस्टॉल किए गए एप्लिकेशन में "Info.plist" नाम की एक plist होती है, जो `LSEnvironmental` नाम की कुंजी का उपयोग करके **पर्यावरण चर निर्धारित करने** की सुविधा देती है।

> [!TIP]
> 2012 से **Apple ने** **`DYLD_INSERT_LIBRARIES`** की क्षमता बहुत सीमित कर दी है। किसी प्रोसेस को **प्रतिबंधित** माना जाता है — और तब `dyld` उसके परिवेश से हर `DYLD_*` चर हटा देता है — यदि इनमें से कोई भी शर्त पूरी होती है:
>
> - बाइनरी `setuid/setgid` है
> - Mach-O में **`__RESTRICT/__restrict`** सेक्शन है
> - बाइनरी hardened runtime के साथ साइन की गई है और AMFI उसे "path/print variables" अनुमतियाँ नहीं देता, यानी उसमें [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup> नहीं है
>   - बाइनरी के **entitlements** इस कमांड से जाँचें: `codesign -dv --entitlements :- </path/to/bin>`
>
> वर्तमान `dyld` में इसका निर्णय अब केवल `dyld` से नहीं होता: `ProcessConfig::Security::Security()`, `amfi_check_dyld_policy_self()` के माध्यम से **AMFI** से पूछता है और फिर `pruneEnvVars()` को कॉल करता है। नीचे [`DYLD_*` पर्यावरण चर हटाना](#prune-dyld_-env-variables) में संबंधित कोड की विस्तार से जाँच की गई है।

### <span class="translation-source-anchor" id="library-validation"></span>लाइब्रेरी सत्यापन

भले ही बाइनरी **`DYLD_INSERT_LIBRARIES`** पर्यावरण चर की अनुमति देती हो, यदि वह लाइब्रेरी के हस्ताक्षर को सत्यापित करती है, तो कस्टम लाइब्रेरी लोड नहीं करेगी।

कस्टम लाइब्रेरी लोड करने के लिए बाइनरी में **निम्नलिखित entitlements में से कोई एक** होना आवश्यक है:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

या बाइनरी में **hardened runtime flag** या **library validation flag** **नहीं होना चाहिए**।

आप जाँच सकते हैं कि किसी बाइनरी में **hardened runtime** है या नहीं, इसके लिए `codesign --display --verbose <bin>` runtime फ़्लैग को **`CodeDirectory`** में जाँचें, जैसे: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

अगर कोई लाइब्रेरी **बाइनरी के समान सर्टिफ़िकेट से हस्ताक्षरित है**, तो आप उसे भी लोड कर सकते हैं।

इसका (दुरु)उपयोग कैसे करें, इसका एक उदाहरण और लागू प्रतिबंध यहाँ देखें:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib Hijacking

> [!CAUTION]
> याद रखें कि Dylib hijacking हमले करने के लिए **Library Validation के पहले बताए गए प्रतिबंध भी लागू होते हैं**।

Windows की तरह, macOS पर भी आप **dylibs को hijack** करके **applications से मनमाना code निष्पादित करवा** सकते हैं। किसी सामान्य user account से यह संभव नहीं भी हो सकता, क्योंकि किसी `.app` किसी लाइब्रेरी को hijack करने के लिए इस्तेमाल होने वाले bundle को TCC अनुमति की आवश्यकता हो सकती है।\
हालाँकि, **macOS** एप्लिकेशन जिस तरह लाइब्रेरी **लोड करते हैं**, वह Windows की तुलना में **अधिक प्रतिबंधित** है। Malware डेवलपर **गुप्त रूप से काम करने** के लिए अब भी इस तकनीक का उपयोग कर सकते हैं, लेकिन विशेषाधिकार बढ़ाने के लिए इसका दुरुपयोग सफल होने की संभावना बहुत कम है।

पहली बात, यह **अधिक सामान्य** है कि **MacOS बाइनरी लोड की जाने वाली लाइब्रेरी का पूरा पथ निर्दिष्ट करती हैं**। दूसरी बात, **MacOS कभी भी** लाइब्रेरी के लिए **$PATH** के फ़ोल्डरों में खोज नहीं करता।

इस कार्यक्षमता से संबंधित **कोड** का **मुख्य** भाग इसमें है **`ImageLoader::recursiveLoadLibraries`** में `ImageLoader.cpp`.

एक Mach-O बाइनरी लाइब्रेरी लोड करने के लिए **4 अलग-अलग header Commands** का उपयोग कर सकती है:

- **`LC_LOAD_DYLIB`** कमांड किसी dylib को लोड करने के लिए इस्तेमाल होने वाली सामान्य कमांड है।
- **`LC_LOAD_WEAK_DYLIB`** कमांड पिछले वाले की तरह काम करती है, लेकिन यदि dylib नहीं मिलती, तो निष्पादन बिना किसी त्रुटि के जारी रहता है।
- **`LC_REEXPORT_DYLIB`** कमांड किसी दूसरी लाइब्रेरी के symbols को प्रॉक्सी (या पुनः एक्सपोर्ट) करती है।
- **`LC_LOAD_UPWARD_DYLIB`** कमांड का उपयोग तब किया जाता है जब दो लाइब्रेरी एक-दूसरे पर निर्भर होती हैं (इसे _upward dependency_ कहा जाता है)।

हालाँकि, **dylib hijacking के 2 प्रकार** हैं:

- **गायब weak-linked लाइब्रेरीज़**: इसका मतलब है कि एप्लिकेशन **LC_LOAD_WEAK_DYLIB** के साथ कॉन्फ़िगर की गई ऐसी लाइब्रेरी को लोड करने का प्रयास करेगा जो मौजूद नहीं है। फिर, **यदि कोई हमलावर अपेक्षित स्थान पर एक dylib रख देता है, तो वह लोड हो जाएगी**।
  - लिंक के "weak" होने का मतलब है कि लाइब्रेरी न मिलने पर भी एप्लिकेशन चलता रहेगा।
  - इससे **संबंधित कोड** `ImageLoaderMachO::doGetDependentLibraries` फ़ंक्शन में, `ImageLoaderMachO.cpp` में है, जहाँ `lib->required` केवल तभी `false` होता है जब `LC_LOAD_WEAK_DYLIB` true हो।
  - बाइनरीज़ में **weak-linked लाइब्रेरीज़ खोजें** इस तरीके से (आगे आपको hijacking लाइब्रेरीज़ बनाने का एक उदाहरण मिलेगा):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath के साथ कॉन्फ़िगर किया गया**: Mach-O बाइनरी में **`LC_RPATH`** और **`LC_LOAD_DYLIB`** कमांड हो सकते हैं। इन कमांड के **मानों** के आधार पर, **लाइब्रेरी** **अलग-अलग डायरेक्टरी** से **लोड** की जाएँगी।
  - **`LC_RPATH`** में उन फ़ोल्डरों के पथ होते हैं जिनका उपयोग बाइनरी लाइब्रेरी लोड करने के लिए करती है।
  - **`LC_LOAD_DYLIB`** में लोड की जाने वाली विशिष्ट लाइब्रेरी के पथ होते हैं। इन पथों में **`@rpath`** हो सकता है, जिसे **`LC_RPATH`** के मानों से **बदल दिया जाएगा**। यदि **`LC_RPATH`** में कई पथ हैं, तो लोड की जाने वाली लाइब्रेरी को खोजने के लिए उन सभी का उपयोग किया जाएगा। उदाहरण:
    - यदि **`LC_LOAD_DYLIB`** में `@rpath/library.dylib` है और **`LC_RPATH`** में `/application/app.app/Contents/Framework/v1/` और `/application/app.app/Contents/Framework/v2/` हैं, तो `library.dylib` को लोड करने के लिए दोनों फ़ोल्डरों का उपयोग किया जाएगा। यदि लाइब्रेरी `[...]/v1/` में मौजूद नहीं है और हमलावर उसे वहाँ रख सकता है, तो वह `[...]/v2/` में मौजूद लाइब्रेरी की लोडिंग को हाईजैक कर सकता है, क्योंकि **`LC_LOAD_DYLIB`** में पथों के क्रम का पालन किया जाता है।
  - बाइनरी में **rpath पथ और लाइब्रेरी खोजें**: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: **मुख्य निष्पादन योग्य फ़ाइल** वाली डायरेक्टरी का **पथ** है।
>
> **`@loader_path`**: लोड कमांड वाले **Mach-O बाइनरी** की **डायरेक्टरी** का **पथ** है।
>
> - किसी निष्पादन योग्य फ़ाइल में उपयोग किए जाने पर, **`@loader_path`** प्रभावी रूप से **`@executable_path`** के **समान** होता है।
> - किसी **dylib** में उपयोग किए जाने पर, **`@loader_path`** उस **dylib** का **पथ** देता है।

इस कार्यक्षमता का दुरुपयोग करके **विशेषाधिकार बढ़ाने** का अवसर उस दुर्लभ स्थिति में मिलता है, जब **root** **द्वारा** **चलाया जा रहा** कोई **एप्लिकेशन** किसी **ऐसे फ़ोल्डर में लाइब्रेरी खोज रहा हो जहाँ हमलावर के पास लिखने की अनुमति हो।**

> [!TIP]
> एप्लिकेशन में **गायब लाइब्रेरी** खोजने के लिए एक अच्छा **स्कैनर** [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) है; इसका एक [**CLI संस्करण**](https://github.com/pandazheng/DylibHijack) भी है।\
> इस तकनीक के बारे में **तकनीकी विवरण वाली एक अच्छी रिपोर्ट** [**यहाँ**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) मिल सकती है।

**उदाहरण**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen हाईजैकिंग

> [!CAUTION]
> याद रखें कि Dlopen हाईजैकिंग हमले करने पर **पहले बताई गई Library Validation संबंधी पाबंदियाँ भी लागू होती हैं**।

**`man dlopen`** से:

- जब पथ में **स्लैश वर्ण नहीं होता** (यानी, वह केवल एक फ़ाइल नाम होता है), तो **dlopen() खोज करेगा**। यदि लॉन्च के समय **`$DYLD_LIBRARY_PATH`** सेट किया गया था, तो dyld पहले **उस डायरेक्टर**ी में खोजेगा। इसके बाद, यदि कॉल करने वाली mach-o फ़ाइल या मुख्य executable में **`LC_RPATH`** निर्दिष्ट है, तो dyld **उन** डायरेक्टरियों में खोजेगा। फिर, यदि प्रक्रिया **अप्रतिबंधित** है, तो dyld **वर्तमान कार्यशील डायरेक्टरी** में खोजेगा। अंत में, पुराने binaries के लिए dyld कुछ वैकल्पिक स्थानों पर खोजने का प्रयास करेगा। यदि लॉन्च के समय **`$DYLD_FALLBACK_LIBRARY_PATH`** सेट किया गया था, तो dyld **उन डायरेक्टरियों** में खोजेगा; अन्यथा, dyld **`/usr/local/lib/`** में खोजेगा (यदि प्रक्रिया अप्रतिबंधित है), और फिर **`/usr/lib/`** में (यह जानकारी **`man dlopen`** से ली गई थी)।
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(यदि अप्रतिबंधित हो)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (यदि अप्रतिबंधित हो)
  6. `/usr/lib/`

> [!CAUTION]
> यदि नाम में कोई स्लैश नहीं है, तो hijacking करने के 2 तरीके होंगे:
>
> - यदि कोई **`LC_RPATH`** **लिखने योग्य** है (लेकिन signature की जाँच होती है, इसलिए इसके लिए binary का अप्रतिबंधित होना भी आवश्यक है)
> - यदि binary **अप्रतिबंधित** है, तो CWD से कुछ लोड करना संभव है (या बताए गए env variables में से किसी एक का दुरुपयोग करना)

- जब पथ **framework पथ जैसा दिखता है** (उदाहरण के लिए, `/stuff/foo.framework/foo`), और लॉन्च के समय **`$DYLD_FRAMEWORK_PATH`** सेट किया गया था, तो dyld पहले उस डायरेक्टरी में **framework के आंशिक पथ** (उदाहरण के लिए, `foo.framework/foo`) को खोजेगा। इसके बाद, dyld **दिए गए पथ को बिना बदले** आज़माएगा (सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करते हुए)। अंत में, पुराने binaries के लिए dyld कुछ वैकल्पिक स्थानों पर खोजने का प्रयास करेगा। यदि लॉन्च के समय **`$DYLD_FALLBACK_FRAMEWORK_PATH`** सेट किया गया था, तो dyld उन डायरेक्टरियों में खोजेगा। अन्यथा, वह **`/Library/Frameworks`** में खोजेगा (macOS पर, यदि प्रक्रिया अप्रतिबंधित है), फिर **`/System/Library/Frameworks`** में।
  1. `$DYLD_FRAMEWORK_PATH`
  2. दिया गया पथ (यदि अप्रतिबंधित हो, तो सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करते हुए)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (यदि अप्रतिबंधित हो)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> यदि पथ framework का है, तो उसे hijack करने का तरीका यह होगा:
>
> - यदि प्रक्रिया **अप्रतिबंधित** है, तो **CWD से सापेक्ष पथ** या बताए गए env variables का दुरुपयोग करना (भले ही docs में यह नहीं कहा गया हो कि प्रक्रिया प्रतिबंधित होने पर DYLD\_\* env vars हटा दिए जाते हैं)

- जब path में **slash होता है, लेकिन वह framework path नहीं होता** (यानी dylib का पूरा path या आंशिक path), तो dlopen() पहले **`$DYLD_LIBRARY_PATH`** में खोजता है (यदि यह सेट हो; path के अंतिम भाग का उपयोग करके)। इसके बाद, dyld **दिए गए path को आज़माता है** (relative paths के लिए current working directory का उपयोग करके, लेकिन केवल unrestricted processes के लिए)। अंत में, पुराने binaries के लिए dyld fallback paths आज़माता है। यदि launch के समय **`$DYLD_FALLBACK_LIBRARY_PATH`** सेट था, तो dyld उन directories में खोजेगा; अन्यथा, dyld **`/usr/local/lib/`** में खोजेगा (यदि process unrestricted है), और फिर **`/usr/lib/`** में।
  1. `$DYLD_LIBRARY_PATH`
  2. दिया गया path (यदि process unrestricted है, तो relative paths के लिए current working directory का उपयोग करके)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (यदि process unrestricted है)
  5. `/usr/lib/`

> [!CAUTION]
> यदि नाम में slash हैं और वह framework नहीं है, तो उसे hijack करने का तरीका यह होगा:
>
> - यदि binary **unrestricted** है, तो CWD या `/usr/local/lib` से कुछ लोड करना संभव है (या उल्लिखित environment variables में से किसी एक का दुरुपयोग करके)

> [!TIP]
> नोट: **dlopen की खोज को नियंत्रित करने** के लिए **कोई** configuration files नहीं हैं।
>
> नोट: यदि main executable एक **set\[ug]id binary है या entitlements के साथ codesigned है**, तो **सभी environment variables को अनदेखा किया जाता है**, और केवल पूरा path इस्तेमाल किया जा सकता है (अधिक विस्तृत जानकारी के लिए [DYLD_INSERT_LIBRARIES पर लागू प्रतिबंध देखें](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions))
>
> नोट: Apple platforms 32-bit और 64-bit libraries को एक साथ रखने के लिए "universal" files का उपयोग करते हैं। इसका मतलब है कि **32-bit और 64-bit के लिए अलग-अलग search paths नहीं हैं**।
>
> नोट: Apple platforms पर OS की अधिकांश dylibs **dyld cache में समाहित होती हैं** और disk पर मौजूद नहीं होतीं। इसलिए, यह पहले से जाँचने के लिए कि कोई OS dylib मौजूद है या नहीं, **`stat()`** को कॉल करना **काम नहीं करेगा**। हालाँकि, **`dlopen_preflight()`** एक compatible mach-o file खोजने के लिए **`dlopen()`** जैसे ही चरणों का उपयोग करता है।

**Paths की जाँच करें**

आइए, निम्नलिखित code से सभी विकल्पों की जाँच करें:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

अगर आप इसे compile और execute करते हैं, तो आप देख सकते हैं कि **प्रत्येक library को कहाँ-कहाँ खोजने की कोशिश असफल रही**। इसके अलावा, आप **FS logs को filter** कर सकते हैं:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>रिलेटिव पाथ हाईजैकिंग

यदि कोई **विशेषाधिकार प्राप्त बाइनरी/ऐप** (जैसे SUID बाइनरी या शक्तिशाली entitlements वाली कोई बाइनरी) **रिलेटिव पाथ से लाइब्रेरी लोड कर रहा है** (उदाहरण के लिए `@executable_path` या `@loader_path` का उपयोग करके) और उसमें **Library Validation अक्षम है**, तो बाइनरी को ऐसी जगह ले जाना संभव हो सकता है जहाँ हमलावर **रिलेटिव पाथ से लोड की जाने वाली लाइब्रेरी को संशोधित कर सके** और इसका दुरुपयोग करके उस प्रोसेस में कोड इंजेक्ट कर सके।

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*` env variables को हटाना

पुराने `dyld` रिलीज़ (`dyld2.cpp`) में यह निर्णय उसी प्रोसेस के भीतर `issetugid()`, `hasRestrictedSegment()` और `csops(CS_OPS_STATUS)` के माध्यम से लिया जाता था। **वर्तमान `dyld` में यह निर्णय AMFI को सौंप दिया गया है**, और संबंधित कोड `ProcessConfig::Security::Security()` में, `dyld/DyldProcessConfig.cpp` के भीतर है:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

इससे दो बातें ध्यान देने योग्य हैं:

- Pruning केवल **macOS / Mac Catalyst / DriverKit** पर होती है — और वह भी तभी, जब AMFI ने `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` में से **कोई भी** प्रदान न किया हो।
- AMFI query को executable की अपनी properties दी जाती हैं:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

जहाँ `isRestricted()` वस्तुतः `__RESTRICT` सेगमेंट की जाँच (`mach_o/UnsafeHeader.cpp`) है:<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

`pruneEnvVars()` इसके बाद उन **सभी** variables को हटा देता है जिनके नाम `DYLD_` से शुरू होते हैं, और `apple[]` parameters को नीचे खिसका देता है, ताकि प्रतिबंधित process की child processes को भी वे विरासत में न मिलें:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> व्यावहारिक परिणाम: **प्रक्रिया प्रतिबंधित होने पर `DYLD_*` हटा दिया जाता है** — setuid/setgid, `__RESTRICT/__restrict` अनुभाग, या ऐसे hardened-runtime/entitled बाइनरी जिनके लिए AMFI path/print flags देने से इनकार करता है। इसके बजाय, यदि प्रक्रिया पर केवल **library validation** (`CS_REQUIRE_LV`) लागू है, तो वेरिएबल बने रहते हैं, लेकिन लोड की जाने वाली dylib को **उसी Team ID** (या Apple) से हस्ताक्षरित होना चाहिए। इसलिए वास्तव में अपना कोड लोड कराने के लिए आपको library validation अक्षम करने वाली किसी entitlement की आवश्यकता होगी।

चूँकि निर्णय अब AMFI करता है, यह जानने का सबसे तेज़ तरीका कि किसी बाइनरी को क्या अनुमति मिलेगी, स्वयं `dyld` को देखने के बजाय उन चीज़ों को देखना है जिनके आधार पर AMFI निर्णय करता है — entitlements और signing flags:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>प्रतिबंधों की जाँच

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>अनुभाग `__RESTRICT`, खंड `__restrict` के साथ

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### Hardened runtime

Keychain में एक नया प्रमाणपत्र बनाएँ और उससे बाइनरी पर हस्ताक्षर करें:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> ध्यान दें कि भले ही कुछ binaries **`0x0(none)`** flags के साथ signed हों, execute होने पर उन्हें गतिशील रूप से **`CS_RESTRICT`** flag मिल सकता है; इसलिए यह तकनीक उन पर काम नहीं करेगी।
>
> आप जाँच सकते हैं कि किसी proc में यह flag है या नहीं (यहाँ [**csops देखें**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> और फिर जाँचें कि फ़्लैग 0x800 सक्षम है या नहीं।

## <span class="translation-source-anchor" id="संदरभ"></span>References

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` की जाँच)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (प्रोसेस का आरंभ और लाइब्रेरी का सम्मिलन)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
