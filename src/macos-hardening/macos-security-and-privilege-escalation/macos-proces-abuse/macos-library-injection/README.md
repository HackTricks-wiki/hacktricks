# <span class="translation-source-anchor" id="macos-library-injection"></span>macOS लाइब्रेरी इंजेक्शन

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> कोड **dyld का ओपन सोर्स है** और [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/) पर मिल सकता है, तथा इसे **इस तरह के URL** का उपयोग करके tar के रूप में डाउनलोड किया जा सकता है [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Dyld प्रक्रिया**

बाइनरी के अंदर Dyld लाइब्रेरी कैसे लोड करता है, यह यहाँ देखें:


{{#ref}}
macos-dyld-process.md
{{#endref}}

यह भी देखें: [Reflective Mach-O Loading](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

यह [**Linux पर LD_PRELOAD**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload) जैसा है। यह किसी चलाए जाने वाले प्रोसेस को पाथ से कोई विशिष्ट लाइब्रेरी लोड करने के लिए निर्दिष्ट करने देता है (यदि env var सक्षम हो)<sup>[[4]](#references)</sup>

इस तकनीक का **ASEP तकनीक के रूप में भी उपयोग किया जा सकता है** , क्योंकि इंस्टॉल किए गए हर एप्लिकेशन में "Info.plist" नाम की plist होती है, जो `LSEnvironmental` नाम की key के ज़रिए **पर्यावरणीय वेरिएबल असाइन** करने देती है।

> [!TIP]
> 2012 से **Apple ने शक्ति को बहुत कम कर दिया है** **`DYLD_INSERT_LIBRARIES`** की। किसी प्रोसेस को **प्रतिबंधित** माना जाता है—और तब `dyld` उसके environment से हर `DYLD_*` वेरिएबल हटा देता है—यदि इनमें से कोई भी बात लागू हो:
>
> - बाइनरी `setuid/setgid` है
> - Mach-O में **`__RESTRICT/__restrict`** सेक्शन है
> - बाइनरी पर hardened runtime के साथ हस्ताक्षर किए गए हैं और AMFI उसे "path/print variables" अनुमतियाँ नहीं देता, यानी उसमें [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables) नहीं है<sup>[[3]](#references)</sup>
>   - बाइनरी के **entitlements** यहाँ जाँचें: `codesign -dv --entitlements :- </path/to/bin>`
>
> मौजूदा `dyld` में इसका निर्णय अब केवल `dyld` नहीं करता: `ProcessConfig::Security::Security()` `amfi_check_dyld_policy_self()` के ज़रिए **AMFI** से पूछता है और फिर `pruneEnvVars()` को कॉल करता है। सटीक कोड का विवरण नीचे [`DYLD_*` env वेरिएबल हटाना](#prune-dyld_-env-variables) में दिया गया है।

### <span class="translation-source-anchor" id="library-validation"></span>लाइब्रेरी सत्यापन

भले ही बाइनरी **`DYLD_INSERT_LIBRARIES`** environment variable की अनुमति देता हो, लेकिन यदि वह लाइब्रेरी के हस्ताक्षर का सत्यापन करता है, तो कस्टम लाइब्रेरी लोड नहीं करेगा।

कस्टम लाइब्रेरी लोड करने के लिए, बाइनरी में **निम्नलिखित में से कोई एक entitlement** होना चाहिए:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

या बाइनरी में **सुरक्षित रनटाइम फ़्लैग** या **लाइब्रेरी सत्यापन फ़्लैग** **नहीं** होना चाहिए।

आप `codesign --display --verbose <bin>` **hardened runtime** की मौजूदगी जाँच सकते हैं—**`CodeDirectory`** में runtime flag को इस तरह जाँचकर: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

यदि लाइब्रेरी पर **बाइनरी वाले ही प्रमाणपत्र से हस्ताक्षर किए गए हों**, तो आप उसे लोड कर सकते हैं।

इसे (दुरुपयोग करके) इस्तेमाल करने का उदाहरण देखें और प्रतिबंधों की जाँच यहाँ करें:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>डायलीब हाईजैकिंग

> [!CAUTION]
> ध्यान रखें कि डायलीब हाईजैकिंग हमले करने पर **लाइब्रेरी वैलिडेशन के पिछले प्रतिबंध भी लागू होते हैं**।

Windows की तरह, macOS पर आप **डायलीब हाईजैक** करके **ऐप्लिकेशन से मनमाना कोड निष्पादित** करवा सकते हैं। एक सामान्य उपयोगकर्ता खाते से यह संभव नहीं हो सकता, क्योंकि किसी लाइब्रेरी को हाईजैक करने के लिए `.app` बंडल के अंदर लिखने हेतु TCC अनुमति की आवश्यकता हो सकती है।\
हालाँकि, **macOS** ऐप्लिकेशन जिस तरह लाइब्रेरी **लोड** करते हैं, वह Windows की तुलना में **अधिक प्रतिबंधित** है। मैलवेयर डेवलपर अब भी इस तकनीक का इस्तेमाल **छिपाव** के लिए कर सकते हैं, लेकिन विशेषाधिकार बढ़ाने के लिए इसका दुरुपयोग होने की संभावना बहुत कम है।

सबसे पहले, **यह अधिक आम** है कि **MacOS बाइनरी लोड की जाने वाली लाइब्रेरी का पूरा पथ दर्शाती हैं**। और दूसरा, **MacOS लाइब्रेरी के लिए कभी भी** **$PATH** फ़ोल्डरों में खोज नहीं करता।

इस कार्यक्षमता से संबंधित **कोड** का **मुख्य** हिस्सा **`ImageLoader::recursiveLoadLibraries`** में, `ImageLoader.cpp` के भीतर है।

लाइब्रेरी लोड करने के लिए macho बाइनरी में **4 अलग-अलग हेडर कमांड** इस्तेमाल किए जा सकते हैं:

- **`LC_LOAD_DYLIB`** कमांड डायलीब लोड करने का सामान्य कमांड है।
- **`LC_LOAD_WEAK_DYLIB`** कमांड पिछले कमांड की तरह काम करता है, लेकिन अगर डायलीब नहीं मिलती, तो निष्पादन बिना किसी त्रुटि के जारी रहता है।
- **`LC_REEXPORT_DYLIB`** कमांड किसी दूसरी लाइब्रेरी के प्रतीकों को प्रॉक्सी करता है (या फिर से निर्यात करता है)।
- **`LC_LOAD_UPWARD_DYLIB`** कमांड का इस्तेमाल तब किया जाता है जब दो लाइब्रेरी एक-दूसरे पर निर्भर हों (इसे _अपवर्ड डिपेंडेंसी_ कहा जाता है)।

हालाँकि, **डायलीब हाईजैकिंग के 2 प्रकार** हैं:

- **गायब वीक-लिंक्ड लाइब्रेरी**: इसका मतलब है कि ऐप्लिकेशन **LC_LOAD_WEAK_DYLIB** के साथ कॉन्फ़िगर की गई ऐसी लाइब्रेरी लोड करने की कोशिश करेगा जो मौजूद नहीं है। फिर, **अगर कोई हमलावर वहाँ डायलीब रखता है जहाँ उसके होने की अपेक्षा है, तो वह लोड हो जाएगी**।
  - लिंक का "वीक" होना यह दर्शाता है कि लाइब्रेरी न मिलने पर भी ऐप्लिकेशन चलता रहेगा।
  - इससे संबंधित **कोड** , `ImageLoaderMachO.cpp` के `ImageLoaderMachO::doGetDependentLibraries` फ़ंक्शन में है, जहाँ `lib->required` केवल तभी `false` होता है जब `LC_LOAD_WEAK_DYLIB` सत्य हो।
  - बाइनरी में **वीक-लिंक्ड लाइब्रेरी खोजें** (आगे आपको हाईजैकिंग लाइब्रेरी बनाने का उदाहरण मिलेगा):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **@rpath के साथ कॉन्फ़िगर**: Mach-O बाइनरी में **`LC_RPATH`** और **`LC_LOAD_DYLIB`** कमांड हो सकते हैं। इन कमांड के **मानों** के आधार पर, **लाइब्रेरी** को **अलग-अलग डायरेक्टरी** से **लोड** किया जाएगा।
  - **`LC_RPATH`** में बाइनरी द्वारा लाइब्रेरी लोड करने के लिए इस्तेमाल किए जाने वाले कुछ फ़ोल्डरों के पथ होते हैं।
  - **`LC_LOAD_DYLIB`** में लोड की जाने वाली विशिष्ट लाइब्रेरी का पथ होता है। इन पथों में **`@rpath`** हो सकता है, जिसे **`LC_RPATH`** के मानों से **बदल** दिया जाएगा। अगर **`LC_RPATH`** में कई पथ हैं, तो लोड की जाने वाली लाइब्रेरी खोजने के लिए उन सभी का इस्तेमाल किया जाएगा। उदाहरण:
    - यदि **`LC_LOAD_DYLIB`** में `@rpath/library.dylib` है और **`LC_RPATH`** में `/application/app.app/Contents/Framework/v1/` और `/application/app.app/Contents/Framework/v2/` हैं। `library.dylib` लोड करने के लिए दोनों फ़ोल्डर इस्तेमाल किए जाएंगे। यदि लाइब्रेरी `[...]/v1/` में मौजूद नहीं है और हमलावर उसे वहाँ रख सकता है, तो वह लाइब्रेरी को `[...]/v2/` से लोड करने की प्रक्रिया को हाइजैक कर सकता है, क्योंकि **`LC_LOAD_DYLIB`** में पाथ का क्रम अपनाया जाता है।
  - बाइनरी में **rpath पाथ और लाइब्रेरी ढूँढ़ें** : `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: यह उस डायरेक्टरी का **पाथ** है जिसमें **मुख्य एक्ज़ीक्यूटेबल फ़ाइल** मौजूद होती है।
>
> **`@loader_path`**: यह उस **डायरेक्टरी** का **पाथ** है जिसमें लोड कमांड वाली **Mach-O बाइनरी** मौजूद होती है।
>
> - एक्ज़ीक्यूटेबल में इस्तेमाल होने पर, **`@loader_path`** प्रभावी रूप से **`@executable_path`** के **समान** होता है।
> - **dylib** में इस्तेमाल होने पर, **`@loader_path`** **dylib** का **पाथ** देता है।

इस कार्यक्षमता का दुरुपयोग करके **विशेषाधिकार बढ़ाने** का तरीका उस दुर्लभ स्थिति में होगा, जब **ऐप्लिकेशन** **root** **द्वारा** चलाया जा रहा हो और कुछ **ढूँढ़ रहा** हो **ऐसे फ़ोल्डर में लाइब्रेरी ढूँढ़ रहा हो जहाँ हमलावर के पास लिखने की अनुमति हो।**

> [!TIP]
> ऐप्लिकेशन में **गुम लाइब्रेरी** ढूँढ़ने के लिए एक अच्छा **स्कैनर** है [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) या [**CLI संस्करण**](https://github.com/pandazheng/DylibHijack)।\
> इस तकनीक के बारे में **तकनीकी विवरणों वाली एक रिपोर्ट** [**यहाँ**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x) मिल सकती है।

**उदाहरण**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>सिम्बॉलिक लिंक वाला एक्ज़ीक्यूटेबल और App Translocation

डाउनलोड की गई डिस्क इमेज या ZIP से पहली बार लॉन्च करने पर, [App Translocation](../../macos-security-protections/macos-gatekeeper.md) आम तौर पर ऐप को एक रैंडम, केवल-पढ़ने योग्य स्थान से चलाता है। मूल बंडल के सापेक्ष पाथ से संदर्भित बाहरी फ़ाइलें तब उपलब्ध नहीं रहतीं।<sup>[[6]](#references)</sup> macOS 26 के एक प्रदर्शन में, `.app` के बजाय ऐप एक्ज़ीक्यूटेबल के **सिम्बॉलिक लिंक** को खोलने पर ऐप मूल डिस्क-इमेज पाथ से लॉन्च हुआ। इससे अन्यथा वैध हाइजैक के लिए बाहरी, सापेक्ष dylib स्थान पहुँच योग्य बना रहता है।<sup>[[5]](#references)</sup>

इस भिन्न तरीके को जाँचने के लिए, पहले किसी विश्वसनीय ऐप की पहचान करें जो सापेक्ष बाहरी dylib खोजता हो, और [लाइब्रेरी वैलिडेशन](#library-validation) की शर्तें जाँचें। हस्ताक्षरित ऐप में बदलाव न करें। संभावित dylib को उस पहले वाले पाथ पर रखें जहाँ लोडर खोज करेगा, फिर परीक्षण कंटेनर को पैकेज करने से पहले ऐप के `Contents/MacOS` एक्ज़ीक्यूटेबल का सापेक्ष सिम्बॉलिक लिंक बनाएँ। कंटेनर डाउनलोड और माउंट करने के बाद, Finder में उस सिम्बॉलिक लिंक को खोलें और प्रक्रिया का पाथ तथा लोड की गई इमेज देखें; `AppTranslocation` के अंतर्गत आने वाला पाथ बताता है कि बायपास नहीं हुआ। मेल खाते लाइब्रेरी संस्करणों और एक्सपोर्ट के लिए [हाइजैकर बनाने का उदाहरण](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) इस्तेमाल करें।<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

यह केवल ट्रांसलोकेशन से संबंधित है। Gatekeeper का आकलन, नोटराइज़ेशन और लाइब्रेरी वैलिडेशन अब भी ऐप या dylib को अस्वीकार कर सकते हैं; `ps` में `AppTranslocation` का न होना इस बात का प्रमाण नहीं है कि हाइजैकर लोड हुआ।<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Dlopen हाइजैकिंग

> [!CAUTION]
> ध्यान रखें कि Dlopen हाइजैकिंग हमलों को अंजाम देने पर **लाइब्रेरी वैलिडेशन के पिछले प्रतिबंध भी लागू होते हैं**।

**`man dlopen`** से:

- जब पथ में **स्लैश वर्ण नहीं होता** (यानी वह केवल एक लीफ़ नाम होता है), तो **dlopen() खोज करेगा**। यदि लॉन्च के समय **`$DYLD_LIBRARY_PATH`** सेट किया गया था, तो dyld सबसे पहले उस **डायरेक्टरी में देखेगा**। इसके बाद, यदि कॉलिंग mach-o फ़ाइल या मुख्य एक्ज़ीक्यूटेबल में **`LC_RPATH`** निर्दिष्ट है, तो dyld उन **डायरेक्टरियों में देखेगा**। इसके बाद, यदि प्रक्रिया **प्रतिबंधित नहीं है**, तो dyld **वर्तमान कार्यशील डायरेक्टरी** में खोज करेगा। अंत में, पुराने बाइनरी के लिए dyld कुछ वैकल्पिक स्थान आज़माएगा। यदि लॉन्च के समय **`$DYLD_FALLBACK_LIBRARY_PATH`** सेट किया गया था, तो dyld **उन डायरेक्टरियों में** खोजेगा; अन्यथा, dyld **`/usr/local/lib/`** में देखेगा (यदि प्रक्रिया प्रतिबंधित नहीं है), और फिर **`/usr/lib/`** में (यह जानकारी **`man dlopen`** से ली गई है)।
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(यदि प्रतिबंधित न हो)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (यदि प्रतिबंधित न हो)
  6. `/usr/lib/`

> [!CAUTION]
> यदि नाम में कोई स्लैश नहीं है, तो हाइजैक करने के 2 तरीके होंगे:
>
> - यदि कोई **`LC_RPATH`** **लिखने योग्य** है (लेकिन हस्ताक्षर की जाँच होती है, इसलिए इसके लिए बाइनरी का प्रतिबंधित न होना भी ज़रूरी है)
> - यदि बाइनरी **प्रतिबंधित नहीं है** , तो CWD से कुछ लोड करना संभव है (या बताए गए env वेरिएबल में से किसी का दुरुपयोग करना)

- जब पथ **फ़्रेमवर्क पथ जैसा दिखता है** (उदाहरण के लिए, `/stuff/foo.framework/foo`), यदि लॉन्च के समय **`$DYLD_FRAMEWORK_PATH`** सेट किया गया था, तो dyld सबसे पहले उस डायरेक्टरी में **फ़्रेमवर्क के आंशिक पथ** (उदाहरण के लिए, `foo.framework/foo`) को ढूँढ़ेगा। इसके बाद dyld **दिए गए पथ को ज्यों का त्यों** आज़माएगा (सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करके)। अंत में, पुराने बाइनरी के लिए dyld कुछ वैकल्पिक स्थान आज़माएगा। यदि लॉन्च के समय **`$DYLD_FALLBACK_FRAMEWORK_PATH`** सेट किया गया था, तो dyld उन डायरेक्टरियों में खोजेगा। अन्यथा, यह **`/Library/Frameworks`** में (macOS पर, यदि प्रक्रिया प्रतिबंधित न हो), और फिर **`/System/Library/Frameworks`** में खोजेगा।
  1. `$DYLD_FRAMEWORK_PATH`
  2. दिया गया पथ (यदि प्रतिबंधित न हो, तो सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करके)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (यदि प्रतिबंधित न हो)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> यदि यह फ़्रेमवर्क पथ है, तो इसे हाइजैक करने का तरीका होगा:
>
> - यदि प्रक्रिया **प्रतिबंधित नहीं है**, तो बताए गए env वेरिएबल के साथ **CWD से सापेक्ष पथ** का दुरुपयोग करना (भले ही दस्तावेज़ों में यह न बताया गया हो कि प्रतिबंधित प्रक्रिया में DYLD\_\* env वेरिएबल हटा दिए जाते हैं)

- जब पथ में **स्लैश हो, लेकिन वह फ़्रेमवर्क पथ न हो** (यानी dylib का पूरा या आंशिक पथ हो), तो dlopen() सबसे पहले (यदि सेट हो) **`$DYLD_LIBRARY_PATH`** में देखता है (पथ का लीफ़ भाग लेकर)। इसके बाद dyld **दिए गए पथ को आज़माता है** (सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करके (लेकिन केवल अप्रतिबंधित प्रक्रियाओं में))। अंत में, पुराने बाइनरी के लिए dyld कुछ वैकल्पिक स्थान आज़माएगा। यदि लॉन्च के समय **`$DYLD_FALLBACK_LIBRARY_PATH`** सेट किया गया था, तो dyld उन डायरेक्टरियों में खोजेगा; अन्यथा, dyld **`/usr/local/lib/`** में (यदि प्रक्रिया प्रतिबंधित न हो), और फिर **`/usr/lib/`** में देखेगा।
  1. `$DYLD_LIBRARY_PATH`
  2. दिया गया पथ (यदि प्रतिबंधित न हो, तो सापेक्ष पथों के लिए वर्तमान कार्यशील डायरेक्टरी का उपयोग करके)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (यदि अप्रतिबंधित)
  5. `/usr/lib/`

> [!CAUTION]
> यदि नाम में स्लैश हैं और यह कोई फ़्रेमवर्क नहीं है, तो इसे हाइजैक करने का तरीका होगा:
>
> - यदि बाइनरी **अप्रतिबंधित** है, तो CWD या `/usr/local/lib` से कुछ लोड करना संभव है (या बताए गए पर्यावरण वेरिएबल में से किसी का दुरुपयोग करना)

> [!TIP]
> ध्यान दें: **कोई** कॉन्फ़िगरेशन फ़ाइलें नहीं हैं जो **dlopen की खोज को नियंत्रित करें**।
>
> ध्यान दें: setuid/setgid एक्ज़ीक्यूटेबल या किसी अन्य प्रक्रिया जिसे AMFI प्रतिबंधित मानता है, उसके **`DYLD_*` वेरिएबल हटा दिए जाते हैं**, सभी पर्यावरण वेरिएबल नहीं। सिर्फ़ entitlements होने से यह प्रतिबंध लागू नहीं होता; [AMFI की छँटाई](#prune-dyld_-env-variables) और [लाइब्रेरी वैलिडेशन](#library-validation) को अलग-अलग जाँचें।<sup>[[1]](#references)</sup>
>
> ध्यान दें: Apple प्लेटफ़ॉर्म 32-बिट और 64-बिट लाइब्रेरी को मिलाने के लिए "यूनिवर्सल" फ़ाइलों का इस्तेमाल करते हैं। इसका मतलब है कि **32-बिट और 64-बिट के लिए अलग-अलग सर्च पाथ नहीं हैं**।
>
> ध्यान दें: Apple प्लेटफ़ॉर्म पर अधिकांश OS dylib को **dyld cache में मिला दिया जाता है** और वे डिस्क पर मौजूद नहीं होते। इसलिए, OS dylib मौजूद है या नहीं, यह पहले जाँचने के लिए **`stat()`** को कॉल करना **काम नहीं करेगा**। हालाँकि, **`dlopen_preflight()`** किसी संगत mach-o फ़ाइल को खोजने के लिए **`dlopen()`** जैसे ही चरणों का इस्तेमाल करता है।

**पाथ जाँचें**

आइए, निम्नलिखित कोड से सभी विकल्पों की जाँच करें:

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

यदि आप इसे कंपाइल और चलाते हैं, तो देख सकते हैं कि **हर लाइब्रेरी को कहाँ-कहाँ खोजा गया, लेकिन वह नहीं मिली**। साथ ही, आप **FS लॉग फ़िल्टर** कर सकते हैं:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>रिलेटिव पाथ हाइजैकिंग

यदि कोई **विशेषाधिकार-प्राप्त बाइनरी/ऐप** (जैसे SUID या शक्तिशाली एंटाइटलमेंट वाली कोई बाइनरी) **सापेक्ष पथ वाली लाइब्रेरी लोड कर रही है** (उदाहरण के लिए `@executable_path` या `@loader_path` का उपयोग करके) और उसमें **लाइब्रेरी वैलिडेशन अक्षम** है, संभव है कि बाइनरी को ऐसी जगह ले जाया जाए जहाँ हमलावर **रिलेटिव पाथ से लोड होने वाली लाइब्रेरी में बदलाव** कर सके, और उसका दुरुपयोग करके प्रक्रिया में कोड इंजेक्ट कर सके।

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>`DYLD_*` पर्यावरण वेरिएबल छाँटें

पुराने `dyld` रिलीज़ (`dyld2.cpp`) में यह निर्णय प्रक्रिया के भीतर `issetugid()`, `hasRestrictedSegment()` और `csops(CS_OPS_STATUS)` से लिया जाता था। **मौजूदा `dyld` में यह निर्णय AMFI को सौंपा गया है**, और इसका कोड `dyld/DyldProcessConfig.cpp` में `ProcessConfig::Security::Security()` के भीतर है:<sup>[[1]](#references)</sup>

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

- छँटाई केवल **macOS / Mac Catalyst / DriverKit** पर होती है — और केवल तभी, जब AMFI ने `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache` में से **कोई भी नहीं** दिया हो।
- AMFI क्वेरी को एक्ज़ीक्यूटेबल के अपने गुण दिए जाते हैं:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

जहाँ `isRestricted()` वस्तुतः `__RESTRICT` सेगमेंट की जाँच है (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

इसके बाद `pruneEnvVars()` उन **सभी** वेरिएबल को हटा देता है जिनके नाम `DYLD_` से शुरू होते हैं और `apple[]` पैरामीटर को आगे खिसका देता है, ताकि प्रतिबंधित प्रक्रिया की चाइल्ड प्रक्रियाओं को भी वे विरासत में न मिलें:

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
> व्यावहारिक परिणाम: **प्रक्रिया प्रतिबंधित होने पर `DYLD_*` हटा दिया जाता है** — जैसे setuid/setgid, `__RESTRICT/__restrict` सेक्शन, या hardened-runtime/entitled बाइनरी, जिन्हें AMFI path/print फ़्लैग देने से इनकार करता है। इसके बजाय, यदि प्रक्रिया में केवल **लाइब्रेरी वैलिडेशन** (`CS_REQUIRE_LV`) है, तो वेरिएबल बने रहते हैं, लेकिन जोड़ी गई dylib पर **वही Team ID** (या Apple की) से हस्ताक्षर होने चाहिए; इसलिए कोड वास्तव में लोड कराने के लिए आपको library-validation को अक्षम करने वाले entitlements में से एक की ज़रूरत होगी।

चूँकि अब फ़ैसला AMFI का है, किसी खास बाइनरी को क्या मिलेगा, यह जानने का सबसे तेज़ तरीका है कि AMFI किन चीज़ों के आधार पर फ़ैसला करता है—entitlements और signing flags—उन्हें देखना, न कि स्वयं `dyld` को:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>प्रतिबंध जाँचें

### <span class="translation-source-anchor" id="suid--sgid"></span>SUID और SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>`__RESTRICT` सेक्शन और `__restrict` सेगमेंट

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>सुरक्षित किया गया रनटाइम

Keychain में नया सर्टिफ़िकेट बनाएँ और बाइनरी पर हस्ताक्षर करने के लिए उसका उपयोग करें:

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
> ध्यान दें कि **`0x0(none)`** फ़्लैग के साथ हस्ताक्षरित बाइनरी पर भी चलाए जाने पर गतिशील रूप से **`CS_RESTRICT`** फ़्लैग लग सकता है, इसलिए यह तकनीक उन पर काम नहीं करेगी।
>
> आप जाँच सकते हैं कि किसी proc पर यह फ़्लैग लगा है या नहीं ([**csops यहाँ से प्राप्त करें**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> फिर जाँचें कि 0x800 फ़्लैग सक्षम है या नहीं।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (`isRestricted()` / `__RESTRICT` जाँच)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (प्रक्रिया स्टार्टअप और लाइब्रेरी इन्सर्शन)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — macOS पर Dylib Hijacking: समाप्त या अभी जारी?](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — वितरण के लिए Mac सॉफ़्टवेयर पैकेज करना](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
