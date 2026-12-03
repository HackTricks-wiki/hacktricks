# <span class="translation-source-anchor" id="kernel-race-condition-exploitation-via-object-manager-slow-paths"></span>ऑब्जेक्ट मैनेजर के धीमे पथों के ज़रिए कर्नेल रेस कंडीशन का शोषण

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="why-stretching-the-race-window-matters"></span>रेस विंडो को बढ़ाना क्यों मायने रखता है

Windows कर्नेल के कई LPE पारंपरिक तरीके का अनुसरण करते हैं `check_state(); NtOpenX("name"); privileged_action();`. आधुनिक हार्डवेयर पर, ठंडा `NtOpenEvent`/`NtOpenSection` एक छोटा नाम लगभग 2 µs में हल करता है, जिससे सुरक्षित कार्रवाई होने से पहले जाँची गई स्थिति को बदलने के लिए लगभग कोई समय नहीं बचता। चरण 2 में Object Manager Namespace (OMNS) लुकअप को जानबूझकर दसियों माइक्रोसेकंड तक खींचकर, हमलावर को अन्यथा अनिश्चित रेस लगातार जीतने के लिए पर्याप्त समय मिल जाता है—और इसके लिए हज़ारों प्रयासों की ज़रूरत नहीं पड़ती।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="object-manager-lookup-internals-in-a-nutshell"></span>संक्षेप में Object Manager लुकअप की आंतरिक कार्यप्रणाली

* **OMNS संरचना** – `\BaseNamedObjects\Foo` जैसे नामों को डायरेक्टरी-दर-डायरेक्टरी हल किया जाता है। हर घटक के लिए कर्नेल को एक *Object Directory* ढूँढ़कर खोलनी होती है और Unicode स्ट्रिंग की तुलना करनी होती है। रास्ते में प्रतीकात्मक लिंक (जैसे, ड्राइव अक्षर) से होकर भी गुज़रना पड़ सकता है।
* **UNICODE_STRING की सीमा** – OM पथ एक `UNICODE_STRING` में रखे जाते हैं, जिसका `Length` 16-बिट का मान होता है। अधिकतम सीमा 65 535 बाइट (32 767 UTF-16 कोडपॉइंट) है। `\BaseNamedObjects\` जैसे प्रीफ़िक्स के साथ भी, हमलावर के नियंत्रण में लगभग 32 000 अक्षर रहते हैं।
* **हमलावर के लिए आवश्यक शर्तें** – कोई भी उपयोगकर्ता `\BaseNamedObjects` जैसी लिखने योग्य डायरेक्टरी के भीतर ऑब्जेक्ट बना सकता है। जब असुरक्षित कोड भीतर के किसी नाम का उपयोग करता है, या ऐसे प्रतीकात्मक लिंक का अनुसरण करता है जो वहाँ पहुँचता है, तो हमलावर बिना किसी विशेष विशेषाधिकार के लुकअप की गति नियंत्रित कर सकता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-1--single-maximal-component"></span>धीमा करने की तकनीक #1 – एक अधिकतम लंबाई वाला घटक

किसी घटक को हल करने की लागत मोटे तौर पर उसकी लंबाई के साथ रैखिक रूप से बढ़ती है, क्योंकि कर्नेल को पैरेंट डायरेक्टरी की हर एंट्री के विरुद्ध Unicode तुलना करनी होती है। 32 kB लंबा नाम वाला इवेंट बनाने से Windows 11 24H2 पर `NtOpenEvent` की विलंबता तुरंत लगभग 2 µs से बढ़कर लगभग 35 µs हो जाती है (Snapdragon X Elite परीक्षण प्लेटफ़ॉर्म)।

```cpp
std::wstring path;
while (path.size() <= 32000) {
    auto result = RunTest(L"\\BaseNamedObjects\\A" + path, 1000);
    printf("%zu,%f\n", path.size(), result);
    path += std::wstring(500, 'A');
}
```

*व्यावहारिक सुझाव*

- किसी भी नामित कर्नेल ऑब्जेक्ट (इवेंट, सेक्शन, सेमाफ़ोर…) का उपयोग करके लंबाई की सीमा तक पहुँचा जा सकता है।
- प्रतीकात्मक लिंक या रीपार्स पॉइंट छोटे “पीड़ित” नाम को इस विशाल घटक की ओर भेज सकते हैं, जिससे धीमापन बिना दिखाई दिए लागू होता है।
- चूँकि सब कुछ उपयोगकर्ता द्वारा लिखे जा सकने वाले नेमस्पेस में रहता है, इसलिए पेलोड मानक उपयोगकर्ता इंटेग्रिटी स्तर से काम करता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-2--deep-recursive-directories"></span>धीमा करने की तकनीक #2 – गहरी पुनरावर्ती डायरेक्टरियाँ

इससे अधिक आक्रामक तरीके में हज़ारों डायरेक्टरियों की एक शृंखला बनाई जाती है (`\BaseNamedObjects\A\A\...\X`)। हर स्तर पर डायरेक्टरी समाधान लॉजिक (ACL जाँच, हैश लुकअप, रेफ़रेंस काउंटिंग) सक्रिय होता है, इसलिए प्रति-स्तर विलंबता एकल स्ट्रिंग तुलना से अधिक होती है। लगभग 16 000 स्तरों पर (जिसकी सीमा उसी `UNICODE_STRING` आकार से तय होती है), प्रायोगिक समय लंबे एकल घटकों से हासिल 35 µs की सीमा को पार कर जाता है।

```cpp
ScopedHandle base_dir = OpenDirectory(L"\\BaseNamedObjects");
HANDLE last_dir = base_dir.get();
std::vector<ScopedHandle> dirs;
for (int i = 0; i < 16000; i++) {
    dirs.emplace_back(CreateDirectory(L"A", last_dir));
    last_dir = dirs.back().get();
    if ((i % 500) == 0) {
        auto result = RunTest(GetName(last_dir) + L"\\X", iterations);
        printf("%d,%f\n", i + 1, result);
    }
}
```

Tips:

* अगर पैरेंट डायरेक्टरी डुप्लिकेट नाम अस्वीकार करने लगे, तो हर स्तर पर अक्षर बदलते रहें (`A/B/C/...`)।
* शोषण के बाद शृंखला को साफ़-सुथरे ढंग से हटाने और नेमस्पेस को अव्यवस्थित होने से बचाने के लिए हैंडल की एक ऐरे रखें।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="slowdown-primitive-3--shadow-directories-hash-collisions--symlink-reparses-minutes-instead-of-microseconds"></span>धीमा करने की तकनीक #3 – शैडो डायरेक्टरियाँ, हैश टकराव और सिमलिंक रीपार्स (माइक्रोसेकंड के बजाय मिनट)

ऑब्जेक्ट डायरेक्टरियाँ **शैडो डायरेक्टरियों** (फ़ॉलबैक लुकअप) और एंट्री के लिए बकेट-आधारित हैश टेबल का समर्थन करती हैं। `UNICODE_STRING` की लंबाई पार किए बिना धीमेपन को कई गुना बढ़ाने के लिए, इन दोनों का और 64-घटक वाली प्रतीकात्मक-लिंक रीपार्स सीमा का दुरुपयोग करें:

1. `\BaseNamedObjects` के अंतर्गत दो डायरेक्टरी बनाएँ, जैसे `A` (शैडो) और `A\A` (लक्ष्य)। दूसरी डायरेक्टरी को पहली को शैडो डायरेक्टरी के रूप में इस्तेमाल करके बनाएँ (`NtCreateDirectoryObjectEx`), ताकि `A` में न मिलने वाले लुकअप `A\A` तक पहुँच जाएँ।
2. हर डायरेक्टरी में ऐसे हज़ारों **टकराने वाले नाम** भरें जो एक ही हैश बकेट में आते हों (जैसे, अंतिम अंकों को बदलते हुए `RtlHashUnicodeString` का मान समान रखें)। अब एक ही डायरेक्टरी के भीतर लुकअप O(n) के रैखिक स्कैन में बदल जाते हैं।
3. लगभग 63 **ऑब्जेक्ट मैनेजर सिम्बॉलिक लिंक** की ऐसी शृंखला बनाएँ जो बार-बार लंबे `A\A\…` प्रत्यय पर रीपार्स करे और रीपार्स बजट का इस्तेमाल करे। हर रीपार्स पार्सिंग को शुरुआत से फिर चलाता है, जिससे टकरावों की लागत कई गुना बढ़ जाती है।
4. अब अंतिम घटक (`...\\0`) के लुकअप में Windows 11 पर प्रति डायरेक्टरी 16 000 टकराव मौजूद होने पर **मिनटों** लगते हैं, जिससे एक-बार चलने वाले कर्नेल LPE के लिए रेस जीतने की व्यावहारिक रूप से गारंटी मिलती है।

```cpp
ScopedHandle shadow = CreateDirectory(L"\\BaseNamedObjects\\A");
ScopedHandle target = CreateDirectoryEx(L"A", shadow.get(), shadow.get());
CreateCollidingEntries(shadow, 16000, dirs);
CreateCollidingEntries(target, 16000, dirs);
CreateSymlinkChain(shadow, LongSuffix(L"\\A", 16000), 63);
printf("%f\n", RunTest(LongSuffix(L"\\A", 16000) + L"\\0", 1));
```

*यह क्यों मायने रखता है*: मिनटों तक चलने वाली धीमी प्रक्रिया, एक-बार की रेस-आधारित LPE को नियतात्मक एक्सप्लॉइट में बदल देती है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="2025-retest-notes--ready-made-tooling"></span>2025 के रीटेस्ट नोट्स और तैयार-इस्तेमाल टूलिंग

- James Forshaw ने Windows 11 24H2 (ARM64) पर अपडेट किए गए समय-मापों के साथ यह तकनीक फिर से प्रकाशित की। बेसलाइन ओपन अब भी ~2 µs लेते हैं; 32 kB का घटक इसे ~35 µs तक बढ़ा देता है, और शैडो-डायरेक्टरी + टकराव + 63-रीपार्स शृंखलाएँ अब भी ~3 मिनट तक पहुँचती हैं, जो पुष्टि करता है कि ये प्रिमिटिव मौजूदा बिल्ड में भी काम करते हैं। सोर्स कोड और परफ़ॉर्मेंस हार्नेस, अपडेट की गई Project Zero पोस्ट में हैं।<sup>[[1]](#references)</sup>
- सेटअप को स्क्रिप्ट करने के लिए सार्वजनिक `symboliclink-testing-tools` बंडल का इस्तेमाल कर सकते हैं: शैडो/लक्ष्य जोड़ी बनाने के लिए `CreateObjectDirectory.exe` और 63-हॉप शृंखला बनाने के लिए लूप में `NativeSymlink.exe` चलाएँ। इससे हाथ से लिखे गए `NtCreate*` रैपर की ज़रूरत नहीं पड़ती और ACL एकसमान रहते हैं।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="measuring-your-race-window"></span>अपनी रेस विंडो मापना

पीड़ित हार्डवेयर पर विंडो कितनी बड़ी हो जाती है, यह मापने के लिए अपने एक्सप्लॉइट में एक त्वरित हार्नेस जोड़ें। नीचे दिया स्निपेट लक्ष्य ऑब्जेक्ट को `iterations` बार खोलता है और `QueryPerformanceCounter` का इस्तेमाल करके प्रति-ओपन औसत लागत लौटाता है।<sup>[[1]](#references)</sup>

```cpp
static double RunTest(const std::wstring name, int iterations,
        std::wstring create_name = L"", HANDLE root = nullptr) {
    if (create_name.empty()) {
        create_name = name;
    }
    ScopedHandle event_handle = CreateEvent(create_name, root);
    ObjectAttributes obja(name);
    std::vector<ScopedHandle> handles;
    Timer timer;
    for (int i = 0; i < iterations; ++i) {
        HANDLE open_handle;
        Check(NtOpenEvent(&open_handle, MAXIMUM_ALLOWED, &obja));
        handles.emplace_back(open_handle);
    }
    return timer.GetTime(iterations);
}
```

नतीजे सीधे आपकी रेस ऑर्केस्ट्रेशन रणनीति में काम आते हैं (जैसे, कितने वर्कर थ्रेड चाहिए, स्लीप अंतराल कितने हों, और साझा स्थिति को आपको कितनी जल्दी बदलना होगा)।

## <span class="translation-source-anchor" id="exploitation-workflow"></span>एक्सप्लॉइटेशन वर्कफ़्लो

1. **कमज़ोर ओपन का पता लगाएँ** – कर्नेल पथ को (सिंबल, ETW, हाइपरवाइज़र ट्रेसिंग या रिवर्सिंग के ज़रिए) ट्रेस करें, जब तक आपको कोई ऐसा `NtOpen*`/`ObOpenObjectByName` कॉल न मिल जाए जो हमलावर के नियंत्रण वाले नाम या उपयोगकर्ता-लिखने योग्य डायरेक्टरी के सिम्बॉलिक लिंक को वॉक करता हो।
2. **उस नाम को धीमे पथ से बदलें**
   - `\BaseNamedObjects` (या किसी अन्य लिखने-योग्य OM रूट) के अंतर्गत लंबा घटक या डायरेक्टरी शृंखला बनाएँ।
   - एक सिम्बॉलिक लिंक बनाएँ, ताकि कर्नेल की अपेक्षा वाला नाम अब धीमे पथ पर जाए। मूल लक्ष्य को छुए बिना, आप कमज़ोर ड्राइवर के डायरेक्टरी लुकअप को अपनी संरचना की ओर निर्देशित कर सकते हैं।
3. **रेस ट्रिगर करें**
   - थ्रेड A (पीड़ित) कमज़ोर कोड चलाता है और धीमे लुकअप के दौरान अटक जाता है।
   - थ्रेड B (हमलावर) सुरक्षित रखी गई स्थिति को बदलता है (जैसे, फ़ाइल हैंडल बदलना, सिम्बॉलिक लिंक फिर से लिखना, ऑब्जेक्ट सुरक्षा टॉगल करना), जबकि थ्रेड A व्यस्त रहता है।
   - जब थ्रेड A फिर से चलता है और विशेषाधिकार-प्राप्त कार्रवाई करता है, तो उसे पुरानी स्थिति दिखाई देती है और वह हमलावर-नियंत्रित कार्रवाई कर देता है।
4. **सफ़ाई करें** – संदिग्ध अवशेष छोड़ने या वैध IPC उपयोगकर्ताओं को बाधित करने से बचने के लिए डायरेक्टरी शृंखला और सिम्बॉलिक लिंक हटाएँ।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="applied-chain-mutable-cloud-files-placeholders--object-manager-path-switching"></span>लागू शृंखला: बदलने योग्य Cloud Files प्लेसहोल्डर + Object Manager पथ स्विचिंग

[ShieldBreak](https://github.com/MSNightmare/ShieldBreak), RoguePlanet (CVE-2026-50656) के बायपास के रूप में प्रकाशित, एक व्यापक शोषण पैटर्न दिखाता है: किसी विशेषाधिकार-प्राप्त स्कैनर से किसी लॉजिकल फ़ाइल के एक रूप का वर्गीकरण करवाएँ, फिर सुधार प्रक्रिया द्वारा उसका उपयोग किए जाने से पहले उसके बाइट्स और नेमस्पेस समाधान—दोनों बदल दें। PoC में Cloud Files हाइड्रेशन TOCTOU, Object Manager शैडो-डायरेक्टरी फ़ॉलबैक, CLFS-जनित नाम को पकड़ना, और एक स्थानीय एडमिनिस्ट्रेटिव-शेयर लिंक शामिल हैं, जो Defender की सफ़ाई को संरक्षित DLL लिखने में बदल देते हैं।<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="1-substitute-content-through-cloud-files-hydration"></span>1. Cloud Files हाइड्रेशन के ज़रिए सामग्री बदलें

हमलावर के लिखने योग्य डायरेक्टरी को Cloud Files सिंक रूट के रूप में पंजीकृत करें, `CF_CALLBACK_TYPE_FETCH_DATA` कॉलबैक जोड़ें, और ऐसा प्लेसहोल्डर बनाएँ जिसका घोषित आकार किसी नियतात्मक पहचान ट्रिगर, जैसे EICAR ZIP, से मेल खाता हो। पहली फ़ेच ट्रिगर लौटाती है और कॉलबैक की स्थिति बदल देती है; बाद की फ़ेच पेलोड लौटाती हैं। स्कैनर द्वारा पहले रूप का वर्गीकरण कर लेने के बाद, ट्रांसफ़र कुंजी प्राप्त करें और पेलोड के आकार वाले मेटाडेटा के साथ हाइड्रेशन फिर से शुरू करें, फिर हाइड्रेशन को EOF तक चलने के लिए बाध्य करें।<sup>[[4]](#references)</sup>

```cpp
CfRegisterSyncRoot(sync_root, &registration, &policies, flags);
CfConnectSyncRoot(sync_root, callbacks, &state, connect_flags, &connection);
CfCreatePlaceholders(sync_root, &placeholder, 1, 0, &created);
// First FETCH_DATA => detection trigger; later FETCH_DATA => payload.
CfGetTransferKey(placeholder_handle, &transfer_key);
opInfo.Type = CF_OPERATION_TYPE_RESTART_HYDRATION;
CfExecute(&opInfo, &restart_params);
CfHydratePlaceholder(placeholder_handle, {0}, CF_EOF, 0, NULL);
```

यदि स्कैन, निर्णय और सुधार केवल किसी पाथनेम या प्लेसहोल्डर की पहचान से जुड़े हों, तो सुरक्षा सीमा विफल हो जाती है: इनमें से कोई भी यह सुनिश्चित नहीं करता कि बाद में होने वाला हाइड्रेशन वही बाइट्स लौटाएगा जिनका निरीक्षण किया गया था।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-switch-an-invariant-path-through-a-shadow-directory-fallback"></span>2. शैडो-डायरेक्टरी फ़ॉलबैक के ज़रिए अपरिवर्तित पाथ बदलें

`NtCreateDirectoryObjectEx` के साथ एक लक्ष्य Object Manager डायरेक्टरी और दूसरी डायरेक्टरी बनाएँ; दूसरी डायरेक्टरी बनाते समय लक्ष्य हैंडल को उसकी शैडो/फ़ॉलबैक डायरेक्टरी के रूप में दें। दोनों समाधान परतों में समान नाम वाली `WD_SCAN` एंट्री रखें: दिखाई देने वाली एंट्री सामान्य कार्यशील डायरेक्टरी की ओर इशारा करती है, जबकि फ़ॉलबैक एंट्री `\CLFS\??\<working-directory>` की ओर इशारा करती है। Defender को नीचे दिया गया केवल अपरिवर्तित पाथ दें; कार्रवाई जारी रहते समय दिखाई देने वाला लिंक हटाने से वही स्ट्रिंग CLFS-समर्थित एंट्री तक पहुँच जाती है।<sup>[[4]](#references)</sup>

```text
\\.\globalroot\BaseNamedObjects\Restricted\WD_SHADOW_<GUID>\WD_SCAN\BERLIN
```

यह केवल लुकअप को धीमा करने के लिए शैडो डायरेक्टरी इस्तेमाल करने से अलग है: हमलावर स्ट्रिंग बदले बिना पहले से स्वीकृत पाथ का **अर्थ** बदल देता है।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="3-capture-the-generated-name-and-install-a-filename-specific-link"></span>3. जनित नाम पकड़ें और फ़ाइल-नाम-विशिष्ट लिंक स्थापित करें

कार्यशील डायरेक्टरी को `ReadDirectoryChangesW` से मॉनिटर करें। पहले `FILE_ACTION_ADDED` पर, फ़ॉलबैक लुकअप सक्रिय करने के लिए दिखाई देने वाला `WD_SCAN` लिंक हटाएँ। दूसरा जनित फ़ाइलनाम पकड़ें, उस CLFS-संबंधित फ़ाइल को खोलें, और `0..MAXLONGLONG` रेंज को `LockFileEx` से लॉक करें। विशेषाधिकार-प्राप्त कार्रवाई अटकी रहने के दौरान, दिखाई देने वाली डायरेक्टरी में `WD_SCAN` को एक वास्तविक Object Manager डायरेक्टरी से बदलें और देखे गए फ़ाइलनाम के आधार पर नामित एक चाइल्ड सिम्बॉलिक लिंक बनाएँ (PoC उसके अंतिम चार अक्षर हटाता है)। इसे स्थानीय SMB के ज़रिए संरक्षित गंतव्य की ओर निर्देशित करें:<sup>[[4]](#references)</sup>

```text
\??\UNC\127.0.0.1\C$\Windows\System32\phoneinfo.dll
```

अविशेषाधिकार-प्राप्त प्रक्रिया स्वयं उस गंतव्य पर नहीं लिख सकती, लेकिन Defender का SYSTEM कॉन्टेक्स्ट लूपबैक एडमिनिस्ट्रेटिव शेयर से होकर जा सकता है। जनित नाम को देखकर उसे पकड़ने और फ़ाइलनाम-विशिष्ट Object Manager लिंक का संयोजन, सुधार से बनी फ़ाइल का पहले से अनुमान लगाने की ज़रूरत खत्म कर देता है।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="4-stabilize-the-cleanup-race-and-trigger-a-privileged-loader"></span>4. सफ़ाई की रेस को स्थिर करें और विशेषाधिकार-प्राप्त लोडर सक्रिय करें

स्कैन से पहले, PoC प्लेसहोल्डर की `ntdll.dll` नामक एक मान्य PE को `:stream` NTFS वैकल्पिक डेटा स्ट्रीम में रखता है। रीडायरेक्शन द्वारा संरक्षित बेस फ़ाइल बनाए जाने के बाद, वह `phoneinfo.dll:stream` को निष्पादन एक्सेस के साथ खोलता है और सफ़ाई फिर शुरू होने तक `PAGE_EXECUTE_READ | SEC_IMAGE` मैपिंग को सक्रिय रखता है; लाइव फ़ाइल/सेक्शन ऑब्जेक्ट अंतिम रेस के दौरान हटाए जाने या बदले जाने को सीमित करते हैं। अब फिर से शुरू हुआ हाइड्रेशन EICAR के बजाय पेलोड DLL लौटाता है, इसलिए संरक्षित बेस फ़ाइल में हमलावर-नियंत्रित कोड होता है।<sup>[[4]](#references)</sup>

इसके बाद एक crafted `Report.wer` को `C:\ProgramData\Microsoft\Windows\WER\ReportQueue\...` के अंतर्गत रखकर और Task Scheduler COM API के माध्यम से `\Microsoft\Windows\Windows Error Reporting\QueueReporting` चलाकर संरक्षित लेखन को SYSTEM निष्पादन में बदल दिया जाता है। इस श्रृंखला में, विशेषाधिकार-प्राप्त WER प्रोसेसिंग लगाए गए `C:\Windows\System32\phoneinfo.dll` को लोड करती है; नामित-पाइप कनेक्शन का उपयोग पेलोड निष्पादन संकेत के रूप में किया जाता है।<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="detection-pivots"></span>डिटेक्शन संकेत

उपयोगी सहसंबंध किसी एक अस्थायी फ़ाइलनाम से अधिक विशिष्ट होते हैं और इस श्रृंखला में सभी नेमस्पेस बदलावों को कवर करते हैं:<sup>[[4]](#references)</sup>

- नए Cloud Files प्रदाता का पंजीकरण, जिसके बाद उसी प्लेसहोल्डर पर EICAR डिटेक्शन और `CF_OPERATION_TYPE_RESTART_HYDRATION` हो।
- Object Manager पथ जिनमें `WD_TARGET_*`, `WD_SHADOW_*` या `WD_SCAN` शामिल हों—विशेषकर `\\.\globalroot\BaseNamedObjects\Restricted\` के नीचे का स्कैन पथ।
- CLFS फ़ाइल बनने के बाद पूरी फ़ाइल पर एक्सक्लूसिव लॉक और किसी विशेषाधिकार-प्राप्त सुरक्षा प्रक्रिया से `\\127.0.0.1\C$\Windows\System32\*.dll` तक लूपबैक पहुँच।
- System32 DLL और NTFS ADS का एक साथ बनना, जिसके बाद स्ट्रीम की `SEC_IMAGE` मैपिंग हो।
- हमलावर द्वारा बनाई गई WER कतार प्रविष्टि के बाद `\Microsoft\Windows\Windows Error Reporting\QueueReporting` को असामान्य रूप से मैन्युअल रूप से चलाना और लगाए गए DLL को इमेज के रूप में लोड करना।

## <span class="translation-source-anchor" id="applied-chain-oplock-gated-mount-point-switch-against-privileged-remediation"></span>लागू की गई श्रृंखला: विशेषाधिकार-प्राप्त सुधार प्रक्रिया के विरुद्ध oplock-नियंत्रित mount-point बदलाव

LPE का एक पुनःप्रयोग योग्य पैटर्न तब दिखाई देता है जब कोई विशेषाधिकार-प्राप्त स्कैनर हमलावर-नियंत्रित फ़ाइल की जाँच करता है और बाद में सत्यापित हैंडल के माध्यम से काम जारी रखने के बजाय **पथनाम** को फिर से खोलकर उसका सुधार करता है। FalconFlank एक सार्वजनिक उदाहरण है जो CrowdStrike Falcon के Office मैक्रो-हटाने वाले वर्कफ़्लो को लक्षित करता है; रिपॉज़िटरी का दावा है कि संबंधित नीति सक्षम होने पर Windows 11 25H2 और Windows Server 2025 पर इसका परीक्षण किया गया, लेकिन इसमें कोई CVE प्रकाशित नहीं है, प्रभावित बिल्ड की सीमा, विक्रेता की सलाह या पैच की स्थिति भी प्रकाशित नहीं है, इसलिए उत्पाद-विशिष्ट दावे को अप्रमाणित और बिल्ड पर निर्भर मानें।<sup>[[5]](#references)[[6]](#references)</sup>

### <span class="translation-source-anchor" id="race-layout"></span>रेस की संरचना

1. ऐसा लिखने योग्य ट्री बनाएँ जिसका अंतिम सापेक्ष नाम लक्षित गंतव्य पर उपयोगी हो। उदाहरण में `%TEMP%\\Flanker_{GUID}\\WindowsPowerShell\\v1.0\\bcrypt.dll` का उपयोग किया गया है, लेकिन शुरुआत में `bcrypt.dll` में PE DLL नहीं, बल्कि OLE मैक्रो दस्तावेज़ लिखा जाता है। कंटेंट-आधारित डिटेक्शन सुधार प्रक्रिया शुरू करता है, जबकि हमलावर-नियंत्रित बेसनाम बाद में होने वाले साइडलोड के लिए सुरक्षित रहता है।<sup>[[5]](#references)</sup>
2. डायरेक्टरी को व्यापक शेयरिंग और `FILE_OPEN_REPARSE_POINT` के साथ खोलें, फिर ट्रिगर पर `FSCTL_REQUEST_OPLOCK`, `OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_HANDLE` और `REQUEST_OPLOCK_INPUT_FLAG_REQUEST` का उपयोग करके असिंक्रोनस RH oplock का अनुरोध करें। ओवरलैप्ड इवेंट की प्रतीक्षा करें और उसके पूरा होने को पथ बदलने का संकेत मानें। RH oplock-break सूचना केवल परामर्शात्मक होती है, इस बात का प्रमाण नहीं कि हर परस्पर-विरोधी कार्रवाई अवरुद्ध है; इसलिए शोषण-योग्यता अब भी पीड़ित प्रक्रिया के सटीक open/remediation क्रम पर निर्भर करती है।<sup>[[5]](#references)[[7]](#references)</sup>
3. ब्रेक के बाद, delete और POSIX-semantics फ़्लैग का उपयोग करके `FileDispositionInformationEx` (सूचना वर्ग 64) से लीफ़ डायरेक्टरी हटाएँ, उसका हैंडल बंद करें और अब खाली पैरेंट पर `FSCTL_SET_REPARSE_POINT_EX` के साथ `IO_REPARSE_TAG_MOUNT_POINT` लागू करें। माउंट पॉइंट अपरिवर्तित suffix को `\\SystemRoot\\System32\\WindowsPowerShell` जैसे संरक्षित ट्री की ओर मोड़ता है; यदि डायरेक्टरी खाली न हो तो reparse point सेट करना विफल होता है, जिससे पहले हटाने का कारण स्पष्ट होता है।<sup>[[5]](#references)[[8]](#references)</sup>
4. विशेषाधिकार-प्राप्त वर्कफ़्लो फिर से शुरू करें। यदि वह यह साबित किए बिना स्ट्रिंग को फिर से resolve करता है कि डायरेक्टरी श्रृंखला और अंतिम ऑब्जेक्ट वही हैं जिनकी पहले जाँच की गई थी, तो वही तार्किक पथ अब हमलावर द्वारा चुनी गई संरक्षित डायरेक्टरी तक पहुँचता है। उदाहरण में, मूल प्रक्रिया से `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll` को पढ़ने/लिखने के लिए फिर से खोलकर सफलता की जाँच की जाती है; इससे confused-deputy लेखन primitive और बाद के code-execution चरण के बीच अंतर स्पष्ट होता है।<sup>[[5]](#references)</sup>
5. परिणामी फ़ाइल को असली DLL से बदलें और विशेषाधिकार-प्राप्त लोडर सक्रिय करें। PoC में `CreateTransaction` + `CreateFileTransacted` का उपयोग किया जाता है, फ़ाइल को छोटा किया जाता है, DLL के आकार वाला प्रतिस्थापन मैप किया जाता है, PE कॉपी किया जाता है और कमिट किया जाता है; TxF फ़ाइल हैंडल और उसके बाद के हैंडल-आधारित ऑपरेशनों को ट्रांज़ैक्शन से बाँधता है, लेकिन यह रेस के बाद प्रतिस्थापन की विधि है, विशेषाधिकार सीमा की विफलता का स्रोत नहीं।<sup>[[5]](#references)[[9]](#references)</sup>
6. अंत में, ऐसा मौजूदा विशेषाधिकार-प्राप्त शेड्यूल्ड टास्क चलाएँ जिसका एक्ज़ीक्यूटेबल लगाए गए पास-पास के फ़ाइलनाम की जाँच करता हो। FalconFlank `\\Microsoft\\Windows\\Application Experience\\MareBackup` चलाता है, DLL के `\\??\\pipe\\FALCONFLANK` से कनेक्ट होने की प्रतीक्षा करता है, और फिर लगाई गई फ़ाइल को मिटा देता है। केवल टास्क के नाम के आधार पर बनने वाले टोकन के बारे में कोई धारणा न बनाएँ—परीक्षित बिल्ड पर लॉन्च की गई प्रक्रिया, मॉड्यूल पथ, इंटिग्रिटी स्तर और टोकन की पुष्टि करें।<sup>[[5]](#references)</sup>

इसलिए मुख्य ऑडिट प्रश्न यह नहीं है कि “क्या सेवा मूल इनपुट पथ को मान्य करती है?” बल्कि यह है कि “क्या प्रत्येक विशेषाधिकार-प्राप्त बदलाव उन्हीं खोली गई फ़ाइल और डायरेक्टरी ऑब्जेक्ट से जुड़ा रहता है जिन्हें मान्य किया गया था?” जाँच और उपयोग के दौरान हैंडल खुले रखना, विश्वसनीय डायरेक्टरी हैंडल के सापेक्ष चाइल्ड ऑब्जेक्ट खोलना, अप्रत्याशित रीपार्स टैग अस्वीकार करना, और बदलाव से पहले फ़ाइल की पहचान फिर से मान्य करना, पथ-प्रतिस्थापन वाले इस प्रकार के बग को रोकता है।<sup>[[1]](#references)[[8]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-poc-triage"></span>पता लगाना और PoC की प्रारंभिक जाँच

उच्च-संकेत वाला पता लगाने का तरीका नेमस्पेस के बदलाव को विशेषाधिकार-प्राप्त उपभोक्ता से जोड़ता है: GUID-नाम वाली अस्थायी ट्री में DLL बेसनाम के तहत OLE हेडर, oplock ब्रेक, POSIX-शैली में लीफ़ डायरेक्टरी को हटाना, किसी संरक्षित Windows डायरेक्टरी को लक्ष्य करने वाला माउंट पॉइंट बनाना, और उस गंतव्य के नीचे उसी बेसनाम की फ़ाइल बनाना या उसमें बदलाव करना। सार्वजनिक उदाहरण के लिए, अधिक विशिष्ट संकेतों के रूप में `C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\bcrypt.dll`, `MareBackup` का मैन्युअल निष्पादन, और `FALCONFLANK` नामित पाइप जोड़ें; इनमें से कोई भी अकेले पर्याप्त नहीं है।<sup>[[5]](#references)</sup>

PoC को दोबारा चलाते समय, प्रकाशित स्रोत में मौजूद विश्वसनीयता की तीन खामियों का ध्यान रखें: यह `FlushFileBuffers` को फ़ाइल हैंडल के बजाय एम्बेडेड बाइट-ऐरे पॉइंटर देता है, `GetFolder` के बाद पुराने `HRESULT` की जाँच करता है, `GetTask`, और `Run`, और डायरेक्टरी हटाने, रीपार्स बनाने, oplock इवेंट और पाइप कनेक्शन के लिए बिना सीमा वाले पुनःप्रयास/प्रतीक्षा लूप इस्तेमाल करता है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="operational-considerations"></span>संचालन संबंधी विचार

- **प्रिमिटिव का संयोजन** – आप और अधिक विलंब पाने के लिए डायरेक्टरी चेन में *हर स्तर पर* लंबा नाम इस्तेमाल कर सकते हैं, जब तक कि `UNICODE_STRING` का आकार अपनी सीमा तक न पहुँच जाए।
- **एक-बार चलने वाले बग** – बढ़ी हुई समय-सीमा (दसियों माइक्रोसेकंड से लेकर मिनटों तक) CPU affinity pinning या हाइपरवाइज़र-सहायता से प्रीएम्प्शन के साथ इस्तेमाल करने पर “एकल ट्रिगर” वाले बग को व्यावहारिक बनाती है।
- **दुष्प्रभाव** – धीमापन केवल दुर्भावनापूर्ण पथ को प्रभावित करता है, इसलिए सिस्टम का कुल प्रदर्शन अप्रभावित रहता है; जब तक डिफेंडर नेमस्पेस की वृद्धि पर नज़र न रखें, उन्हें शायद ही इसका पता चलेगा।
- **सफ़ाई** – बनाए गए हर डायरेक्टरी/ऑब्जेक्ट के हैंडल अपने पास रखें, ताकि बाद में `NtMakeTemporaryObject`/`NtClose` कॉल कर सकें। अन्यथा, बिना सीमा वाली डायरेक्टरी चेन रीबूट के बाद भी बनी रह सकती हैं।
- **फ़ाइल-सिस्टम रेस** – यदि असुरक्षित पथ अंततः NTFS से होकर जाता है, तो OM धीमा होने के दौरान बैकिंग फ़ाइल पर Oplock (उदाहरण के लिए, उसी टूलकिट का `SetOpLock.exe`) लगा सकते हैं। इससे OM ग्राफ़ बदले बिना उपभोक्ता कुछ और मिलीसेकंड के लिए रुक जाता है।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-notes"></span>रक्षा संबंधी टिप्पणियाँ

- नामित ऑब्जेक्ट पर निर्भर कर्नेल कोड को खुलने *के बाद* सुरक्षा-संवेदनशील स्थिति फिर से मान्य करनी चाहिए, या जाँच से पहले उसका रेफ़रेंस लेना चाहिए (इससे TOCTOU का अंतर बंद होता है)।
- उपयोगकर्ता-नियंत्रित नामों को डिरेफ़रेंस करने से पहले OM पथ की गहराई/लंबाई की ऊपरी सीमाएँ लागू करें। बहुत लंबे नाम अस्वीकार करने से हमलावर फिर से माइक्रोसेकंड वाली समय-सीमा में आ जाते हैं।
- संदिग्ध रूप से हज़ारों घटकों वाली चेन का पता लगाने के लिए ऑब्जेक्ट मैनेजर नेमस्पेस की वृद्धि को (ETW `Microsoft-Windows-Kernel-Object`) इंस्ट्रूमेंट करें, विशेष रूप से `\BaseNamedObjects` के अंतर्गत।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [प्रोजेक्ट ज़ीरो – विंडोज़ एक्सप्लॉइटेशन तकनीकें: पाथ लुकअप के साथ रेस कंडीशन जीतना](https://projectzero.google/2025/12/windows-exploitation-techniques.html)
- [2] [googleprojectzero/symboliclink-testing-tools](https://github.com/googleprojectzero/symboliclink-testing-tools)
- [3] [MSNightmare/ShieldBreak](https://github.com/MSNightmare/ShieldBreak)
- [4] [ShieldBreak.cpp (कमिट be016d8)](https://github.com/MSNightmare/ShieldBreak/blob/be016d8c18c8355a12753286c1ce9d5a48a0dab4/ShieldBreak.cpp)
- [5] [FalconFlank.cpp (कमिट 702b574)](https://github.com/MSNightmare/FalconFlank/blob/702b57477a9f0a99ddabef56e7ebe6c1e99c2435/FalconFlank.cpp)
- [6] [MSNightmare/FalconFlank](https://github.com/MSNightmare/FalconFlank)
- [7] [Microsoft Learn - FSCTL_REQUEST_OPLOCK](https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-fsctl_request_oplock)
- [8] [Microsoft Learn - FSCTL_SET_REPARSE_POINT_EX](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/fsctl-set-reparse-point-ex)
- [9] [Microsoft Learn - Transactional NTFS का उपयोग कैसे करें](https://learn.microsoft.com/en-us/windows/win32/fileio/how-to-use-transactional-ntfs)

{{#include ../../banners/hacktricks-training.md}}
