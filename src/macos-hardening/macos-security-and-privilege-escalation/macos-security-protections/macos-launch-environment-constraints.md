# <span class="translation-source-anchor" id="macos-launchenvironment-constraints--trust-cache"></span>macOS लॉन्च/एनवायरनमेंट प्रतिबंध और ट्रस्ट कैश

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>मूल जानकारी

macOS में लॉन्च प्रतिबंध सुरक्षा बढ़ाने के लिए पेश किए गए थे, ताकि **यह नियंत्रित किया जा सके कि कोई प्रक्रिया कैसे, किसके द्वारा और कहाँ से शुरू की जा सकती है**। macOS Ventura में शुरू किए गए ये प्रतिबंध एक ऐसा ढाँचा प्रदान करते हैं जो **प्रत्येक सिस्टम बाइनरी को अलग-अलग प्रतिबंध श्रेणियों में वर्गीकृत करता है**। ये श्रेणियाँ **ट्रस्ट कैश** में परिभाषित होती हैं—यह सिस्टम बाइनरी और उनके संबंधित हैश की सूची है। ये प्रतिबंध सिस्टम के हर निष्पादन योग्य बाइनरी पर लागू होते हैं और इनमें **नियमों** का एक समूह शामिल होता है, जो **किसी विशेष बाइनरी को लॉन्च करने** की आवश्यकताएँ निर्धारित करता है। नियमों में वे स्वयं-संबंधी प्रतिबंध शामिल हैं जिन्हें बाइनरी को पूरा करना होता है, वे पैरेंट प्रतिबंध जिन्हें उसकी पैरेंट प्रक्रिया को पूरा करना होता है, और वे उत्तरदायी प्रतिबंध जिनका पालन अन्य संबंधित इकाइयों को करना होता है।<sup>[[1]](#references)[[4]](#references)</sup>

macOS Sonoma से शुरू होकर, यह तंत्र **एनवायरनमेंट प्रतिबंधों** के माध्यम से तृतीय-पक्ष ऐप्स तक भी विस्तारित होता है। इससे डेवलपर एनवायरनमेंट प्रतिबंधों के लिए **कुंजियों और मानों का एक समूह निर्दिष्ट करके** अपने ऐप्स की सुरक्षा कर सकते हैं।<sup>[[5]](#references)</sup>

आप प्रतिबंध शब्दकोशों में **लॉन्च एनवायरनमेंट और लाइब्रेरी प्रतिबंध** परिभाषित करते हैं। इन्हें आप **`launchd` प्रॉपर्टी लिस्ट फ़ाइलों** में सहेज सकते हैं, या कोड साइनिंग में उपयोग की जाने वाली **अलग प्रॉपर्टी लिस्ट** फ़ाइलों में रख सकते हैं।<sup>[[5]](#references)</sup>

प्रतिबंधों के 4 प्रकार हैं:

- **स्वयं-संबंधी प्रतिबंध**: **चल रही** बाइनरी पर लागू प्रतिबंध।
- **पैरेंट प्रक्रिया**: **प्रक्रिया के पैरेंट** पर लागू प्रतिबंध (उदाहरण के लिए, XP सेवा चलाने वाला **`launchd`** )
- **उत्तरदायी प्रतिबंध**: XPC संचार में **सेवा को कॉल करने वाली प्रक्रिया** पर लागू प्रतिबंध
- **लाइब्रेरी लोड प्रतिबंध**: लोड किए जा सकने वाले कोड का चयनात्मक वर्णन करने के लिए लाइब्रेरी लोड प्रतिबंधों का उपयोग करें

इसलिए, जब कोई प्रक्रिया `execve(_:_:_:)` या `posix_spawn(_:_:_:_:_:_:)` को कॉल करके दूसरी प्रक्रिया लॉन्च करने की कोशिश करती है, तो ऑपरेटिंग सिस्टम जाँचता है कि **निष्पादन योग्य** फ़ाइल अपनी **स्वयं-संबंधी** **प्रतिबंध** पूरा करती है या नहीं। यह भी जाँचता है कि **पैरेंट** **प्रक्रिया की** निष्पादन योग्य फ़ाइल **पूरी करती है** निष्पादन योग्य फ़ाइल की **पैरेंट बाध्यता**, और यह कि **उत्तरदायी** **प्रक्रिया** की निष्पादन योग्य फ़ाइल, निष्पादन योग्य फ़ाइल का **उत्तरदायी प्रक्रिया प्रतिबंध** पूरा करती है या नहीं। यदि इनमें से कोई भी लॉन्च प्रतिबंध पूरा नहीं होता है, तो ऑपरेटिंग सिस्टम प्रोग्राम नहीं चलाता।

लाइब्रेरी लोड करते समय, यदि **लाइब्रेरी प्रतिबंध का कोई भी भाग सत्य नहीं** होता है, तो आपकी प्रक्रिया लाइब्रेरी को **लोड नहीं करती**।

## <span class="translation-source-anchor" id="lc-categories"></span>LC श्रेणियाँ

एक LC **तथ्यों** और तथ्यों को जोड़ने वाले **तार्किक संक्रियाओं** (और, या...) से बना होता है।

LC जिन [**तथ्यों का उपयोग कर सकता है, वे दस्तावेज़ीकृत हैं**](https://developer.apple.com/documentation/security/defining_launch_environment_and_library_constraints)। उदाहरण के लिए:

- is-init-proc: एक बूलियन मान, जो बताता है कि निष्पादन योग्य फ़ाइल का ऑपरेटिंग सिस्टम की आरंभीकरण प्रक्रिया (`launchd`) होना आवश्यक है या नहीं।
- is-sip-protected: एक बूलियन मान, जो बताता है कि निष्पादन योग्य फ़ाइल का System Integrity Protection (SIP) द्वारा संरक्षित फ़ाइल होना आवश्यक है या नहीं।
- `on-authorized-authapfs-volume:` एक बूलियन मान, जो बताता है कि ऑपरेटिंग सिस्टम ने निष्पादन योग्य फ़ाइल को किसी अधिकृत, प्रमाणित APFS वॉल्यूम से लोड किया है या नहीं।
- `on-authorized-authapfs-volume`: एक बूलियन मान जो बताता है कि ऑपरेटिंग सिस्टम ने निष्पादन योग्य फ़ाइल को किसी अधिकृत, प्रमाणित APFS वॉल्यूम से लोड किया है या नहीं।
  - Cryptexes वॉल्यूम
- `on-system-volume:`एक बूलियन मान जो बताता है कि ऑपरेटिंग सिस्टम ने निष्पादन योग्य फ़ाइल को वर्तमान में बूट किए गए सिस्टम वॉल्यूम से लोड किया है या नहीं।
  - /System के अंदर…
- ...

जब किसी Apple बाइनरी पर हस्ताक्षर किए जाते हैं, तो वह **उसे एक LC श्रेणी में असाइन करती है** **ट्रस्ट कैश** के भीतर।

- **iOS 16 की LC श्रेणियों** को [**यहाँ रिवर्स-इंजीनियर करके दस्तावेज़ित किया गया है**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)।<sup>[[6]](#references)</sup>
- वर्तमान **LC श्रेणियों (macOS 14** - Somona) को रिवर्स-इंजीनियर किया गया है और उनके [**विवरण यहाँ मिल सकते हैं**](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)।<sup>[[7]](#references)</sup>

उदाहरण के लिए, श्रेणी 1 है:<sup>[[7]](#references)</sup>

```
Category 1:
        Self Constraint: (on-authorized-authapfs-volume || on-system-volume) && launch-type == 1 && validation-category == 1
        Parent Constraint: is-init-proc
```

- `(on-authorized-authapfs-volume || on-system-volume)`: System या Cryptexes वॉल्यूम में होना चाहिए।
- `launch-type == 1`: सिस्टम सेवा होनी चाहिए (LaunchDaemons में plist)।
- `validation-category == 1`: ऑपरेटिंग सिस्टम की निष्पादन योग्य फ़ाइल।
- `is-init-proc`: Launchd

### <span class="translation-source-anchor" id="reversing-lc-categories"></span>LC श्रेणियों को रिवर्स-इंजीनियर करना

इसके बारे में अधिक जानकारी [**यहाँ उपलब्ध है**](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints), लेकिन मूल रूप से, इन्हें **AMFI (AppleMobileFileIntegrity)** में परिभाषित किया गया है, इसलिए KEXT प्राप्त करने के लिए आपको Kernel Development Kit डाउनलोड करना होगा। **KEXT**. **`kConstraintCategory`** से शुरू होने वाले प्रतीक **दिलचस्प** हैं। इन्हें निकालने पर आपको DER (ASN.1) एन्कोड किया हुआ स्ट्रीम मिलेगा, जिसे आपको [ASN.1 Decoder](https://holtstrom.com/michael/tools/asn1decoder.php) या python-asn1 लाइब्रेरी और उसकी `dump.py` स्क्रिप्ट से डीकोड करना होगा, [andrivet/python-asn1](https://github.com/andrivet/python-asn1/tree/master) से आपको अधिक समझने योग्य स्ट्रिंग मिलेगी।<sup>[[3]](#references)[[8]](#references)</sup>

## <span class="translation-source-anchor" id="environment-constraints"></span>पर्यावरण संबंधी बाधाएँ

ये **तृतीय-पक्ष ऐप्लिकेशन** में कॉन्फ़िगर की गई Launch Constraints हैं। डेवलपर अपने ऐप्लिकेशन की पहुँच को प्रतिबंधित करने के लिए उसमें उपयोग किए जाने वाले **तथ्यों** और **तार्किक संकारकों** का चयन कर सकता है।

किसी ऐप्लिकेशन की पर्यावरण संबंधी बाधाओं की गणना इस कमांड से की जा सकती है:

```bash
codesign -d -vvvv app.app
```

## <span class="translation-source-anchor" id="trust-caches"></span>विश्वास कैश

**macOS** में कुछ trust caches हैं:

- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4`**
- **`/System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4`**
- **`/System/Library/Security/OSLaunchPolicyData`**

और iOS में यह **`/usr/standalone/firmware/FUD/StaticTrustCache.img4`** में लगता है।

> [!WARNING]
> Apple Silicon डिवाइसों पर चल रहे macOS में, यदि Apple द्वारा हस्ताक्षरित बाइनरी trust cache में नहीं है, तो AMFI उसे लोड करने से मना कर देगा।

### <span class="translation-source-anchor" id="enumerating-trust-caches"></span>ट्रस्ट कैश की गणना

पिछली ट्रस्ट कैश फ़ाइलें **IMG4** और **IM4P** फ़ॉर्मैट में हैं; IM4P, IMG4 फ़ॉर्मैट का पेलोड सेक्शन है।

डेटाबेस का पेलोड निकालने के लिए आप [**pyimg4**](https://github.com/m1stadev/PyIMG4) का इस्तेमाल कर सकते हैं:

```bash
# Installation
python3 -m pip install pyimg4

# Extract payloads data
cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/BaseSystemTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/BaseSystemTrustCache.img4 -p /tmp/BaseSystemTrustCache.im4p
pyimg4 im4p extract -i /tmp/BaseSystemTrustCache.im4p -o /tmp/BaseSystemTrustCache.data

cp /System/Volumes/Preboot/*/boot/*/usr/standalone/firmware/FUD/StaticTrustCache.img4 /tmp
pyimg4 img4 extract -i /tmp/StaticTrustCache.img4 -p /tmp/StaticTrustCache.im4p
pyimg4 im4p extract -i /tmp/StaticTrustCache.im4p -o /tmp/StaticTrustCache.data

pyimg4 im4p extract -i /System/Library/Security/OSLaunchPolicyData -o /tmp/OSLaunchPolicyData.data
```

(एक अन्य विकल्प [**img4tool**](https://github.com/tihmstar/img4tool) टूल का इस्तेमाल करना हो सकता है। यह M1 पर भी चलेगा, भले ही रिलीज़ पुरानी हो, और x86_64 पर भी—यदि आप इसे सही जगहों पर इंस्टॉल करते हैं)।

अब आप जानकारी को पढ़ने योग्य फ़ॉर्मैट में पाने के लिए [**trustcache**](https://github.com/CRKatri/trustcache) टूल का इस्तेमाल कर सकते हैं:

```bash
# Install
wget https://github.com/CRKatri/trustcache/releases/download/v2.0/trustcache_macos_arm64
sudo mv ./trustcache_macos_arm64 /usr/local/bin/trustcache
xattr -rc /usr/local/bin/trustcache
chmod +x /usr/local/bin/trustcache

# Run
trustcache info /tmp/OSLaunchPolicyData.data | head
trustcache info /tmp/StaticTrustCache.data | head
trustcache info /tmp/BaseSystemTrustCache.data | head

version = 2
uuid = 35EB5284-FD1E-4A5A-9EFB-4F79402BA6C0
entry count = 969
0065fc3204c9f0765049b82022e4aa5b44f3a9c8 [none] [2] [1]
00aab02b28f99a5da9b267910177c09a9bf488a2 [none] [2] [1]
0186a480beeee93050c6c4699520706729b63eff [none] [2] [2]
0191be4c08426793ff3658ee59138e70441fc98a [none] [2] [3]
01b57a71112235fc6241194058cea5c2c7be3eb1 [none] [2] [2]
01e6934cb8833314ea29640c3f633d740fc187f2 [none] [2] [2]
020bf8c388deaef2740d98223f3d2238b08bab56 [none] [2] [3]
```

ट्रस्ट कैश की संरचना इस प्रकार है, इसलिए **LC श्रेणी चौथा कॉलम है**

```c
struct trust_cache_entry2 {
	uint8_t cdhash[CS_CDHASH_LEN];
	uint8_t hash_type;
	uint8_t flags;
	uint8_t constraintCategory;
	uint8_t reserved0;
} __attribute__((__packed__));
```

इसके बाद, डेटा निकालने के लिए आप [**इस स्क्रिप्ट**](https://gist.github.com/xpn/66dc3597acd48a4c31f5f77c3cc62f30) जैसी स्क्रिप्ट का इस्तेमाल कर सकते हैं।

उस डेटा से आप उन ऐप्स की जाँच कर सकते हैं जिनका **launch constraints मान `0`** है; ये वे ऐप्स हैं जिन पर कोई बाधा नहीं है ([**यहाँ देखें**](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056) कि हर मान का क्या अर्थ है)।<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="attack-mitigations"></span>हमलों के शमन

Launch Constraints कई पुराने हमलों को **यह सुनिश्चित करके रोक सकते थे कि प्रक्रिया अप्रत्याशित परिस्थितियों में निष्पादित न हो:** उदाहरण के लिए, अप्रत्याशित स्थानों से या किसी अप्रत्याशित पैरेंट प्रक्रिया द्वारा शुरू किए जाने पर (यदि इसे केवल launchd को ही शुरू करना चाहिए)।

इसके अलावा, Launch Constraints **डाउनग्रेड हमलों को भी रोकते हैं।**

हालाँकि, वे आम **XPC** के दुरुपयोग, **Electron** कोड इंजेक्शन या लाइब्रेरी वैलिडेशन के बिना **dylib इंजेक्शन** को नहीं रोकते (जब तक कि लाइब्रेरी लोड करने वाली टीम आईडी ज्ञात न हों)।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="xpc-daemon-protection"></span>XPC डेमन सुरक्षा

Sonoma रिलीज़ में एक उल्लेखनीय बात डेमन XPC सेवा का **ज़िम्मेदारी कॉन्फ़िगरेशन** है। कनेक्ट करने वाले क्लाइंट के बजाय XPC सेवा स्वयं अपने लिए ज़िम्मेदार होती है। इसका दस्तावेज़ीकरण फ़ीडबैक रिपोर्ट FB13206884 में किया गया है। यह सेटअप त्रुटिपूर्ण लग सकता है, क्योंकि यह XPC सेवा के साथ कुछ प्रकार की बातचीत की अनुमति देता है:

- **XPC सेवा शुरू करना**: यदि इसे बग माना जाए, तो यह सेटअप हमलावर के कोड के ज़रिए XPC सेवा शुरू करने की अनुमति नहीं देता।
- **सक्रिय सेवा से कनेक्ट करना**: यदि XPC सेवा पहले से चल रही है (संभवतः उसके मूल एप्लिकेशन द्वारा सक्रिय किए जाने के बाद), तो उससे कनेक्ट करने में कोई बाधा नहीं है।

XPC सेवा पर बाधाएँ लागू करना **संभावित हमलों की गुंजाइश कम करके** लाभदायक हो सकता है, लेकिन इससे मुख्य चिंता दूर नहीं होती। XPC सेवा की सुरक्षा सुनिश्चित करने के लिए मूल रूप से **कनेक्ट करने वाले क्लाइंट को प्रभावी ढंग से सत्यापित करना** आवश्यक है। सेवा की सुरक्षा मज़बूत करने का यही एकमात्र तरीका है। यह भी ध्यान देने योग्य है कि उल्लिखित ज़िम्मेदारी कॉन्फ़िगरेशन अभी काम कर रहा है, जो शायद इच्छित डिज़ाइन के अनुरूप न हो।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="electron-protection"></span>Electron सुरक्षा

भले ही यह आवश्यक हो कि एप्लिकेशन **LaunchService द्वारा खोला जाए** (पैरेंट की बाधाओं में)। यह **`open`** का इस्तेमाल करके किया जा सकता है (जो env वेरिएबल सेट कर सकता है), या **Launch Services API** का इस्तेमाल करके (जिसमें env वेरिएबल निर्दिष्ट किए जा सकते हैं)।<sup>[[3]](#references)</sup>

नीति-विशिष्ट स्पॉन एट्रिब्यूट्स के पीछे सामान्य MACF तंत्र के लिए, [MACF नीति-विशिष्ट स्पॉन एट्रिब्यूट्स](macos-macf-mandatory-access-control-framework.md#policy-specific-spawn-attributes-as-a-macf-input) देखें।

### <span class="translation-source-anchor" id="cve-2025-43253---overriding-the-built-in-constraints-at-spawn-time"></span>CVE-2025-43253 - स्पॉन के समय अंतर्निहित प्रतिबंधों को ओवरराइड करना

लॉन्च प्रतिबंध (आधिकारिक तौर पर **हल्की कोड आवश्यकताएँ**, *LWCR*) **AMFI MAC नीति** द्वारा लागू किए जाते हैं। `posix_spawn` कॉलर को **`posix_spawnattr_setmacpolicyinfo_np()`** के माध्यम से किसी MAC नीति को मनमाना ब्लॉब सौंपने देता है, और AMFI ने इस रास्ते से कॉलर द्वारा दिया गया LWCR डिक्शनरी स्वीकार किया। बग यह था कि **हमलावर द्वारा दिए गए प्रतिबंधों ने बाइनरी के अंतर्निहित प्रतिबंधों की जगह ले ली** , जबकि उनकी अतिरिक्त जाँच होनी चाहिए थी:

- एक न्यूनतम (यहाँ तक कि खाली) लॉन्च-प्रतिबंध डिक्शनरी बनाएँ।
- **प्रतिबंध श्रेणी को `127`** पर सेट करें—यह ऐसा मान है जिसे AMFI स्पॉन एट्रिब्यूट्स में स्वीकार करता है, लेकिन **लागू नहीं करता**—इसलिए यह निष्पादन को रोकने के बजाय केवल `Launch Constraint Violation (not enforcing)` लॉग करता है।
- इसे स्पॉन एट्रिब्यूट्स के ज़रिए पास करें, तो प्रक्रिया ऐसे संदर्भ में लॉन्च होती है जिसे उसके वास्तविक स्वयं/मूल प्रतिबंधों ने निषिद्ध किया होता।

सुधार के बाद, अंतर्निहित और दिए गए **दोनों** प्रतिबंधों की पुष्टि की जाती है, इसलिए दिया गया डिक्शनरी अब अंतर्निहित प्रतिबंध को कमज़ोर नहीं कर सकता।<sup>[[2]](#references)</sup>

> [!TIP]
> प्रतिबंधों के प्रवर्तन का ऑडिट करते समय इस सामान्य स्वरूप पर ध्यान दें: ऐसा API जो अविश्वसनीय इनपुट को नीति *देने* देता है, तब संदेहास्पद होता है जब नीति इंजन दिए गए मान को अतिरिक्त आवश्यकता के बजाय प्रतिस्थापन मानता है।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Objective by the Sea #OBTS v6.0 दिन 2 (लाइव-स्ट्रीम)](https://youtu.be/f1HA5QhLQ7Y?t=24146)
- [2] [CVE-2025-43253: macOS पर लॉन्च प्रतिबंधों को दरकिनार करना (wts.dev)](https://wts.dev/posts/bypassing-launch-constraints/)
- [3] [लॉन्च और एनवायरनमेंट प्रतिबंधों की गहन पड़ताल - theevilbit](https://theevilbit.github.io/posts/launch_constraints_deep_dive/)
- [4] [सिस्टम ऐप या कमांड टूल क्यों नहीं चलता? लॉन्च प्रतिबंध और ट्रस्ट कैश - The Eclectic Light Company](https://eclecticlight.co/2023/06/13/why-wont-a-system-app-or-command-tool-run-launch-constraints-and-trust-caches/)
- [5] [एनवायरनमेंट प्रतिबंधों से अपने Mac ऐप की सुरक्षा करें - WWDC23](https://developer.apple.com/videos/play/wwdc2023/10266/)
- [6] [iOS 16 में पेश किए गए लॉन्च प्रतिबंधों का विवरण (LinusHenze gist)](https://gist.github.com/LinusHenze/4cd5d7ef057a144cda7234e2c247c056)
- [7] [macOS Sonoma (14) लॉन्च प्रतिबंध (theevilbit gist)](https://gist.github.com/theevilbit/a6fef1e0397425a334d064f7b6e1be53)
- [8] [पुराने भले LaunchAgents से आगे - इसके बारे में यहाँ](https://theevilbit.github.io/posts/launch_constraints_deep_dive/#reversing-constraints)
{{#include ../../../banners/hacktricks-training.md}}
