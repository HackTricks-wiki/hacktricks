# <span class="translation-source-anchor" id="macos-keychain"></span>macOS कीचेन

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>मुख्य कीचेन

- **उपयोगकर्ता कीचेन** (`~/Library/Keychains/login.keychain-db`), जिसका उपयोग **उपयोगकर्ता-विशिष्ट क्रेडेंशियल** जैसे ऐप्लिकेशन पासवर्ड, इंटरनेट पासवर्ड, उपयोगकर्ता द्वारा बनाए गए प्रमाणपत्र, नेटवर्क पासवर्ड और उपयोगकर्ता द्वारा बनाई गई सार्वजनिक/निजी कुंजियाँ संग्रहीत करने के लिए किया जाता है।
- **सिस्टम कीचेन** (`/Library/Keychains/System.keychain`), जो **सिस्टम-व्यापी क्रेडेंशियल** जैसे WiFi पासवर्ड, सिस्टम रूट प्रमाणपत्र, सिस्टम निजी कुंजियाँ और सिस्टम ऐप्लिकेशन पासवर्ड संग्रहीत करता है।<sup>[[1]](#references)</sup>
  - `/System/Library/Keychains/*` में प्रमाणपत्र जैसे अन्य घटक भी मिल सकते हैं।
- प्रति-उपयोगकर्ता **डेटा सुरक्षा कीचेन** , Keychain Access में **Local Items** या **iCloud** के रूप में दिखाई देती है। यह `login.keychain-db` से अलग है और इसमें केवल स्थानीय तथा सिंक्रोनाइज़ किए जा सकने वाले, दोनों तरह के आइटम शामिल हैं; `security` मुख्यतः फ़ाइल-आधारित कीचेन का टूल है, इसलिए `dump-keychain` का छोटा-सा परिणाम यहाँ क्रेडेंशियल होने की संभावना को खारिज नहीं करता।<sup>[[5]](#references)</sup>
- **iOS** में केवल एक **कीचेन** है, जो `/private/var/Keychains/` में स्थित है। इस फ़ोल्डर में `TrustStore`, सर्टिफ़िकेट अथॉरिटीज़ (`caissuercache`) और OSCP प्रविष्टियों (`ocspache`) के डेटाबेस भी हैं।
  - ऐप्स को कीचेन में केवल उनके ऐप्लिकेशन आइडेंटिफ़ायर के आधार पर निर्धारित निजी क्षेत्र तक ही सीमित रखा जाएगा।

### <span class="translation-source-anchor" id="password-keychain-access"></span>पासवर्ड कीचेन एक्सेस

कॉपी की गई **फ़ाइल-आधारित** कीचेन सादा-पाठ नहीं होती। इसके संरक्षित आइटमों को ऑफ़लाइन डिक्रिप्ट करने के लिए कीचेन पासवर्ड या उसके समकक्ष कुंजी सामग्री की आवश्यकता होती है; [**Chainbreaker**](https://github.com/n0fate/chainbreaker) इस फ़ॉर्मैट को लक्ष्य बनाता है।<sup>[[1]](#references)</sup> यह अनलॉक किए गए उपयोगकर्ता सत्र में लाइव रीड से अलग है, जहाँ आइटम के एक्सेस कंट्रोल, लॉगिन पासवर्ड दोबारा माँगे बिना, पढ़ने की अनुमति दे सकते हैं या पासवर्ड पूछने का संकेत दिखा सकते हैं। डेटा सुरक्षा कीचेन में सुरक्षा और एक्सेस-ग्रुप का मॉडल अलग होता है।<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>कीचेन प्रविष्टियों की सुरक्षा

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>फ़ाइल-आधारित कीचेन के ACL

नीचे दिए गए `SecAccess` ACL और पार्टिशन-लिस्ट नियम **फ़ाइल-आधारित** कीचेन का वर्णन करते हैं। डेटा सुरक्षा कीचेन के आइटम इसके बजाय कोड-साइनिंग एक्सेस ग्रुप और वैकल्पिक `SecAccessControl` शर्तों का उपयोग करते हैं; फ़ाइल-आधारित ACL डंप से उनकी पहुँच-योग्यता का अनुमान न लगाएँ।<sup>[[5]](#references)</sup>

फ़ाइल-आधारित कीचेन की प्रत्येक प्रविष्टि पर **एक्सेस कंट्रोल लिस्ट (ACL)** लागू होती है, जो तय करती है कि कीचेन प्रविष्टि पर कौन-कौन सी कार्रवाइयाँ की जा सकती हैं, जिनमें शामिल हैं:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: धारक को गुप्त जानकारी का सादा-पाठ प्राप्त करने की अनुमति देता है।
- **`kSecACLAuthorizationExportWrapped`**: धारक को गुप्त जानकारी का सादा-पाठ, दिए गए किसी अन्य पासवर्ड से एन्क्रिप्ट करके प्राप्त करने की अनुमति देता है।
- **`kSecACLAuthorizationAny`**: धारक को कोई भी कार्रवाई करने की अनुमति देता है।

ACL के साथ **विश्वसनीय ऐप्लिकेशनों की सूची** भी होती है, जो बिना संकेत दिखाए ये कार्रवाइयाँ कर सकते हैं। यह सूची इनमें से कुछ हो सकती है:<sup>[[1]](#references)</sup>

- **N`il`** (प्राधिकरण की आवश्यकता नहीं, **हर कोई विश्वसनीय है**)
- एक **खाली** सूची (**कोई भी** विश्वसनीय नहीं है)
- विशिष्ट **अनुप्रयोगों** की **सूची**।

इसके अलावा, प्रविष्टि में **`kSecACLAuthorizationPartitionID`** कुंजी हो सकती है, जिसका उपयोग **teamid, apple,** और **cdhash** की पहचान करने के लिए किया जाता है।<sup>[[1]](#references)[[2]](#references)</sup>

- यदि **teamid** निर्दिष्ट है, तो प्रविष्टि के मान को **प्रॉम्प्ट** के **बिना** **एक्सेस करने** के लिए अनुप्रयोग का **वही teamid** होना चाहिए।
- यदि **apple** निर्दिष्ट है, तो ऐप को **Apple** द्वारा **हस्ताक्षरित** होना आवश्यक है।
- यदि **cdhash** निर्दिष्ट है, तो **ऐप** में वही विशिष्ट **cdhash** होना चाहिए।

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>फ़ाइल-आधारित कीचेन प्रविष्टि बनाना

जब **`Keychain Access.app`** का उपयोग करके कोई **नई** **प्रविष्टि** बनाई जाती है, तो ये नियम लागू होते हैं:<sup>[[1]](#references)</sup>

- सभी ऐप एन्क्रिप्ट कर सकते हैं।
- **कोई भी ऐप** निर्यात/डिक्रिप्ट नहीं कर सकता (उपयोगकर्ता से पूछे बिना)।
- सभी ऐप अखंडता-जाँच देख सकते हैं।
- कोई भी ऐप ACL बदल नहीं सकता।
- **partitionID** को **`apple`** पर सेट किया जाता है।

जब कोई **अनुप्रयोग कीचेन में प्रविष्टि बनाता है**, तो नियम थोड़े अलग होते हैं:<sup>[[1]](#references)</sup>

- सभी ऐप एन्क्रिप्ट कर सकते हैं।
- केवल **प्रविष्टि बनाने वाला अनुप्रयोग** (या स्पष्ट रूप से जोड़े गए अन्य ऐप) ही निर्यात/डिक्रिप्ट कर सकते हैं (उपयोगकर्ता से पूछे बिना)।
- सभी ऐप अखंडता-जाँच देख सकते हैं।
- कोई भी ऐप ACL नहीं बदल सकता।
- **partitionID** को **`teamid:[teamID here]`** पर सेट किया जाता है।

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>कीचेन को एक्सेस करना

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

`-S` आइटम की पार्टिशन सूची सेट करता है, जबकि `-k` यह बदलाव करने के लिए आवश्यक मौजूदा कीचेन पासवर्ड देता है; पासवर्ड लेने वाला फ़्लैग अब अप्रचलित है।<sup>[[4]](#references)</sup> सफल अपडेट से यह साबित नहीं होता कि बाद में पढ़ने पर कोई प्रॉम्प्ट नहीं आएगा: एक देखा गया, निष्क्रिय प्रोटोटाइप भी `Security.framework` के ज़रिए आइटम की क्वेरी करने पर पुष्टि का प्रॉम्प्ट दिखाता था। मेल खाता हुआ partition ID, ऊपर बताए गए ACL और विश्वसनीय-अनुप्रयोग जाँचों का केवल एक हिस्सा है, इसलिए पढ़ने के वास्तविक तरीके की पुष्टि करें।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> ऐसे रहस्यों की **कीचेन गणना और डंपिंग** , जिससे **कोई प्रॉम्प्ट नहीं आएगा** , [**LockSmith**](https://github.com/its-a-feature/LockSmith) टूल से की जा सकती है
>
> अन्य API एंडपॉइंट [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html) सोर्स कोड में मिल सकते हैं।

**जानकारी** लेकर **Security Framework** का उपयोग करके कीचेन की प्रत्येक प्रविष्टि की सूची बनाएँ, या Apple के ओपन-सोर्स CLI टूल [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html) भी देख सकते हैं। कुछ API उदाहरण:<sup>[[1]](#references)</sup>

- API **`SecItemCopyMatching`** हर एंट्री के बारे में जानकारी देता है, और इसका उपयोग करते समय आप कुछ एट्रिब्यूट सेट कर सकते हैं:
  - **`kSecReturnData`**: यदि true हो, तो यह डेटा को डिक्रिप्ट करने का प्रयास करेगा (संभावित पॉप-अप से बचने के लिए इसे false पर सेट करें)
  - **`kSecReturnRef`**: किसी कुंजी, प्रमाणपत्र या पहचान के लिए ऑब्जेक्ट रेफ़रेंस प्राप्त करें; पासवर्ड आइटम का यह ऑब्जेक्ट प्रतिनिधित्व नहीं होता। बाद में लक्षित क्वेरी के लिए पासवर्ड की पहचान करने हेतु `kSecReturnPersistentRef` का उपयोग करें।<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: एंट्री के बारे में मेटाडेटा प्राप्त करें
  - **`kSecMatchLimit`**: लौटाए जाने वाले परिणामों की संख्या
  - **`kSecClass`**: कीचेन एंट्री का प्रकार

हर एंट्री के **ACL** प्राप्त करें:<sup>[[1]](#references)</sup>

- API **`SecAccessCopyACLList`** से आप **कीचेन आइटम का ACL** प्राप्त कर सकते हैं। यह ACL की एक सूची लौटाता है (जैसे `kSecACLAuthorizationExportClear` और पहले बताए गए अन्य ACL), जिसमें हर एंट्री में शामिल है:<sup>[[1]](#references)[[2]](#references)</sup>
  - विवरण
  - **विश्वसनीय ऐप्लिकेशन की सूची**। यह इनमें से कुछ हो सकता है:
    - एक ऐप: /Applications/Slack.app
    - एक बाइनरी: /usr/libexec/airportd
    - एक समूह: group://AirPort

डेटा एक्सपोर्ट करें:<sup>[[1]](#references)</sup>

- API **`SecKeychainItemCopyContent`** प्लेनटेक्स्ट प्राप्त करता है
- API **`SecItemExport`** कुंजियों और प्रमाणपत्रों को एक्सपोर्ट करता है, लेकिन सामग्री को एन्क्रिप्टेड रूप में एक्सपोर्ट करने के लिए पासवर्ड सेट करने पड़ सकते हैं

और बिना प्रॉम्प्ट के **सीक्रेट एक्सपोर्ट करने** के लिए ये **आवश्यकताएँ** हैं:<sup>[[1]](#references)</sup>

- यदि सूची में **1 या अधिक विश्वसनीय ऐप** हों:
  - उचित **अनुमतियाँ** आवश्यक हैं (**`Nil`**, या सीक्रेट की जानकारी तक पहुँचने की अनुमति में ऐप्स की स्वीकृत सूची का **हिस्सा** होना)
  - कोड हस्ताक्षर का **PartitionID** से मेल खाना आवश्यक है
  - कोड सिग्नेचर का किसी एक **विश्वसनीय ऐप** से मेल खाना आवश्यक है (या सही KeychainAccessGroup का सदस्य होना)
- यदि **सभी एप्लिकेशन विश्वसनीय हों**:
  - उपयुक्त **अनुमतियाँ** आवश्यक हैं
  - कोड हस्ताक्षर का **PartitionID** से मेल खाना आवश्यक है
    - यदि **कोई PartitionID नहीं** है, तो इसकी आवश्यकता नहीं है

> [!CAUTION]
> इसलिए, यदि **1 एप्लिकेशन सूचीबद्ध है**, तो आपको **उस एप्लिकेशन में कोड इंजेक्ट करना होगा**।
>
> यदि **partitionID** में **apple** दर्शाया गया है, तो आप **`osascript`** से उस तक पहुँच सकते हैं—यानी ऐसी कोई भी चीज़ जो partitionID में apple वाले सभी एप्लिकेशन पर भरोसा करती हो। इसके लिए **`Python`** का भी उपयोग किया जा सकता है।

### <span class="translation-source-anchor" id="two-additional-attributes"></span>दो अतिरिक्त विशेषताएँ

- **अदृश्य**: यह एक बूलियन फ़्लैग है, जो **UI** Keychain ऐप से प्रविष्टि को **छिपाता** है<sup>[[1]](#references)</sup>
- **सामान्य**: इसका उपयोग **मेटाडेटा** संग्रहीत करने के लिए होता है (इसलिए यह एन्क्रिप्टेड नहीं होता)<sup>[[1]](#references)</sup>
  - Microsoft संवेदनशील एंडपॉइंट तक पहुँचने के लिए सभी रिफ़्रेश टोकन को सादे टेक्स्ट में संग्रहीत कर रहा था।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>डेटा सुरक्षा कीचेन: सूची बनाएँ, फिर किसी एक आइटम के लिए क्वेरी करें

**लक्षित उपयोगकर्ता के लॉगिन संदर्भ में हस्ताक्षरित ऐप** से `SecItemCopyMatching` चलाएँ और `kSecUseDataProtectionKeychain: true` सेट करें; यह न मानें कि `security dump-keychain` या डिफ़ॉल्ट SecItem क्वेरी ने इस स्टोर में खोज की है। कॉलर को केवल उन्हीं एक्सेस समूहों तक पहुँच दिखाई देती है जिनकी उसे अनुमति है।<sup>[[5]](#references)</sup>

यदि परीक्षण कोड किसी अन्य प्रक्रिया के भीतर चलता है, तो उसकी डेटा सुरक्षा कीचेन तक पहुँच उस होस्ट एक्ज़ीक्यूटेबल के एंटाइटलमेंट के अनुसार होती है। वास्तविक हस्ताक्षरित एंटाइटलमेंट देखने के लिए `codesign -d --entitlements - /path/to/Target.app` का निरीक्षण करें और संबंधित जाँचों के लिए [macOS कोड-साइनिंग एंटाइटलमेंट](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) देखें।<sup>[[7]](#references)</sup>

पहले, किसी एक आइटम श्रेणी के लिए केवल **विशेषताएँ** माँगें। `kSecAttrSynchronizableAny` में स्थानीय और iCloud-सिंक किए जा सकने वाले, दोनों तरह के मिलान शामिल होते हैं; इसे छोड़ने पर सिंक्रोनाइज़ किए जा सकने वाले आइटम शामिल नहीं होंगे।<sup>[[8]](#references)</sup> `kSecUseAuthenticationUISkip` व्यापक गणना के दौरान प्रमाणीकरण UI से बचाता है, लेकिन इसके कारण संरक्षित मिलान छूट सकते हैं।<sup>[[9]](#references)</sup> आवश्यकता होने पर `kSecClassInternetPassword` के साथ दोहराएँ।

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

अनुमत गुप्त डेटा पढ़ने के लिए, चुने हुए आइटम (उदाहरण के लिए, श्रेणी, सेवा और खाता) के लिए एक संकीर्ण **नई** क्वेरी बनाएँ, `kSecReturnData: true` और `kSecMatchLimit: kSecMatchLimitOne` सेट करें, और आइटम-विशिष्ट प्रमाणीकरण या त्रुटि की अपेक्षा रखें। पासवर्ड आइटम के लिए `kSecReturnData` को `kSecMatchLimitAll` के साथ **न** जोड़ें।<sup>[[10]](#references)</sup> `errSecItemNotFound` परिणाम का अर्थ यह भी हो सकता है कि स्टोर या सिंक फ़िल्टर गलत है, या एक्सेस-समूह एंटाइटलमेंट मौजूद नहीं है—यह ज़रूरी नहीं कि क्रेडेंशियल अनुपस्थित ही हो।<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [#OBTS v5.0: "macOS कीचेन का लॉक तोड़ना" - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Apple डेवलपर — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - MacSync macOS स्टीलर का नया संस्करण क्रिप्टो के शौकीनों और डेवलपर को निशाना बनाता है](https://securelist.com/macsync-new-version/121383/)
- [4] [Apple security(1) मैन पेज का मिरर](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Mac कीचेन API और कार्यान्वयन के बारे में](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Apple Developer Forums — SecItem: मूल बातें](https://developer.apple.com/forums/thread/724023)
- [7] [Apple Developer Forums — SecItem: आम समस्याएँ और सर्वोत्तम अभ्यास](https://developer.apple.com/forums/thread/724013)
- [8] [Apple Developer — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Face ID या Touch ID से कीचेन आइटम ऐक्सेस करना](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Apple Developer — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
