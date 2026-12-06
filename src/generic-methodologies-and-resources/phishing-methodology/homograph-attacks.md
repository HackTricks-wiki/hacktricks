# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>फ़िशिंग में होमोग्राफ़ / होमोग्लिफ़ हमले

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>अवलोकन

होमोग्राफ़ (उर्फ़ होमोग्लिफ़) हमला इस तथ्य का दुरुपयोग करता है कि **गैर-लैटिन लिपियों के कई Unicode कोड पॉइंट देखने में ASCII वर्णों के समान या उनसे बेहद मिलते-जुलते होते हैं**। एक या अधिक लैटिन वर्णों को उनके जैसे दिखने वाले समकक्षों से बदलकर, हमलावर यह बना सकता है:

* ऐसे डिस्प्ले नाम, विषय या संदेश का मुख्य भाग, जो इंसानी आंख को वैध दिखें, लेकिन कीवर्ड-आधारित पहचान प्रणालियों को चकमा दें।
* ऐसे डोमेन, सबडोमेन या URL पाथ, जो पीड़ितों को यह विश्वास दिला दें कि वे किसी विश्वसनीय साइट पर जा रहे हैं।<sup>[[1]](#references)</sup>

चूँकि प्रत्येक ग्लिफ़ की आंतरिक पहचान उसके **Unicode कोड पॉइंट** से होती है, इसलिए एक ही बदला हुआ वर्ण सामान्य स्ट्रिंग तुलनाओं को विफल करने के लिए पर्याप्त है (उदा., `"Παypal.com"` बनाम `"Paypal.com"`)।<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="typical-phishing-workflow"></span>फ़िशिंग की सामान्य कार्यप्रणाली

1. **संदेश की सामग्री तैयार करें** – नक़ल किए जा रहे ब्रांड / कीवर्ड के विशिष्ट लैटिन अक्षरों को दूसरी लिपि (यूनानी, सिरिलिक, अर्मेनियाई, चेरोकी आदि) के देखने में बिल्कुल एक जैसे वर्णों से बदलें।
2. **सहायक बुनियादी ढाँचा पंजीकृत करें** – वैकल्पिक रूप से, होमोग्लिफ़ डोमेन पंजीकृत करें और TLS प्रमाणपत्र प्राप्त करें (अधिकांश CA दृश्य समानता की जाँच नहीं करते)।
3. **ईमेल / SMS भेजें** – संदेश में निम्नलिखित में से एक या अधिक जगहों पर होमोग्लिफ़ होते हैं:
   * भेजने वाले का डिस्प्ले नाम (उदा., `Ηеlрdеѕk`)
   * विषय पंक्ति (`Urgеnt Аctіon Rеquіrеd`)
   * हाइपरलिंक का टेक्स्ट या पूरी तरह योग्य डोमेन नाम
4. **रीडायरेक्ट श्रृंखला** – पीड़ित को ऐसे दिखने में हानिरहित वेबसाइटों या URL शॉर्टनर के ज़रिए आगे भेजा जाता है, जिसके बाद वह उस दुर्भावनापूर्ण होस्ट पर पहुँचता है जो लॉगिन जानकारी चुराता है / मैलवेयर पहुँचाता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="separator-lookalike-hostnames"></span>सेपरेटर-जैसे होस्टनेम

दिखने में विभाजक जैसा कोई चिह्न, हमलावर के स्वामित्व वाले **सबडोमेन** को ऐसा दिखा सकता है मानो वह किसी विश्वसनीय होस्ट के बाद आने वाला पाथ हो। कुछ फ़ॉन्ट में, हिरागाना `ん` (U+3093), `/n` या `/~` जैसा दिखता है। `/` के विपरीत, यह DNS लेबल का हिस्सा बना रहता है। इससे होस्टनेम का बायाँ हिस्सा किसी विश्वसनीय डोमेन के अंतर्गत पाथ जैसा दिखाई दे सकता है, जबकि वास्तविक रजिस्ट्रेबल डोमेन दाईं ओर होता है।<sup>[[7]](#references)</sup>

अधिकृत फ़िशिंग परीक्षण के लिए, विश्वसनीय होस्टनेम और दिखने में पाथ जैसा हिस्सा अपने नियंत्रण वाले डोमेन से **पहले** रखें। उदाहरण `https://login.example.comんverify.attacker.invalid/`, `login.example.com` के अंतर्गत पाथ जैसा दिख सकता है, लेकिन `attacker.invalid` रजिस्ट्रेबल डोमेन का प्लेसहोल्डर है। पूरे होस्टनेम के लिए DNS और TLS कॉन्फ़िगर करें, फिर इच्छित मेल क्लाइंट और ब्राउज़र में लिंक का परीक्षण करें: IDN प्रदर्शन नियम यूनिकोड के बजाय एन्कोड किया हुआ `xn--` लेबल दिखा सकते हैं।<sup>[[7]](#references)[[8]](#references)</sup>

```python
from urllib.parse import urlsplit
import idna

url = "https://login.example.comんverify.attacker.invalid/"
parts = urlsplit(url)
print(parts.hostname)                 # login.example.comんverify.attacker.invalid
print(idna.encode(parts.hostname).decode())  # login.example.xn--comverify-nq4h.attacker.invalid
print(parts.path)                     # /
```

दिखने वाला `verify` सेगमेंट `parts.path` में **नहीं** है; यह होस्टनेम के भीतर है। व्यापक अभियान सेटअप के लिए [फ़िशिंग कार्यप्रणाली](./) देखें, और मिलते-जुलते डोमेन की निगरानी के लिए [फ़िशिंग का पता लगाना](detecting-phising.md) देखें।

## <span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>आम तौर पर दुरुपयोग की जाने वाली Unicode रेंज

निम्नलिखित उदाहरण Unicode ब्लॉक हैं जिनमें ऐसे वर्ण होते हैं जिनका इस्तेमाल आम तौर पर अलग-अलग लिपियों के मिलते-जुलते वर्ण बनाने के लिए किया जाता है।<sup>[[2]](#references)[[3]](#references)</sup>

| स्क्रिप्ट | रेंज | उदाहरण ग्लिफ़ | इस जैसा दिखता है |
|--------|-------|---------------|------------|
| यूनानी  | U+0370-03FF | `Η` (U+0397) | लैटिन `H` |
| यूनानी  | U+0370-03FF | `ρ` (U+03C1) | लैटिन `p` |
| सिरिलिक | U+0400-04FF | `а` (U+0430) | लैटिन `a` |
| सिरिलिक | U+0400-04FF | `е` (U+0435) | लैटिन `e` |
| आर्मेनियाई | U+0530-058F | `օ` (U+0585) | लैटिन `o` |
| चेरोकी | U+13A0-13FF | `Ꭲ` (U+13A2) | लैटिन `T` |

> सुझाव: ब्लॉक और कोड पॉइंट खोजने के लिए यूनिकोड कोड चार्ट का उपयोग करें।

## <span class="translation-source-anchor" id="detection-techniques"></span>पहचान तकनीकें

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. मिश्रित लिपियों का निरीक्षण

अंग्रेज़ी बोलने वाले संगठन को निशाना बनाने वाले फ़िशिंग ईमेल में शायद ही कभी कई लिपियों के वर्ण मिले-जुले होने चाहिए। एक सरल लेकिन प्रभावी नियम यह है कि:

1. जाँची गई स्ट्रिंग के हर अक्षर पर जाएँ।
2. कोड पॉइंट को उसकी स्क्रिप्ट के नाम या यूनिकोड ब्लॉक से मैप करें।
3. यदि एक से अधिक स्क्रिप्ट मौजूद हों **या** जहाँ अपेक्षित न हो वहाँ गैर-लैटिन स्क्रिप्ट दिखाई दें (डिस्प्ले नाम, डोमेन, विषय, URL आदि), तो अलर्ट जारी करें।<sup>[[3]](#references)</sup>

Python का प्रूफ़ ऑफ़ कॉन्सेप्ट:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Punycode सामान्यीकरण (डोमेन)

अंतरराष्ट्रीयकृत डोमेन नामों (IDN) का एक यूनिकोड रूप और एक ASCII-संगत **Punycode** रूप होता है, जिसके आगे `xn--` लगा होता है। अनुमति-सूची में शामिल करने या उनकी तुलना करने से पहले होस्टनाम को IDNA/Punycode रूप में बदलें, और प्रदर्शन के लिए यूनिकोड रूप बनाए रखें।<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. होमोग्लिफ़ शब्दकोश / एल्गोरिदम

**dnstwist** (`--fuzzers homoglyph`) या **urlcrazy** जैसे टूल दिखने में समान डोमेन के विभिन्न रूपों की सूची बना सकते हैं और सक्रिय रूप से टेकडाउन करने / निगरानी रखने के लिए उपयोगी हैं।<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>रोकथाम और शमन

* DMARC/DKIM/SPF की सख्त नीतियाँ लागू करें – अनधिकृत डोमेन से स्पूफ़िंग रोकें।
* ऊपर दिए गए पहचान लॉजिक को **सुरक्षित ईमेल गेटवे** और **SIEM/XSOAR** प्लेबुक में लागू करें।
* ऐसे संदेशों को फ़्लैग करें या क्वारंटीन करें जिनमें डिस्प्ले नाम का डोमेन ≠ प्रेषक का डोमेन हो।
* उपयोगकर्ताओं को शिक्षित करें: संदिग्ध टेक्स्ट को कॉपी करके यूनिकोड इंस्पेक्टर में डालें, लिंक पर माउस ले जाकर देखें और URL शॉर्टनर पर कभी भरोसा न करें।

## <span class="translation-source-anchor" id="real-world-examples"></span>वास्तविक दुनिया के उदाहरण

* डिस्प्ले नाम: `Сonfidеntiаl Ꭲiꮯkеt` (सिरिलिक `С`, `е`, `а`; चेरोकी `Ꭲ`; लैटिन स्मॉल कैपिटल `ꮯ`)।
* डोमेन श्रृंखला: `bestseoservices.com` ➜ नगर निगम की `/templates` डायरेक्टरी ➜ `kig.skyvaulyt.ru` ➜ `mlcorsftpsswddprotcct.approaches.it.com` पर नकली Microsoft लॉगिन, जो कस्टम OTP CAPTCHA से सुरक्षित है।
* Spotify का रूप धारण करना: `Sρօtifս` प्रेषक, जिसका लिंक `redirects.ca` के पीछे छिपा है।

ये नमूने Unit 42 के शोध (जुलाई 2025) से लिए गए हैं और दिखाते हैं कि स्वचालित विश्लेषण को चकमा देने के लिए होमोग्राफ़ का दुरुपयोग URL रीडायरेक्शन और CAPTCHA से बच निकलने के तरीकों के साथ कैसे किया जाता है।<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [होमोग्राफ़ का भ्रम: हर चीज़ वैसी नहीं होती जैसी दिखती है](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [यूनिकोड कैरेक्टर कोड चार्ट](https://www.unicode.org/charts/)
- [3] [यूनिकोड तकनीकी मानक #39: यूनिकोड सुरक्षा तंत्र](https://unicode.org/reports/tr39/)
- [4] [dnstwist – डोमेन के विभिन्न रूप बनाने वाला इंजन](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – डोमेन टाइपो और विविध रूप जनरेटर](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: अनुप्रयोगों के लिए अंतरराष्ट्रीयकृत डोमेन नाम (IDNA): परिभाषाएँ और दस्तावेज़ ढाँचा](https://www.rfc-editor.org/rfc/rfc5890)
- [7] [हिरागाना के जाल में: मिलते-जुलते डोमेन की नई लहर का पर्दाफ़ाश](https://www.netcraft.com/blog/down-the-hiragana-hole-uncovering-a-new-wave-of-lookalike-domains)
- [8] [Google Chrome में अंतरराष्ट्रीयकृत डोमेन नाम (IDN)](https://chromium.googlesource.com/chromium/src/+/refs/heads/main/docs/idn.md)
{{#include ../../banners/hacktricks-training.md}}
