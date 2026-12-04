# <span class="translation-source-anchor" id="external-recon-methodology"></span>बाहरी रिकॉन पद्धति

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>एसेट की खोज

अतिरिक्त OSINT और वेब-खोज परियोजनाओं की श्रेणीबद्ध सूची के लिए, [तृतीय-पक्ष टूल और संसाधन](../third-party-tools-and-resources.md#osint) देखें।

> तो आपको बताया गया कि किसी कंपनी से जुड़ी हर चीज़ दायरे में है, और आप पता लगाना चाहते हैं कि इस कंपनी के वास्तव में कौन-कौन से स्वामित्व वाले एसेट हैं।

इस चरण का लक्ष्य **मुख्य कंपनी के स्वामित्व वाली सभी कंपनियों** और फिर इन कंपनियों के सभी **एसेट** प्राप्त करना है। ऐसा करने के लिए, हम:<sup>[[1]](#references)</sup>

1. मुख्य कंपनी के अधिग्रहणों का पता लगाएँगे; इससे हमें दायरे में शामिल कंपनियों का पता चलेगा।
2. हर कंपनी का ASN (यदि कोई हो) पता लगाएँगे; इससे हमें प्रत्येक कंपनी के स्वामित्व वाली IP रेंज मिलेंगी।
3. पहली प्रविष्टि से जुड़ी अन्य प्रविष्टियाँ (संगठन के नाम, डोमेन...) खोजने के लिए रिवर्स whois लुकअप का उपयोग करेंगे (यह काम बार-बार किया जा सकता है)।
4. अन्य एसेट खोजने के लिए Shodan `org`और `ssl`फ़िल्टर जैसी अन्य तकनीकों का उपयोग करेंगे (`ssl` वाली तरकीब बार-बार इस्तेमाल की जा सकती है)।

हल किए गए सबडोमेन से HTTP क्रॉलिंग और पोर्ट खोज तक चरणबद्ध हस्तांतरण के लिए, [पेंटेस्टिंग पद्धति](../pentesting-methodology.md#11-modern-recon-pipeline) देखें।

### <span class="translation-source-anchor" id="acquisitions"></span>**अधिग्रहण**

सबसे पहले, हमें यह जानना होगा कि **मुख्य कंपनी के स्वामित्व वाली अन्य कंपनियाँ कौन-सी हैं**।\
एक विकल्प है [https://www.crunchbase.com/](https://www.crunchbase.com) पर जाना, **मुख्य कंपनी** को **खोजें**, और "**अधिग्रहण** " पर **क्लिक** करें। वहाँ आपको मुख्य कंपनी द्वारा अधिग्रहित अन्य कंपनियाँ दिखाई देंगी।\
दूसरा विकल्प है मुख्य कंपनी का **विकिपीडिया** पृष्ठ खोलना और **अधिग्रहणों** के बारे में खोजना।\
सार्वजनिक कंपनियों के लिए, **SEC/EDGAR फ़ाइलिंग**, **निवेशक संबंध** वाले पृष्ठ या स्थानीय कॉर्पोरेट रजिस्ट्रियाँ (जैसे, यूके में **Companies House** ) देखें।\
वैश्विक कॉर्पोरेट संरचनाओं और सहायक कंपनियों के लिए, **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) और **GLEIF LEI** डेटाबेस ([https://www.gleif.org/](https://www.gleif.org/)) आज़माएँ।

> ठीक है, अब तक आपको दायरे में शामिल सभी कंपनियों का पता चल जाना चाहिए। आइए जानें कि उनके एसेट कैसे खोजे जाएँ।

### <span class="translation-source-anchor" id="asns"></span>**ASN**

एक स्वायत्त प्रणाली संख्या (**ASN**) **विशिष्ट संख्या** होती है, जिसे **स्वायत्त प्रणाली** (AS) को **इंटरनेट असाइन्ड नंबर्स अथॉरिटी (IANA)** द्वारा सौंपा जाता है।\
एक **AS** में **IP पतों** के **ब्लॉक** होते हैं, जिनकी बाहरी नेटवर्क तक पहुँचने की नीति स्पष्ट रूप से परिभाषित होती है। इनका प्रशासन एक ही संगठन करता है, लेकिन इनमें कई ऑपरेटर शामिल हो सकते हैं।

यह पता लगाना उपयोगी है कि क्या **कंपनी को कोई ASN आवंटित किया गया है** , ताकि उसकी **IP रेंज** का पता चल सके। इन IP के भीतर मौजूद **होस्ट** पर **भेद्यता परीक्षण** करना और **दायरे** के सभी होस्ट पर परीक्षण करके इन IP के भीतर **डोमेन ढूँढ़ना** उपयोगी होगा।\
आप कंपनी के नाम, IP या डोमेन से [https://bgp.he.net/](https://bgp.he.net) या [https://ipinfo.io/](https://ipinfo.io/) में खोज सकते हैं।\
**कंपनी के क्षेत्र के आधार पर, अधिक जानकारी जुटाने के लिए ये लिंक उपयोगी हो सकते हैं:** [**AFRINIC**](https://www.afrinic.net) **(अफ़्रीका),** [**Arin**](https://www.arin.net/about/welcome/region/)**(उत्तरी अमेरिका),** [**APNIC**](https://www.apnic.net) **(एशिया),** [**LACNIC**](https://www.lacnic.net) **(लैटिन अमेरिका),** [**RIPE NCC**](https://www.ripe.net) **(यूरोप)। वैसे, संभवतः सारी** उपयोगी जानकारी **(IP रेंज और Whois)** पहले लिंक में ही मौजूद है।

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

इसके अलावा, [**BBOT**](https://github.com/blacklanternsecurity/bbot) **का** 
 एन्यूमरेशन स्कैन के अंत में ASNs को अपने आप एकत्रित और सारांशित करता है।

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

आप [ASNLookup](https://asnlookup.com/) का इस्तेमाल करके भी किसी संगठन की IP रेंज खोज सकते हैं; इसमें सीमित मुफ़्त API स्तर उपलब्ध है।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**कमज़ोरियों की तलाश**

अब हम **स्कोप में शामिल सभी एसेट्स** जानते हैं, इसलिए यदि आपको अनुमति है, तो आप सभी होस्ट पर कोई **कमज़ोरी स्कैनर** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) चला सकते हैं।\
इसके अलावा, आप कुछ [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) चला सकते हैं **या Shodan, Censys जैसी सेवाओं का इस्तेमाल** कर सकते हैं, या ZoomEye का इस्तेमाल **खुले पोर्ट खोजने** के लिए कर सकते हैं। **आपको जो भी मिले, उसके आधार पर** इस किताब में देखें कि चल रही अलग-अलग सेवाओं का पेनटेस्ट कैसे करें।\
**यह भी उल्लेखनीय है कि आप कुछ डिफ़ॉल्ट** उपयोगकर्ता नाम **और** पासवर्ड **सूचियाँ तैयार करके** [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) से सेवाओं पर ब्रूट फोर्स हमला करने की कोशिश कर सकते हैं।

## <span class="translation-source-anchor" id="domains"></span>डोमेन

> हम स्कोप में शामिल सभी कंपनियों और उनके एसेट्स को जानते हैं; अब स्कोप में शामिल डोमेन खोजने का समय है।

_ध्यान दें कि नीचे दी गई तकनीकों से सबडोमेन भी मिल सकते हैं और उस जानकारी को कम नहीं आँकना चाहिए।_

सबसे पहले, आपको हर कंपनी का **मुख्य डोमेन** खोजना चाहिए। उदाहरण के लिए, _Tesla Inc._ का मुख्य डोमेन _tesla.com_ होगा।

### <span class="translation-source-anchor" id="reverse-dns"></span>**रिवर्स DNS**

डोमेन की IP रेंज खोजने के बाद, आप उन IP पर **रिवर्स DNS लुकअप** चला सकते हैं, ताकि स्कोप में आने वाले और डोमेन मिल सकें। पीड़ित का DNS सर्वर या कोई प्रसिद्ध DNS सर्वर (1.1.1.1, 8.8.8.8) इस्तेमाल करें।

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

इसके काम करने के लिए, व्यवस्थापक को PTR मैन्युअल रूप से सक्षम करना होगा।\
इस जानकारी के लिए आप [SecurityTrails](https://securitytrails.com/) का भी इस्तेमाल कर सकते हैं, हालाँकि ऐतिहासिक DNS डेटा के लिए सशुल्क योजना चाहिए।\
बड़ी रेंज के लिए, रिवर्स लुकअप और डेटा संवर्धन को स्वचालित करने हेतु [**massdns**](https://github.com/blechschmidt/massdns) और [**dnsx**](https://github.com/projectdiscovery/dnsx) जैसे टूल उपयोगी हैं।

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**रिवर्स Whois (लूप)**

**whois** में आपको कई दिलचस्प **जानकारियाँ** मिल सकती हैं, जैसे **संगठन का नाम**, **पता**, **ईमेल**, फ़ोन नंबर... लेकिन इससे भी दिलचस्प बात यह है कि **इनमें से किसी भी फ़ील्ड के आधार पर रिवर्स Whois लुकअप** करके आप **कंपनी से जुड़े और एसेट्स खोज सकते हैं** (उदाहरण के लिए, अन्य Whois रजिस्ट्रियाँ जहाँ वही ईमेल दिखाई देता है)।\
आप इन जैसे ऑनलाइन टूल इस्तेमाल कर सकते हैं:

- [https://ip.thc.org/](https://ip.thc.org/) - **मुफ़्त** (वेब और API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **मुफ़्त**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **मुफ़्त**
- [https://www.whoxy.com/](https://www.whoxy.com) - **मुफ़्त** वेब इंटरफ़ेस; सशुल्क API।
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - सशुल्क
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - मुफ़्त नहीं (केवल **100 मुफ़्त** खोजें)
- [https://www.domainiq.com/](https://www.domainiq.com) - मुफ़्त नहीं
- [https://securitytrails.com/](https://securitytrails.com/) - मौजूदा DNS/सबडोमेन के लिए सीमित मुफ़्त API एक्सेस; ऐतिहासिक और रिवर्स लुकअप के लिए सशुल्क प्लान ज़रूरी है।
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - साइन अप करने पर 500 मुफ़्त API क्रेडिट; उसके बाद सशुल्क।

आप इस कार्य को [**DomLink** ](https://github.com/vysecurity/DomLink)का इस्तेमाल करके स्वचालित कर सकते हैं (इसके लिए whoxy API कुंजी चाहिए)।\
आप [amass](https://github.com/owasp-amass/amass) के साथ कुछ स्वचालित रिवर्स whois खोज भी कर सकते हैं: `amass intel -d tesla.com -whois`

**ध्यान दें कि हर बार नया डोमेन मिलने पर आप इस तकनीक का इस्तेमाल करके और डोमेन नाम खोज सकते हैं।**

### <span class="translation-source-anchor" id="trackers"></span>**ट्रैकर्स**

अगर आपको 2 अलग-अलग पेजों पर **एक ही ट्रैकर की एक ही ID** मिलती है, तो आप मान सकते हैं कि **दोनों पेज** **एक ही टीम द्वारा प्रबंधित किए जाते हैं**।\
उदाहरण के लिए, अगर आपको कई पेजों पर एक ही **Google Analytics ID** या एक ही **Adsense ID** दिखाई देती है।

कुछ पेज और टूल आपको इन ट्रैकर्स और अन्य चीज़ों के आधार पर खोज करने देते हैं:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **सशुल्क** वेब और API सेवा ([मूल्य निर्धारण](https://www.stackscan.com/pricing)); फ़िलहाल किसी मुफ़्त प्लान का विज्ञापन नहीं किया गया है। सिर्फ़ ट्रैकर ID ही नहीं, बल्कि किसी भी उपलब्ध एसेट के आधार पर खोजें: स्क्रिप्ट पाथ, स्वयं होस्ट किए गए बंडल का नाम या वह होस्ट जिससे एसेट लोड होता है—यह उन सभी साइटों को दिखाता है जिनमें वह मौजूद है।

API एक डोमेन के लिए टेक स्टैक दिखाता है, जो यह पुष्टि करने में उपयोगी है कि कोई संभावित एसेट उसी एस्टेट का हिस्सा है:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

यह हर पहचानी गई तकनीक को उसकी श्रेणी के साथ दिखाता है। एसेट के आधार पर खोज फ़िलहाल केवल वेब पर उपलब्ध है; API प्रति-डोमेन लुकअप प्रदान करता है।

### <span class="translation-source-anchor" id="favicon"></span>**फ़ेविकॉन**

क्या आप जानते हैं कि एक ही फ़ेविकॉन आइकन हैश खोजकर हम अपने लक्ष्य से जुड़े डोमेन और सबडोमेन ढूँढ़ सकते हैं? [@m4ll0k2](https://twitter.com/m4ll0k2) द्वारा बनाया गया [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) टूल ठीक यही करता है। इसका इस्तेमाल इस तरह करें:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![फ़ेविकॉन हैश साझा करने वाले डोमेन खोजने के लिए इस्तेमाल किए गए Favihash के परिणाम](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

सीधे शब्दों में कहें तो, favihash हमें ऐसे डोमेन खोजने में मदद करेगा जिनका फ़ेविकॉन आइकन हैश हमारे लक्ष्य के समान हो।

![समान फ़ेविकॉन हैश वाले डोमेन खोजने के लिए इस्तेमाल किया गया favihash आउटपुट](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

समान तकनीक के अन्य उजागर इंस्टेंस खोजने के लिए, किसी ज्ञात फ़ेविकॉन हैश को Shodan या FOFA में पिवट के रूप में इस्तेमाल करें।<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

यहाँ बताया गया है कि वेब के **फ़ेविकॉन हैश की गणना** कैसे करें (**base64-एन्कोड किए गए** फ़ेविकॉन बाइट्स पर MMH3):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

आप [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) से बड़े पैमाने पर फ़ेविकॉन हैश भी प्राप्त कर सकते हैं, और फिर Shodan/Censys में पिवट कर सकते हैं।

फ़ेविकॉन फ़िंगरप्रिंट को सुराग मानें और आसपास के संकेतों से उनकी पुष्टि करें।<sup>[[3]](#references)[[4]](#references)</sup>

- **हैश को संकेत मानें, प्रमाण नहीं**: MMH3 संक्षिप्त होता है; टकराव, दोबारा इस्तेमाल किए गए आइकन और जानबूझकर की गई नकल संभव हैं।
- **सिर्फ़** `/favicon.ico` ही नहीं, इनकी भी जाँच करें: फ़्रेमवर्क/बिल्ड पाथ, मेनिफ़ेस्ट फ़ाइलें, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, इनलाइन डेटा URL और HTML `<link rel="icon">` टैग।
- **WAF/SSO/IdP नियंत्रणों के पीछे भी स्थिर एसेट उपलब्ध हो सकते हैं**: आइकन को सीधे अनुरोध करें और `ETag`, `Last-Modified`, रीडायरेक्ट और कैश हेडर की समीक्षा करें।
- **आसपास के संकेतों से मिलानों की पुष्टि करें**: शीर्षक, HTML/बॉडी हैश, हेडर, TLS प्रमाणपत्र के विषय/SAN, उत्पाद घटकों और खुले पोर्ट की तुलना करें।
- **HTML/बॉडी हैश के आधार पर क्लस्टर करें**: एक जैसा टेम्पलेट फ़िंगरप्रिंट को अधिक विश्वसनीय बनाता है; अलग-अलग टेम्पलेट किसी सामान्य या साझा आइकन का संकेत देते हैं।
- **अगर कोई हैश असंबंधित सिग्नेचर, पोर्ट और उत्पादों में दिखाई दे, तो उसे संभावित हनीपॉट या प्लेसहोल्डर मानें।**
- **अस्पष्ट लक्ष्यों पर, किसी वास्तविक पेज की तुलना किसी गैर-मौजूद पाथ** `/_favicon_probe_<8-hex>` जैसे पाथ से करें; समान होस्टिंग या पार्किंग प्रतिक्रियाएँ साझा आइकन की वजह समझा सकती हैं।
- **फ़ेविकॉन हैश को उत्पादों और CPE से मैप करने वाले Nuclei डिटेक्शन नियमों या सार्वजनिक डेटासेट से शुरुआती जाँच करें।**
- **IP-केंद्रित कवरेज की कमी याद रखें**: CDN के पीछे, SNI-रूट किए गए, anycast और केवल-डोमेन वाले सरफ़ेस Shodan-जैसे डेटासेट में छूट सकते हैं।

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**कॉपीराइट / विशिष्ट स्ट्रिंग**

वेब पेजों में ऐसे **स्ट्रिंग खोजें जो एक ही संगठन की अलग-अलग वेबसाइटों पर साझा हो सकते हैं**। **कॉपीराइट स्ट्रिंग** इसका अच्छा उदाहरण हो सकती है। फिर उस स्ट्रिंग को **google**, अन्य **ब्राउज़र** या यहाँ तक कि **shodan** में खोजें: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**CRT समय**

आमतौर पर ऐसा क्रॉन जॉब होता है जो

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

सर्वर पर सभी प्रमाणपत्रों का एक ही समय में नवीनीकरण करता है। प्रमाणपत्र टाइमस्टैम्प या सर्टिफ़िकेट ट्रांसपेरेंसी लॉग की स्थितियों का मिलान करने से संबंधित डोमेन का पता चल सकता है।<sup>[[6]](#references)</sup>

साथ ही **सर्टिफ़िकेट पारदर्शिता** लॉग का सीधे उपयोग करें:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>ईमेल DMARC जानकारी

आप [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) जैसी वेब सेवा या [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) जैसे टूल का उपयोग करके **एक जैसी dmarc जानकारी साझा करने वाले डोमेन और सबडोमेन** खोज सकते हैं।\
एक अन्य उपयोगी सेवा [**dmarcian**](https://dmarcian.com/) है।

### <span class="translation-source-anchor" id="passive-takeover"></span>**निष्क्रिय टेकओवर**

जब कोई क्लाउड प्रदाता किसी IP को फिर से आवंटित करता है, तो छोड़ा गया A रिकॉर्ड फिर से पहुँच योग्य हो सकता है। संदर्भित शोध में एक अवसरवादी कार्यप्रवाह दिखाया गया है, जो एक इंस्टेंस उपलब्ध कराता है और उसके पते का निष्क्रिय DNS डेटा से मिलान करता है; टेकओवर के परिदृश्यों का परीक्षण केवल अधिकृत दायरे में करें।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**अन्य तरीके**

जब भी आपको कोई नया डोमेन मिले, लागू खोज-पिवट दोहराएँ: हर नतीजे से अतिरिक्त प्रमाणपत्र नाम, निष्क्रिय DNS संबंध, फ़ेविकॉन मिलान और संगठन पहचानकर्ता सामने आ सकते हैं, जो मूल शुरुआती डोमेन से दिखाई नहीं देते थे।<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

जैसा कि आप पहले से जानते हैं कि IP स्पेस का मालिक संगठन कौन-सा है। आप Shodan में इस डेटा के आधार पर खोज सकते हैं: `org:"Tesla, Inc."` मिले हुए होस्ट में TLS प्रमाणपत्र के नए, अप्रत्याशित डोमेन देखें।

आप मुख्य वेब पेज का **TLS प्रमाणपत्र** देख सकते हैं, **संगठन का नाम** प्राप्त कर सकते हैं और फिर उस नाम को **shodan** द्वारा ज्ञात सभी वेब पेजों के **TLS प्रमाणपत्रों** में इस फ़िल्टर से खोज सकते हैं: `ssl:"Tesla Motors"` या [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) जैसे टूल का उपयोग करें।

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)एक ऐसा टूल है जो मुख्य डोमेन से **संबंधित डोमेन** और उनके **सबडोमेन** खोजता है—काफ़ी शानदार।

**निष्क्रिय DNS / ऐतिहासिक DNS**

निष्क्रिय DNS डेटा ऐसे **पुराने और भुला दिए गए रिकॉर्ड** खोजने के लिए बढ़िया है, जो अब भी रिज़ॉल्व होते हैं या जिनका टेकओवर किया जा सकता है। देखें:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**कमज़ोरियाँ ढूँढ़ना**

कुछ [डोमेन टेकओवर](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) की जाँच करें। हो सकता है कोई कंपनी **किसी डोमेन का उपयोग कर रही हो** , लेकिन उसने **उसका स्वामित्व खो दिया हो**। बस उसे (अगर काफ़ी सस्ता हो तो) रजिस्टर करें और कंपनी को सूचित करें।

अगर आपको ऐसा कोई **डोमेन मिले जिसका IP** एसेट खोज के दौरान पहले मिले IP से अलग हो, तो आपको **कमज़ोरियों का बुनियादी स्कैन** (Nessus या OpenVAS का उपयोग करके) और [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **nmap/masscan/shodan** से करना चाहिए। कौन-सी सेवाएँ चल रही हैं, इसके आधार पर आप **इस किताब में उन पर "हमला" करने की कुछ तरकीबें** पा सकते हैं।\
_ध्यान दें कि कभी-कभी डोमेन ऐसे IP पर होस्ट किया जाता है जो क्लाइंट के नियंत्रण में नहीं होता, इसलिए वह दायरे में नहीं है। सावधान रहें।_

## <span class="translation-source-anchor" id="subdomains"></span>सबडोमेन

> हम दायरे में शामिल सभी कंपनियों, हर कंपनी की सभी एसेट और कंपनियों से जुड़े सभी डोमेन जानते हैं।

अब मिले हुए हर डोमेन के सभी संभावित सबडोमेन खोजने का समय है।

> [!TIP]
> ध्यान दें कि डोमेन खोजने के कुछ टूल और तकनीकें सबडोमेन खोजने में भी मदद कर सकती हैं

### **DNS**

आइए **सबडोमेन** को **DNS** रिकॉर्ड से प्राप्त करने की कोशिश करें। हमें **ज़ोन ट्रांसफ़र** भी आज़माना चाहिए (यदि यह असुरक्षित हो, तो इसकी रिपोर्ट करें)।

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

सबडोमेन खोज से आगे जाकर इंफ्रास्ट्रक्चर, प्रतिष्ठा, डेटा उल्लंघन रिकॉर्ड और संवर्धन को कवर करने वाले API और प्लेटफ़ॉर्म के लिए, [टोही और थ्रेट-इंटेलिजेंस API कैटलॉग](reconnaissance-and-threat-intelligence-apis.md) देखें।

बड़ी संख्या में सबडोमेन पाने का सबसे तेज़ तरीका बाहरी स्रोतों में खोज करना है। सबसे अधिक इस्तेमाल किए जाने वाले **टूल** ये हैं (बेहतर परिणामों के लिए API कुंजियाँ कॉन्फ़िगर करें):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

**अन्य दिलचस्प टूल/API** भी हैं, जो सीधे तौर पर सबडोमेन खोजने में विशेषज्ञ न होने पर भी उन्हें खोजने में उपयोगी हो सकते हैं, जैसे:

- [**IP.THC.ORG**](https://ip.thc.org) मुफ़्त API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB मुफ़्त API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) मुफ़्त API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**:** यह किसी भी दिए गए डोमेन के लिए AlienVault के Open Threat Exchange, Wayback Machine और Common Crawl से ज्ञात URL प्राप्त करता है।

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **और** [**subscraper**](https://github.com/Cillian-Collins/subscraper): ये वेब पर JS फ़ाइलें खोजते हैं और उनमें से सबडोमेन निकालते हैं।

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Censys सबडोमेन फ़ाइंडर**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- [**SecurityTrails**](https://securitytrails.com/) मौजूदा DNS और सबडोमेन डेटा के लिए सीमित मुफ़्त API पहुँच प्रदान करता है; ऐतिहासिक DNS/IP डेटा के लिए सशुल्क योजना आवश्यक है।
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

यह प्रोजेक्ट **बग-बाउंटी कार्यक्रमों से संबंधित सभी सबडोमेन मुफ़्त में उपलब्ध कराता है**। आप इस डेटा को [chaospy](https://github.com/Moaaz-0x/chaospy) का उपयोग करके भी प्राप्त कर सकते हैं, या इस प्रोजेक्ट द्वारा इस्तेमाल किए गए स्कोप तक भी पहुँच सकते हैं [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

आप इनमें से कई टूल की **तुलना** यहाँ पा सकते हैं: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS ब्रूट फ़ोर्स**

आइए, संभावित सबडोमेन नामों का उपयोग करके DNS सर्वरों पर ब्रूट फ़ोर्स करके नए **सबडोमेन** खोजने की कोशिश करें।

इसके लिए आपको कुछ **आम सबडोमेन शब्द-सूचियों की ज़रूरत होगी, जैसे**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

और अच्छे DNS रिज़ॉल्वर के IP भी। विश्वसनीय DNS रिज़ॉल्वर की सूची बनाने के लिए, आप [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) से रिज़ॉल्वर डाउनलोड कर सकते हैं और उन्हें फ़िल्टर करने के लिए [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) का उपयोग कर सकते हैं। या आप इसका उपयोग कर सकते हैं: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNS ब्रूट-फ़ोर्स के लिए सबसे ज़्यादा सुझाए जाने वाले टूल हैं:

- [**massdns**](https://github.com/blechschmidt/massdns): यह प्रभावी DNS ब्रूट-फ़ोर्स करने वाला पहला टूल था। यह बहुत तेज़ है, लेकिन इसमें गलत सकारात्मक परिणाम मिलने की आशंका रहती है।

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): मेरे विचार से यह केवल 1 रिज़ॉल्वर का उपयोग करता है।

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns), `massdns` के चारों ओर बनाया गया, Go में लिखा एक रैपर है। यह सक्रिय ब्रूट-फ़ोर्सिंग के ज़रिए मान्य सबडोमेन की गणना करने के साथ-साथ, वाइल्डकार्ड हैंडलिंग और आसान इनपुट-आउटपुट सपोर्ट के साथ सबडोमेन को रिज़ॉल्व करने की सुविधा देता है।

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): यह भी `massdns` का उपयोग करता है।

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) डोमेन नामों को एसिंक्रोनस रूप से ब्रूट फ़ोर्स करने के लिए asyncio का उपयोग करता है।

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>DNS ब्रूट-फ़ोर्स का दूसरा चरण

ओपन सोर्स से सबडोमेन ढूँढ़ने और ब्रूट-फ़ोर्स करने के बाद, आप मिले हुए सबडोमेन में बदलाव करके और भी सबडोमेन ढूँढ़ने की कोशिश कर सकते हैं। इस काम के लिए कई टूल उपयोगी हैं:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** डोमेन और सबडोमेन दिए जाने पर, यह उनके क्रमचय बनाता है।

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): डोमेन और सबडोमेन दिए जाने पर, यह उनके क्रमचय बनाता है।
  - आप goaltdns के क्रमचयों की **शब्द-सूची** [**यहाँ**](https://github.com/subfinder/goaltdns/blob/master/words.txt) पा सकते हैं।

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** डोमेन और सबडोमेन दिए जाने पर, यह उनके क्रमचय बनाता है। यदि क्रमचय वाली फ़ाइल निर्दिष्ट न की गई हो, तो gotator अपनी फ़ाइल का उपयोग करेगा।

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): सबडोमेन के क्रमचय बनाने के अलावा, यह उन्हें रिज़ॉल्व करने की कोशिश भी कर सकता है (लेकिन ऊपर बताए गए टूल का उपयोग करना बेहतर है)।
  - आप altdns permutations **शब्दसूची** [**यहाँ**](https://github.com/infosec-au/altdns/blob/master/words.txt) से प्राप्त कर सकते हैं।

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): सबडोमेन के permutations, mutations और alterations करने का एक अन्य टूल। यह परिणाम को brute force करेगा (यह DNS wild card का समर्थन नहीं करता)।
  - आप dmut permutations शब्दसूची [**यहाँ**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) से प्राप्त कर सकते हैं।

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** किसी डोमेन के आधार पर, यह अधिक सबडोमेन खोजने के लिए बताए गए पैटर्न के आधार पर **संभावित नए सबडोमेन नाम बनाता है**।

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>स्मार्ट permutations जनरेशन

- [**regulator**](https://github.com/cramppet/regulator): खोजे गए सबडोमेन से regex-जैसे पैटर्न सीखता है और resolve करने के लिए संभावित नाम बनाता है।<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ एक सबडोमेन brute-force फ़ज़र है, जिसमें बेहद सरल, लेकिन प्रभावी DNS response-आधारित एल्गोरिदम शामिल है। यह उपलब्ध कराए गए इनपुट डेटा—जैसे अनुकूलित शब्दसूची या ऐतिहासिक DNS/TLS रिकॉर्ड—का उपयोग करके संबंधित डोमेन नामों को सटीकता से तैयार करता है और DNS स्कैन के दौरान जुटाई गई जानकारी के आधार पर उन्हें बार-बार और विस्तारित करता है।

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**सबडोमेन खोज कार्यप्रवाह**

Trickest कार्यप्रवाह के उदाहरण, दोहराई जा सकने वाली सबडोमेन गणना के लिए OSINT, DNS brute force और permutation चरणों को मिलाते हैं।<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / वर्चुअल होस्ट**

अगर आपको ऐसा IP पता मिला है जिसमें सबडोमेन से संबंधित **एक या कई वेब पेज** हैं, तो आप **OSINT स्रोतों** में IP के डोमेन खोजकर या उस IP में **VHost डोमेन नामों को brute-force करके**, **उस IP पर वेब वाले अन्य सबडोमेन खोजने** की कोशिश कर सकते हैं।

#### OSINT

आप [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **या अन्य API** का इस्तेमाल करके **IP में कुछ VHosts खोज सकते हैं**।

**ब्रूट फ़ोर्स**

अगर आपको संदेह है कि किसी वेब सर्वर में कोई सबडोमेन छिपा हो सकता है, तो आप उसे brute force करने की कोशिश कर सकते हैं:

नाम-आधारित vhost के लिए, `Host` हेडर को fuzz करें और डिफ़ॉल्ट response को फ़िल्टर करने के लिए ffuf के auto-calibration का उपयोग करें।<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> इस तकनीक से आप आंतरिक/छिपे हुए endpoints तक पहुँच भी सकते हैं।

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS बलपूर्वक हमला**

कभी-कभी आपको ऐसे पेज मिलेंगे जो _**Origin**_ हेडर में मान्य डोमेन/सबडोमेन सेट किए जाने पर ही _**Access-Control-Allow-Origin**_ हेडर लौटाते हैं। ऐसी स्थितियों में, आप इस व्यवहार का दुरुपयोग करके नए **सबडोमेन** **खोज** सकते हैं।

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**बकेट Brute Force**

**सबडोमेन** खोजते समय यह देखना न भूलें कि क्या वे किसी तरह के **बकेट** की ओर **इशारा** कर रहे हैं, और ऐसा होने पर [**अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)**।**\
इसके अलावा, चूँकि इस समय तक आपको दायरे के सभी डोमेन पता चल चुके होंगे, संभावित बकेट नामों पर [**ब्रूट फोर्स करके अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)।

### <span class="translation-source-anchor" id="monitorization"></span>**निगरानी**

आप **निगरानी** करके पता लगा सकते हैं कि किसी डोमेन के **नए सबडोमेन** बनाए गए हैं या नहीं—**सर्टिफ़िकेट ट्रांसपेरेंसी** लॉग की निगरानी करके, जैसा [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)करता है।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**कमज़ोरियाँ खोजना**

संभावित [**सबडोमेन टेकओवर**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover) की जाँच करें।\
अगर **सबडोमेन** किसी **S3 बकेट** की ओर इंगित कर रहा है, तो [**अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)।

अगर आपको ऐसा कोई **सबडोमेन मिलता है जिसका IP अलग है** उन IP से जो आपको एसेट डिस्कवरी में पहले ही मिले हैं, तो आपको **कमज़ोरियों का बुनियादी स्कैन** (Nessus या OpenVAS का इस्तेमाल करके) और [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) (**nmap/masscan/shodan** से) करना चाहिए। चल रही सेवाओं के आधार पर, आप **इस किताब में उन पर "हमला" करने की कुछ तरकीबें** पा सकते हैं।\
_ध्यान दें कि कभी-कभी सबडोमेन ऐसे IP पर होस्ट किया जाता है जो क्लाइंट के नियंत्रण में नहीं होता, इसलिए वह दायरे में नहीं आता। सावधान रहें।_

## <span class="translation-source-anchor" id="ips"></span>IP

शुरुआती चरणों में आपको शायद **कुछ IP रेंज, डोमेन और सबडोमेन मिले होंगे**।\
अब **उन रेंज के सभी IP इकट्ठा करने** और **डोमेन/सबडोमेन के लिए DNS क्वेरी करने** का समय है।

नीचे दी गई सेवाओं का इस्तेमाल करके आप **डोमेन और सबडोमेन द्वारा पहले इस्तेमाल किए गए IP** भी खोज सकते हैं। ये IP अब भी क्लाइंट के स्वामित्व में हो सकते हैं (और आपको [**CloudFlare बायपास**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md) खोजने में मदद कर सकते हैं)।

- [**SecurityTrails**](https://securitytrails.com/) (ऐतिहासिक DNS/IP डेटा के लिए सशुल्क प्लान आवश्यक है)

किसी खास IP पते की ओर इंगित करने वाले डोमेन देखने के लिए आप [**hakip2host**](https://github.com/hakluke/hakip2host) टूल या [**NetAPI**](https://netapi.com/lookup-ip/) जैसी ऑनलाइन रिवर्स IP लुकअप सेवा का इस्तेमाल कर सकते हैं।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**कमज़ोरियाँ खोजना**

**CDN से संबंधित न होने वाले सभी IP का पोर्ट स्कैन करें** (क्योंकि वहाँ कुछ दिलचस्प मिलने की संभावना बहुत कम है)। खोजी गई चल रही सेवाओं में आपको **कमज़ोरियाँ मिल सकती हैं**।

होस्ट स्कैन करने के तरीके के बारे में **एक** [**गाइड**](../pentesting-network/index.html) **ढूँढ़ें।**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>वेब सर्वरों की खोज

> हमने सभी कंपनियों और उनकी एसेट का पता लगा लिया है और हमें दायरे में आने वाली IP रेंज, डोमेन और सबडोमेन पता हैं। अब वेब सर्वर खोजने का समय है।

पिछले चरणों में आपने शायद **खोजे गए IP और डोमेन की रिकॉन** पहले ही कर ली होगी, इसलिए संभव है कि आपको **सभी संभावित वेब सर्वर पहले ही मिल गए हों**। लेकिन अगर ऐसा नहीं हुआ है, तो अब हम दायरे में वेब सर्वर खोजने की कुछ **तेज़ तरकीबें** देखेंगे।

कृपया ध्यान दें कि यह **वेब ऐप खोजने पर केंद्रित** है, इसलिए आपको **कमज़ोरी स्कैन** और **पोर्ट स्कैनिंग** भी करनी चाहिए (यदि दायरे के तहत इसकी **अनुमति हो** )।

**तेज़ तरीका** खोजने का कि **कौन से पोर्ट खुले हैं** , जो **वेब** सर्वरों से संबंधित हैं, का उपयोग करके [**तेज़ तरीका यहाँ मिल सकता है** ](../pentesting-network/index.html#http-port-discovery)।\
वेब सर्वर खोजने के लिए एक और उपयोगी टूल है [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) और [**httpx**](https://github.com/projectdiscovery/httpx)। आप बस डोमेन की एक सूची देते हैं और यह पोर्ट 80 (http) और 443 (https) से कनेक्ट करने की कोशिश करेगा। इसके अलावा, आप अन्य पोर्ट आज़माने का संकेत दे सकते हैं:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**स्क्रीनशॉट**

अब जब आपने दायरे में मौजूद **सभी वेब सर्वर** (कंपनी के **IP** और सभी **डोमेन** तथा **सबडोमेन** में से) खोज लिए हैं, तो शायद आपको **पता नहीं है कि शुरुआत कहाँ से करें**। तो, इसे आसान बनाते हैं और बस उन सभी के स्क्रीनशॉट लेकर शुरुआत करते हैं। सिर्फ **मुख्य पृष्ठ** पर **नज़र डालकर** आप ऐसे **अजीब** एंडपॉइंट ढूँढ़ सकते हैं जिनके **असुरक्षित** होने की **ज़्यादा संभावना** है।

प्रस्तावित विचार को लागू करने के लिए आप [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) या [**webscreenshot**](https://github.com/maaaaz/webscreenshot)**।**

इसके अलावा, आप [**eyeballer**](https://github.com/BishopFox/eyeballer) का उपयोग करके सभी **स्क्रीनशॉट** की जाँच करवा सकते हैं, ताकि यह बता सके कि **किनमें कमज़ोरियाँ होने की संभावना है** और किनमें नहीं।

## <span class="translation-source-anchor" id="public-cloud-assets"></span>पब्लिक क्लाउड एसेट

किसी कंपनी से संबंधित संभावित क्लाउड एसेट खोजने के लिए आपको **उस कंपनी की पहचान करने वाले कीवर्ड की सूची से शुरुआत करनी चाहिए**। उदाहरण के लिए, किसी क्रिप्टो कंपनी के लिए आप इस तरह के शब्द इस्तेमाल कर सकते हैं: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`।

आपको **बकेट में इस्तेमाल होने वाले आम शब्दों** की वर्डलिस्ट भी चाहिए होगी:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

फिर, उन शब्दों से आपको **क्रमचय** बनाने चाहिए (अधिक जानकारी के लिए [**DNS की दूसरी चरण की ब्रूट-फोर्सिंग**](#second-dns-bruteforce-round) देखें)।

बनी हुई वर्डलिस्ट के साथ आप [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** जैसे टूल इस्तेमाल कर सकते हैं [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **या** [**S3Scanner**](https://github.com/sa7mon/S3Scanner)**।**

याद रखें कि क्लाउड एसेट खोजते समय आपको **AWS में सिर्फ़ बकेट ही नहीं, बल्कि अन्य चीज़ें भी खोजनी चाहिए**।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**कमज़ोरियों की तलाश**

अगर आपको **खुले बकेट या उजागर क्लाउड फ़ंक्शन** जैसी चीज़ें मिलती हैं, तो आपको **उन तक पहुँचकर** देखना चाहिए कि वे क्या उपलब्ध कराते हैं और क्या आप उनका दुरुपयोग कर सकते हैं।

## <span class="translation-source-anchor" id="emails"></span>ईमेल

दायरे में मौजूद **डोमेन** और **सबडोमेन** के साथ, आपके पास मूल रूप से **ईमेल खोजना शुरू करने के लिए ज़रूरी सब कुछ** है। ये वे **API** और **टूल** हैं जो किसी कंपनी के ईमेल ढूँढ़ने में मेरे लिए सबसे कारगर रहे हैं:

- [**theHarvester**](https://github.com/laramies/theHarvester) - API के साथ
- [**https://hunter.io/**](https://hunter.io/) का API (मुफ़्त संस्करण)
- [**https://app.snov.io/**](https://app.snov.io/) का API (मुफ़्त संस्करण)
- [**https://minelead.io/**](https://minelead.io/) का API (मुफ़्त संस्करण)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**कमज़ोरियों की तलाश**

ईमेल बाद में **वेब लॉगिन और प्रमाणीकरण सेवाओं (जैसे SSH) पर ब्रूट-फोर्स हमले** करने में काम आएँगे। साथ ही, इनकी ज़रूरत **फ़िशिंग** के लिए भी होती है। इसके अलावा, ये API आपको ईमेल के पीछे मौजूद व्यक्ति के बारे में और भी **जानकारी** देंगे, जो फ़िशिंग अभियान के लिए उपयोगी है।

## <span class="translation-source-anchor" id="credential-leaks"></span>क्रेडेंशियल लीक

**डोमेन,** **सबडोमेन** और **ईमेल** की मदद से आप उन ईमेल से जुड़े ऐसे क्रेडेंशियल ढूँढ़ना शुरू कर सकते हैं जो पहले लीक हुए थे:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**कमज़ोरियों की तलाश**

अगर आपको **सही और लीक हुए** क्रेडेंशियल मिलते हैं, तो यह बहुत आसान सफलता है।

## <span class="translation-source-anchor" id="secrets-leaks"></span>सीक्रेट लीक

क्रेडेंशियल लीक उन कंपनियों के हैक से जुड़े होते हैं जहाँ **संवेदनशील जानकारी लीक करके बेची गई** थी। हालाँकि, कंपनियाँ **अन्य लीक** से भी प्रभावित हो सकती हैं जिनकी जानकारी उन डेटाबेस में नहीं है:

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub लीक

क्रेडेंशियल और API **सार्वजनिक रिपॉज़िटरी** में लीक हो सकते हैं—यह **कंपनी** की हों या उस कंपनी में काम करने वाले **उपयोगकर्ताओं** की।\
आप **टूल** [**Leakos**](https://github.com/carlospolop/Leakos) का इस्तेमाल करके किसी **संगठन** और उसके **डेवलपर्स** के सभी **सार्वजनिक रिपो** **डाउनलोड** कर सकते हैं और उन पर [**gitleaks**](https://github.com/gitleaks/gitleaks) अपने आप चला सकते हैं।

**Leakos** का इस्तेमाल दिए गए **URL** से प्राप्त सभी **पाठ** पर **gitleaks** चलाने के लिए भी किया जा सकता है, क्योंकि कभी-कभी **वेब पेजों में भी सीक्रेट होते हैं**।

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub डॉर्क

संगठन में खोजने के लिए संभावित **GitHub डॉर्क** देखने हेतु [GitHub डॉर्क और लीक पेज](github-leaked-secrets.md) देखें।

### <span class="translation-source-anchor" id="pastes-leaks"></span>पेस्ट लीक

कभी-कभी हमलावर या कर्मचारी बस **कंपनी की सामग्री किसी पेस्ट साइट पर प्रकाशित** कर देते हैं। इसमें **संवेदनशील जानकारी** हो भी सकती है और नहीं भी, लेकिन इसे खोजना बहुत दिलचस्प है।\
आप एक ही समय में 80 से अधिक पेस्ट साइटों पर खोजने के लिए [**Pastos**](https://github.com/carlospolop/Pastos) टूल का इस्तेमाल कर सकते हैं।

### <span class="translation-source-anchor" id="google-dorks"></span>Google डॉर्क्स

पुराने लेकिन भरोसेमंद Google dorks हमेशा **ऐसी उजागर जानकारी ढूँढ़ने में काम आते हैं जो वहाँ नहीं होनी चाहिए**। एकमात्र समस्या यह है कि [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) में **हज़ारों** संभावित क्वेरी हैं, जिन्हें आप मैन्युअल रूप से नहीं चला सकते। इसलिए, आप अपने पसंदीदा 10 चुन सकते हैं या **ऐसे किसी टूल** [**Gorks**](https://github.com/carlospolop/Gorks) का इस्तेमाल **उन सभी को चलाने के लिए** कर सकते हैं।

_ध्यान दें कि जो टूल नियमित Google ब्राउज़र का उपयोग करके पूरा डेटाबेस चलाने की कोशिश करते हैं, वे कभी खत्म नहीं होंगे, क्योंकि Google आपको बहुत जल्द ब्लॉक कर देगा।_

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**कमज़ोरियाँ ढूँढ़ना**

अगर आपको **मान्य लीक हुए** क्रेडेंशियल या API टोकन मिलते हैं, तो यह बहुत आसानी से मिलने वाली सफलता है।

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>सार्वजनिक कोड की कमज़ोरियाँ

अगर आपको पता चलता है कि कंपनी के पास **ओपन-सोर्स कोड** है, तो आप उसका **विश्लेषण** कर सकते हैं और उसमें **कमज़ोरियाँ** ढूँढ़ सकते हैं।

**भाषा के आधार पर** अलग-अलग **टूल** उपलब्ध हैं; [सोर्स-कोड समीक्षा टूल](../../network-services-pentesting/pentesting-web/code-review-tools.md) की सूची देखें।

कुछ मुफ़्त सेवाएँ भी हैं जो आपको **सार्वजनिक रिपॉज़िटरी स्कैन** करने देती हैं, जैसे:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**पेंटेस्टिंग वेब पद्धति**](../../network-services-pentesting/pentesting-web/index.html)

बग हंटर्स को मिलने वाली **ज़्यादातर कमज़ोरियाँ** **वेब एप्लिकेशनों** में होती हैं, इसलिए इस बिंदु पर मैं **वेब एप्लिकेशन परीक्षण पद्धति** के बारे में बात करना चाहूँगा, और आप यह जानकारी [**यहाँ पा सकते हैं**](../../network-services-pentesting/pentesting-web/index.html)।

मैं [**वेब ऑटोमेटेड स्कैनर ओपन सोर्स टूल्स**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) अनुभाग का विशेष उल्लेख भी करना चाहता हूँ, क्योंकि भले ही आपको उनसे बहुत संवेदनशील कमज़ोरियाँ मिलने की उम्मीद न करनी चाहिए, शुरुआती वेब जानकारी पाने के लिए उन्हें **वर्कफ़्लो में शामिल करना** उपयोगी होता है।

## <span class="translation-source-anchor" id="recapitulation"></span>पुनरावलोकन

> बधाई हो! इस बिंदु तक आप **सभी बुनियादी एन्यूमरेशन** कर चुके हैं। हाँ, यह बुनियादी है, क्योंकि इससे कहीं अधिक एन्यूमरेशन किया जा सकता है (आगे और तरकीबें देखेंगे)।

तो आप पहले ही यह कर चुके हैं:

1. दायरे में आने वाली सभी **कंपनियाँ** ढूँढ़ लीं
2. कंपनियों से जुड़े सभी **एसेट** ढूँढ़ लिए (और अगर दायरे में हो तो कुछ वल्नरेबिलिटी स्कैन भी किए)
3. कंपनियों से जुड़े सभी **डोमेन** ढूँढ़ लिए
4. डोमेनों के सभी **सबडोमेन** ढूँढ़ लिए (क्या किसी सबडोमेन पर कब्ज़ा किया जा सकता है?)
5. स्कोप के अंदर सभी **IPs** (CDN से और **CDN से नहीं**) खोजे।
6. सभी **वेब सर्वर** खोजे और उनका **स्क्रीनशॉट** लिया (क्या कुछ अजीब है जिस पर और गहराई से नज़र डालनी चाहिए?)
7. कंपनी से जुड़ी सभी **संभावित सार्वजनिक क्लाउड परिसंपत्तियाँ** खोजीं।
8. **ईमेल**, **क्रेडेंशियल लीक** और **सीक्रेट लीक** , जिनसे आपको **बहुत आसानी से बड़ी कामयाबी** मिल सकती है।
9. **आपको मिली सभी वेबसाइटों का पेनटेस्ट करना**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**पूर्ण रिकॉन के स्वचालित टूल**

ऐसे कई टूल उपलब्ध हैं जो दिए गए स्कोप पर प्रस्तावित कार्रवाइयों का कुछ हिस्सा कर सकते हैं।

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - थोड़ा पुराना है और अपडेट नहीं किया गया



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [जेसन हैडिक्स – बग हंटर की कार्यप्रणाली v4.0: टोही संस्करण](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Guardian](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – फ़ेविकॉन के बारे में: ब्राउज़र आइकन से लेकर अटैक सरफ़ेस इंटेलिजेंस तक](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – BugBounties, OSINT और अन्य के लिए favicon.ico को हथियार बनाना](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Certificate Transparency पर टाइम-कॉरिलेशन अटैक के ज़रिए डोमेन खोजें](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – पैसिव टेकओवर: महँगे सबडोमेन टेकओवर अभियान का खुलासा (और उसका अनुकरण)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: सबडोमेन की गिनती करने का एक अनूठा तरीका](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – सबडोमेन खोजने की पूरी वर्कफ़्लो प्रक्रिया, भाग 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – स्वचालित Trickest वर्कफ़्लो के ज़रिए सबडोमेन की पूरी ब्रूट-फोर्स खोज, भाग 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash आउटपुट का स्क्रीनशॉट](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
