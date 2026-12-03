# <span class="translation-source-anchor" id="external-recon-methodology"></span>बाहरी टोही कार्यप्रणाली

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>संपत्तियों की खोज

अतिरिक्त OSINT और वेब-खोज परियोजनाओं की वर्गीकृत सूची के लिए, [तृतीय-पक्ष टूल और संसाधन](../third-party-tools-and-resources.md#osint) देखें।

> तो आपको बताया गया कि किसी कंपनी से जुड़ी हर चीज़ दायरे में है, और आप पता लगाना चाहते हैं कि वास्तव में इस कंपनी के स्वामित्व में क्या है।

इस चरण का लक्ष्य **मुख्य कंपनी के स्वामित्व वाली सभी कंपनियों** और फिर इन कंपनियों की सभी **संपत्तियों** का पता लगाना है। ऐसा करने के लिए, हम:<sup>[[1]](#references)</sup>

1. मुख्य कंपनी के अधिग्रहणों का पता लगाएंगे; इससे हमें दायरे में आने वाली कंपनियों का पता चलेगा।
2. हर कंपनी का ASN (यदि कोई हो) पता लगाएंगे; इससे हमें हर कंपनी के स्वामित्व वाली IP रेंज मिलेंगी।
3. अन्य संबंधित प्रविष्टियाँ (संगठन के नाम, डोमेन...) खोजने के लिए रिवर्स WHOIS लुकअप का उपयोग करेंगे (यह प्रक्रिया बार-बार की जा सकती है)।
4. अन्य संपत्तियों की खोज के लिए Shodan के `org` और `ssl` फ़िल्टर जैसी अन्य तकनीकों का उपयोग करेंगे (`ssl` वाली तरकीब बार-बार अपनाई जा सकती है)।

हल किए गए सबडोमेन से HTTP क्रॉलिंग और पोर्ट खोज तक के चरणबद्ध हस्तांतरण के लिए, [पेनेट्रेशन टेस्टिंग कार्यप्रणाली](../pentesting-methodology.md#11-modern-recon-pipeline) देखें।

### <span class="translation-source-anchor" id="acquisitions"></span>**अधिग्रहण**

सबसे पहले, हमें यह जानना होगा कि **मुख्य कंपनी के स्वामित्व में और कौन-सी कंपनियाँ हैं**।\
एक विकल्प है [https://www.crunchbase.com/](https://www.crunchbase.com) पर जाना, **खोजें** **मुख्य कंपनी** को, और **क्लिक करें** "**अधिग्रहण**" पर। वहाँ आपको मुख्य कंपनी द्वारा अधिग्रहित अन्य कंपनियाँ दिखेंगी।\
एक अन्य विकल्प है मुख्य कंपनी का **विकिपीडिया** पेज खोलना और **अधिग्रहणों** की खोज करना।\
सार्वजनिक कंपनियों के लिए, **SEC/EDGAR फाइलिंग**, **निवेशक संबंध** वाले पेज या स्थानीय कॉर्पोरेट रजिस्ट्रियों (जैसे, यूके में **Companies House** ) देखें।\
वैश्विक कॉर्पोरेट संरचनाओं और सहायक कंपनियों के लिए, **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) और **GLEIF LEI** डेटाबेस ([https://www.gleif.org/](https://www.gleif.org/)) आज़माएँ।

> ठीक है, इस बिंदु पर आपको दायरे में आने वाली सभी कंपनियों का पता होना चाहिए। अब पता लगाते हैं कि उनकी संपत्तियाँ कैसे खोजें।

### <span class="translation-source-anchor" id="asns"></span>**ASN**

एक स्वायत्त सिस्टम नंबर (**ASN**) **स्वायत्त सिस्टम** (AS) को **इंटरनेट असाइन्ड नंबर्स अथॉरिटी (IANA)** द्वारा दिया गया एक **विशिष्ट नंबर** है।\
एक **AS** में **IP पतों** के **ब्लॉक** होते हैं, जिनमें बाहरी नेटवर्क तक पहुँचने के लिए स्पष्ट रूप से परिभाषित नीति होती है। इनका प्रशासन एक ही संगठन करता है, लेकिन इनमें कई ऑपरेटर शामिल हो सकते हैं।

यह पता लगाना उपयोगी है कि क्या **कंपनी को कोई ASN आवंटित किया गया है** , ताकि उसकी **IP रेंज** का पता चल सके। इन IP के भीतर के सभी **होस्ट** पर **कमज़ोरियों की जाँच** करना और **दायरे** में शामिल होस्ट पर **डोमेन खोजना** उपयोगी होगा।\
आप [https://bgp.he.net/](https://bgp.he.net) या [https://ipinfo.io/](https://ipinfo.io/) में कंपनी के नाम, IP या डोमेन से खोज सकते हैं।\
**कंपनी के क्षेत्र के आधार पर, अधिक जानकारी जुटाने के लिए ये लिंक उपयोगी हो सकते हैं:** [**AFRINIC**](https://www.afrinic.net) **(अफ़्रीका),** [**Arin**](https://www.arin.net/about/welcome/region/)**(उत्तरी अमेरिका),** [**APNIC**](https://www.apnic.net) **(एशिया),** [**LACNIC**](https://www.lacnic.net) **(लैटिन अमेरिका),** [**RIPE NCC**](https://www.ripe.net) **(यूरोप)। वैसे, संभवतः सारी** उपयोगी जानकारी **(IP रेंज और Whois)** पहले लिंक में पहले से ही मौजूद है।

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

इसके अलावा, [**BBOT**](https://github.com/blacklanternsecurity/bbot) **का** 
 एन्यूमरेशन स्कैन के अंत में ASNs को अपने आप एकत्रित करके उनका सारांश देता है।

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

आप किसी संगठन की IP रेंज [ASNLookup](https://asnlookup.com/) से भी ढूँढ़ सकते हैं, जिसकी मुफ़्त API योजना सीमित है।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**कमज़ोरियों की तलाश**

इस बिंदु पर हमें **दायरे के भीतर की सभी संपत्तियों** का पता है, इसलिए यदि आपको अनुमति है तो आप सभी होस्ट पर कोई **कमज़ोरी स्कैनर** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) चला सकते हैं।\
इसके अलावा, आप [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) चला सकते हैं **या** Shodan, Censys जैसी सेवाओं का इस्तेमाल कर सकते हैं, या ZoomEye का इस्तेमाल **खुले पोर्ट ढूँढ़ने के लिए** कर सकते हैं। **आपको जो भी मिले, उसके आधार पर** इस किताब में देखें कि चल रही विभिन्न सेवाओं का पेनिट्रेशन टेस्ट कैसे करें।\
**यह भी उल्लेखनीय है कि आप कुछ** डिफ़ॉल्ट उपयोगकर्ता नाम **और** पासवर्ड **सूचियाँ तैयार करके सेवाओं पर** ब्रूट फ़ोर्स हमला करने की कोशिश कर सकते हैं, [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray) का इस्तेमाल करके।

## <span class="translation-source-anchor" id="domains"></span>डोमेन

> हमें दायरे में आने वाली सभी कंपनियों और उनकी संपत्तियों का पता है; अब दायरे में आने वाले डोमेन ढूँढ़ने का समय है।

_कृपया ध्यान दें कि आगे बताई गई तकनीकों से सबडोमेन भी मिल सकते हैं, और उस जानकारी को कम करके नहीं आँकना चाहिए।_

सबसे पहले, आपको हर कंपनी का **मुख्य डोमेन** ढूँढ़ना चाहिए। उदाहरण के लिए, _Tesla Inc._ का डोमेन _tesla.com_ होगा।

### <span class="translation-source-anchor" id="reverse-dns"></span>**रिवर्स DNS**

डोमेन की IP रेंज ढूँढ़ने के बाद, आप उन IP पर **रिवर्स DNS लुकअप** कर सकते हैं, ताकि दायरे में और डोमेन मिल सकें। पीड़ित का DNS सर्वर या कोई प्रसिद्ध DNS सर्वर (1.1.1.1, 8.8.8.8) इस्तेमाल करें।

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

इसके लिए व्यवस्थापक को PTR को मैन्युअल रूप से सक्षम करना होगा।\
इस जानकारी के लिए आप [SecurityTrails](https://securitytrails.com/) का भी इस्तेमाल कर सकते हैं, हालाँकि ऐतिहासिक DNS डेटा के लिए सशुल्क योजना आवश्यक है।\
बड़ी रेंज के लिए, [**massdns**](https://github.com/blechschmidt/massdns) और [**dnsx**](https://github.com/projectdiscovery/dnsx) जैसे टूल रिवर्स लुकअप और जानकारी संवर्धन को स्वचालित करने में उपयोगी हैं।

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**रिवर्स Whois (लूप)**

**whois** में आपको कई दिलचस्प **जानकारियाँ** मिल सकती हैं, जैसे **संगठन का नाम**, **पता**, **ईमेल**, फ़ोन नंबर... लेकिन इससे भी दिलचस्प बात यह है कि **इनमें से किसी भी फ़ील्ड के आधार पर रिवर्स whois लुकअप** करने पर आपको **कंपनी से जुड़ी और संपत्तियाँ** मिल सकती हैं (उदाहरण के लिए, अन्य whois रजिस्ट्रियों में जहाँ वही ईमेल दिखाई देता है)।\
आप इन जैसे ऑनलाइन टूल इस्तेमाल कर सकते हैं:

- [https://ip.thc.org/](https://ip.thc.org/) - **मुफ़्त** (वेब और API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **निःशुल्क**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **निःशुल्क**
- [https://www.whoxy.com/](https://www.whoxy.com) - **निःशुल्क** वेब इंटरफ़ेस; सशुल्क API।
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - सशुल्क
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - निःशुल्क नहीं (केवल **100 निःशुल्क** खोजें)
- [https://www.domainiq.com/](https://www.domainiq.com) - निःशुल्क नहीं
- [https://securitytrails.com/](https://securitytrails.com/) - वर्तमान DNS/सबडोमेन के लिए सीमित निःशुल्क API पहुँच; ऐतिहासिक और रिवर्स लुकअप के लिए सशुल्क प्लान आवश्यक है।
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - साइन अप करने पर 500 निःशुल्क API क्रेडिट; उसके बाद सशुल्क।

आप [**DomLink** ](https://github.com/vysecurity/DomLink)का उपयोग करके इस काम को स्वचालित कर सकते हैं (इसके लिए whoxy API key आवश्यक है)।\
आप [amass](https://github.com/owasp-amass/amass) से कुछ स्वचालित रिवर्स whois खोज भी कर सकते हैं: `amass intel -d tesla.com -whois`

**ध्यान दें कि हर बार कोई नया डोमेन मिलने पर, आप इस तकनीक का उपयोग करके और डोमेन नाम खोज सकते हैं।**

### <span class="translation-source-anchor" id="trackers"></span>**ट्रैकर्स**

अगर आपको 2 अलग-अलग पेजों पर एक ही ट्रैकर की **एक ही ID** मिलती है, तो आप मान सकते हैं कि **दोनों पेज** **एक ही टीम द्वारा प्रबंधित** किए जाते हैं।\
उदाहरण के लिए, अगर आपको कई पेजों पर एक ही **Google Analytics ID** या एक ही **Adsense ID** दिखाई दे।

कुछ पेज और टूल आपको इन और अन्य ट्रैकर्स के आधार पर खोज करने देते हैं:

- [**उडोन**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - **सशुल्क** वेब और API सेवा ([मूल्य निर्धारण](https://www.stackscan.com/pricing)); फिलहाल किसी निःशुल्क प्लान का विज्ञापन नहीं किया जाता। किसी भी सर्व किए गए एसेट के आधार पर संबंधित खोज करें—सिर्फ़ ट्रैकर ID के आधार पर नहीं: किसी स्क्रिप्ट का पाथ, स्वयं होस्ट किए गए बंडल का नाम, या वह होस्ट जहाँ से एसेट लोड होता है। यह उन सभी साइटों की सूची देता है जिन पर वह एसेट मौजूद है।

API किसी एक डोमेन के लिए टेक स्टैक लौटाता है, जो यह पुष्टि करने के लिए उपयोगी है कि संभावित एसेट उसी डोमेन समूह से संबंधित है:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

यह हर पहचानी गई तकनीक को उसकी श्रेणी के साथ लौटाता है। एसेट के आधार पर संबंधित खोज फिलहाल केवल वेब पर उपलब्ध है; API प्रति-डोमेन लुकअप की सुविधा देता है।

### <span class="translation-source-anchor" id="favicon"></span>**फ़ेविकॉन**

क्या आप जानते हैं कि एक ही फ़ेविकॉन आइकन हैश खोजकर हम अपने लक्ष्य से संबंधित डोमेन और सबडोमेन ढूँढ़ सकते हैं? [@m4ll0k2](https://twitter.com/m4ll0k2) द्वारा बनाया गया [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) टूल ठीक यही करता है। इसका उपयोग इस तरह करें:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![फ़ेविकॉन हैश साझा करने वाले डोमेन खोजने के लिए इस्तेमाल किए गए Favihash के परिणाम](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

सरल शब्दों में, favihash हमें ऐसे डोमेन खोजने में मदद करेगा जिनके फ़ेविकॉन आइकन का हैश हमारे लक्ष्य के समान हो।

![समान फ़ेविकॉन हैश वाले डोमेन खोजने के लिए इस्तेमाल किया गया favihash आउटपुट](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

उसी तकनीक के अन्य उजागर इंस्टेंस खोजने के लिए किसी ज्ञात फ़ेविकॉन हैश को Shodan या FOFA में पिवट के रूप में इस्तेमाल करें।<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

वेब के **फ़ेविकॉन हैश की गणना** इस तरह कर सकते हैं (फ़ेविकॉन के **base64-एन्कोड किए गए** बाइट्स पर MMH3):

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

आप [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) के साथ बड़े पैमाने पर फ़ेविकॉन हैश भी प्राप्त कर सकते हैं और फिर Shodan/Censys में पिवट कर सकते हैं।

फ़ेविकॉन फ़िंगरप्रिंट को सुराग मानें और आसपास के संकेतों से उनकी पुष्टि करें।<sup>[[3]](#references)[[4]](#references)</sup>

- **हैश को प्रमाण नहीं, बल्कि एक संकेत मानें**: MMH3 संक्षिप्त होता है; टकराव, दोबारा इस्तेमाल किए गए आइकन और जानबूझकर की गई नकल संभव हैं।
- **सिर्फ़ ... तक सीमित न रहें** `/favicon.ico`: फ़्रेमवर्क/बिल्ड पाथ, manifest फ़ाइलें, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, इनलाइन डेटा URL और HTML `<link rel="icon">` टैग जाँचें।
- **WAF/SSO/IdP नियंत्रणों के पीछे भी स्थिर एसेट उपलब्ध रह सकते हैं**: आइकन को सीधे अनुरोध करें और `ETag`, `Last-Modified`, रीडायरेक्ट तथा कैश हेडर की समीक्षा करें।
- **आसपास के संकेतों से मिलानों की पुष्टि करें**: शीर्षक, HTML/बॉडी हैश, हेडर, TLS प्रमाणपत्र के विषय/SAN, उत्पाद घटक और उजागर पोर्ट की तुलना करें।
- **HTML/बॉडी हैश के आधार पर समूह बनाएँ**: एकसमान टेम्पलेट फ़िंगरप्रिंट को मज़बूत करता है; अलग-अलग टेम्पलेट सामान्य या साझा आइकन का संकेत देते हैं।
- **असंबंधित हस्ताक्षरों, पोर्ट और उत्पादों में दिखने वाले हैश को संभावित हनीपॉट या प्लेसहोल्डर मानें।**
- **अस्पष्ट लक्ष्यों पर, किसी असली पेज की तुलना ऐसे गैर-मौजूद पाथ से करें** जैसे `/_favicon_probe_<8-hex>`; मिलते-जुलते होस्टिंग या पार्किंग जवाब साझा आइकन की वजह समझा सकते हैं।
- **फ़ेविकॉन हैश को उत्पादों और CPE से जोड़ने वाले Nuclei डिटेक्शन नियमों या सार्वजनिक डेटासेट से शुरुआती जाँच करें।**
- **IP-केंद्रित कवरेज की कमी याद रखें**: CDN के पीछे, SNI-रूट किए गए, anycast और केवल-डोमेन वाले सरफ़ेस Shodan-जैसे डेटासेट में छूट सकते हैं।

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**कॉपीराइट / विशिष्ट स्ट्रिंग**

वेब पेजों के भीतर ऐसे **स्ट्रिंग खोजें जो एक ही संगठन की अलग-अलग वेबसाइटों पर साझा हो सकते हैं**। **कॉपीराइट स्ट्रिंग** इसका अच्छा उदाहरण हो सकती है। फिर उस स्ट्रिंग को **google**, दूसरे **ब्राउज़रों** या यहाँ तक कि **shodan** में खोजें: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**CRT समय**

अक्सर एक cron जॉब होती है, जैसे

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

सर्वर के सभी प्रमाणपत्रों को एक ही समय पर नवीनीकृत करने के लिए। प्रमाणपत्रों के टाइमस्टैम्प या सर्टिफिकेट-ट्रांसपेरेंसी लॉग की स्थितियों का सहसंबंध करने से संबंधित डोमेन का पता चल सकता है।<sup>[[6]](#references)</sup>

**सर्टिफिकेट ट्रांसपेरेंसी** लॉग का भी सीधे उपयोग करें:

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**अराजकता-क्लाइंट**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>मेल DMARC जानकारी

आप [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) जैसी वेबसाइट या [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) जैसे टूल का उपयोग करके **एक जैसी DMARC जानकारी साझा करने वाले डोमेन और सबडोमेन** खोज सकते हैं।\
एक और उपयोगी सेवा है [**dmarcian**](https://dmarcian.com/)।

### <span class="translation-source-anchor" id="passive-takeover"></span>**निष्क्रिय टेकओवर**

जब कोई क्लाउड प्रदाता IP फिर से आवंटित करता है, तो छोड़ा गया A रिकॉर्ड फिर से पहुँच योग्य हो सकता है। संदर्भित शोध में एक अवसरवादी कार्यप्रवाह दिखाया गया है, जो एक इंस्टेंस उपलब्ध कराता है और उसके पते का निष्क्रिय DNS डेटा से मिलान करता है; टेकओवर परिदृश्यों का परीक्षण केवल अधिकृत दायरे में करें।<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**अन्य तरीके**

जब भी आपको कोई नया डोमेन मिले, लागू खोज-पिवट दोहराएँ: हर नतीजे से अतिरिक्त प्रमाणपत्र नाम, निष्क्रिय-DNS संबंध, फ़ेविकॉन मिलान और संगठन पहचानकर्ता सामने आ सकते हैं, जो शुरुआती डोमेन से दिखाई नहीं दे रहे थे।<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

चूँकि अब आपको उस संगठन का नाम पता है जिसके पास IP स्पेस है, आप Shodan में इस डेटा से खोज सकते हैं: `org:"Tesla, Inc."` मिले हुए होस्ट में TLS प्रमाणपत्र देखें कि कहीं कोई नया अप्रत्याशित डोमेन तो नहीं है।

आप मुख्य वेब पेज का **TLS प्रमाणपत्र** देख सकते हैं, **संगठन का नाम** प्राप्त कर सकते हैं और फिर **shodan** को ज्ञात सभी वेब पेजों के **TLS प्रमाणपत्रों** में उस नाम को इस फ़िल्टर से खोज सकते हैं: `ssl:"Tesla Motors"` या [**sslsearch**](https://github.com/HarshVaragiya/sslsearch) जैसे टूल का उपयोग करें।

**Assetfinder**

[**Assetfinder** ](https://github.com/tomnomnom/assetfinder)एक ऐसा टूल है जो मुख्य डोमेन से **संबंधित डोमेन** और उनके **सबडोमेन** खोजता है—काफ़ी शानदार।

**निष्क्रिय DNS / ऐतिहासिक DNS**

निष्क्रिय DNS डेटा ऐसे **पुराने और भूले हुए रिकॉर्ड** खोजने के लिए बहुत उपयोगी है, जो अब भी रिज़ॉल्व होते हैं या जिनका टेकओवर किया जा सकता है। देखें:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**कमज़ोरियों की तलाश**

कुछ [डोमेन टेकओवर](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover) की जाँच करें। हो सकता है कोई कंपनी **किसी डोमेन का उपयोग कर रही हो** , लेकिन उसने **उसका स्वामित्व खो दिया हो**। बस उसे (अगर काफ़ी सस्ता हो तो) रजिस्टर करें और कंपनी को इसकी जानकारी दें।

अगर आपको **ऐसा कोई डोमेन मिले जिसका IP अलग हो** उन IP से जिन्हें आपने एसेट खोज के दौरान पहले ही पाया है, तो आपको Nessus या OpenVAS का उपयोग करके **कमज़ोरियों का बुनियादी स्कैन** और [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **nmap/masscan/shodan** से करना चाहिए। चल रही सेवाओं के आधार पर, आप **इस किताब में उन पर "हमला" करने के कुछ तरीके** पा सकते हैं।\
_ध्यान दें कि कभी-कभी डोमेन ऐसे IP पर होस्ट किया जाता है जिस पर क्लाइंट का नियंत्रण नहीं होता, इसलिए वह दायरे में नहीं आता। सावधान रहें।_

## <span class="translation-source-anchor" id="subdomains"></span>सबडोमेन

> हमें दायरे में शामिल सभी कंपनियों, हर कंपनी की सभी संपत्तियों और कंपनियों से संबंधित सभी डोमेन के बारे में पता है।

अब मिले हुए हर डोमेन के सभी संभावित सबडोमेन खोजने का समय है।

> [!TIP]
> ध्यान दें कि डोमेन खोजने के कुछ टूल और तकनीकें सबडोमेन खोजने में भी मदद कर सकती हैं

### **DNS**

आइए **सबडोमेन** को **DNS** रिकॉर्ड से प्राप्त करने की कोशिश करें। हमें **ज़ोन ट्रांसफ़र** की भी कोशिश करनी चाहिए (अगर यह असुरक्षित हो, तो इसकी रिपोर्ट करें)।

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

सबडोमेन खोज से आगे बढ़कर इंफ़्रास्ट्रक्चर, प्रतिष्ठा, उल्लंघन रिकॉर्ड और डेटा संवर्धन को कवर करने वाले API और प्लेटफ़ॉर्म के लिए, [टोही और ख़तरा-खुफ़िया API कैटलॉग](reconnaissance-and-threat-intelligence-apis.md) देखें।

कई सबडोमेन प्राप्त करने का सबसे तेज़ तरीका बाहरी स्रोतों में खोज करना है। सबसे ज़्यादा इस्तेमाल किए जाने वाले **टूल** ये हैं (बेहतर नतीजों के लिए API कुंजियाँ कॉन्फ़िगर करें):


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

**अन्य दिलचस्प टूल/API** भी हैं, जो सीधे तौर पर सबडोमेन खोजने में विशेषज्ञ न होने पर भी, सबडोमेन ढूँढ़ने में उपयोगी हो सकते हैं, जैसे:

- मुफ़्त API [**IP.THC.ORG**](https://ip.thc.org)

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB मुफ़्त API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- मुफ़्त API [**RapidDNS**](https://rapiddns.io)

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

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **और** [**subscraper**](https://github.com/Cillian-Collins/subscraper): ये वेब को खंगालकर JS फ़ाइलें ढूँढ़ते हैं और उनसे सबडोमेन निकालते हैं।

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

- [**SecurityTrails**](https://securitytrails.com/) मौजूदा DNS और सबडोमेन डेटा के लिए सीमित मुफ़्त API एक्सेस देता है; ऐतिहासिक DNS/IP डेटा के लिए सशुल्क योजना आवश्यक है।
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

यह प्रोजेक्ट **बग-बाउंटी कार्यक्रमों से संबंधित सभी सबडोमेन मुफ़्त में** उपलब्ध कराता है। आप इस डेटा को [chaospy](https://github.com/Moaaz-0x/chaospy) का उपयोग करके भी देख सकते हैं, या इस प्रोजेक्ट द्वारा उपयोग किए गए स्कोप को भी [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs) देख सकते हैं

आपको इनमें से कई टूल की **तुलना** यहाँ मिल सकती है: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**DNS ब्रूट फ़ोर्स**

आइए, संभावित सबडोमेन नामों का इस्तेमाल करके DNS सर्वरों पर ब्रूट फ़ोर्स कर नए **सबडोमेन** खोजने की कोशिश करें।

इस काम के लिए आपको कुछ **आम सबडोमेन वर्डलिस्ट की ज़रूरत होगी, जैसे**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

और अच्छे DNS रिज़ॉल्वर के IP भी। विश्वसनीय DNS रिज़ॉल्वर की सूची बनाने के लिए, आप [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) से रिज़ॉल्वर डाउनलोड कर सकते हैं और उन्हें फ़िल्टर करने के लिए [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) का उपयोग कर सकते हैं। या आप इसका उपयोग कर सकते हैं: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

DNS ब्रूट-फ़ोर्स के लिए सबसे ज़्यादा अनुशंसित टूल हैं:

- [**massdns**](https://github.com/blechschmidt/massdns): यह प्रभावी DNS ब्रूट-फ़ोर्स करने वाला पहला टूल था। यह बहुत तेज़ है, लेकिन इससे गलत सकारात्मक नतीजे मिलने की आशंका रहती है।

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): मेरी राय में यह केवल 1 रिज़ॉल्वर का उपयोग करता है

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- [**shuffledns**](https://github.com/projectdiscovery/shuffledns) `massdns` पर आधारित एक रैपर है, जिसे go में लिखा गया है। यह सक्रिय ब्रूट-फ़ोर्सिंग के ज़रिए मान्य सबडोमेन की गणना करने के साथ-साथ, वाइल्डकार्ड को संभालते हुए सबडोमेन रिज़ॉल्व करने और आसान इनपुट-आउटपुट सहायता भी देता है।

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): यह भी `massdns` का उपयोग करता है।

```
puredns bruteforce all.txt domain.com
```

- [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) डोमेन नामों पर एसिंक्रोनस रूप से ब्रूट फ़ोर्स करने के लिए asyncio का उपयोग करता है।

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>DNS ब्रूट-फ़ोर्स का दूसरा दौर

ओपन सोर्स और ब्रूट-फ़ोर्सिंग के ज़रिए सबडोमेन खोजने के बाद, आप और भी सबडोमेन खोजने की कोशिश के लिए मिले हुए सबडोमेन के रूपांतर बना सकते हैं। इस काम के लिए कई टूल उपयोगी हैं:

- [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** दिए गए डोमेन और सबडोमेन से कई रूपांतर बनाता है।

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): दिए गए डोमेन और सबडोमेन से कई रूपांतर बनाता है।
  - आप goaltdns के रूपांतरों की **वर्डलिस्ट** [**यहाँ**](https://github.com/subfinder/goaltdns/blob/master/words.txt) पा सकते हैं।

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** दिए गए डोमेन और सबडोमेन से कई रूपांतर बनाता है। अगर रूपांतरों की फ़ाइल निर्दिष्ट नहीं की गई है, तो gotator अपनी फ़ाइल का उपयोग करेगा।

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): सबडोमेन के रूपांतर बनाने के अलावा, यह उन्हें रिज़ॉल्व करने की कोशिश भी कर सकता है (हालाँकि पहले बताए गए टूल का उपयोग करना बेहतर है)।
  - आप altdns permutations **wordlist** [**यहाँ**](https://github.com/infosec-au/altdns/blob/master/words.txt) से प्राप्त कर सकते हैं।

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): सबडोमेन के permutations, mutations और बदलाव करने का एक अन्य टूल। यह परिणाम को brute force करेगा (यह DNS wild card का समर्थन नहीं करता)।
  - आप dmut क्रमचय शब्दसूची [**यहाँ**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt) प्राप्त कर सकते हैं।

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** किसी डोमेन के आधार पर, यह बताए गए पैटर्न के अनुसार **नए संभावित सबडोमेन नाम बनाता है** , ताकि अधिक सबडोमेन खोजे जा सकें।

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>स्मार्ट permutations जनरेशन

- [**regulator**](https://github.com/cramppet/regulator): खोजे गए सबडोमेन से regex-जैसे पैटर्न सीखता है और रिज़ॉल्व करने के लिए संभावित नाम बनाता है।<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** _subzuf_ एक सबडोमेन brute-force फ़ज़र है, जो बेहद सरल लेकिन प्रभावी DNS response-निर्देशित एल्गोरिदम के साथ काम करता है। यह दिए गए इनपुट डेटा के सेट—जैसे अनुकूलित wordlist या ऐतिहासिक DNS/TLS रिकॉर्ड—का उपयोग करके सटीक रूप से अधिक संबंधित डोमेन नाम बनाता है और DNS स्कैन के दौरान जुटाई गई जानकारी के आधार पर उन्हें लूप में और विस्तार देता है।

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**सबडोमेन खोज वर्कफ़्लो**

Trickest वर्कफ़्लो के उदाहरण दोहराए जा सकने वाले सबडोमेन एन्यूमरेशन के लिए OSINT, DNS brute force और permutation चरणों को जोड़ते हैं।<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / वर्चुअल होस्ट**

अगर आपको ऐसा IP पता मिला है जिसमें सबडोमेन से संबंधित **एक या कई वेब पेज** हैं, तो आप **OSINT स्रोतों** में किसी IP के डोमेन देखकर या उस IP में **VHost डोमेन नामों को brute-force करके** **उस IP पर मौजूद वेबसाइटों वाले अन्य सबडोमेन खोजने** की कोशिश कर सकते हैं।

#### OSINT

आप [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **या अन्य APIs** का उपयोग करके IP में कुछ **VHosts खोज सकते हैं**।

**ब्रूट फ़ोर्स**

अगर आपको संदेह है कि कोई सबडोमेन वेब सर्वर में छिपा हो सकता है, तो आप उसे brute force करने की कोशिश कर सकते हैं:

नाम-आधारित vhosts के लिए, `Host` हेडर को fuzz करें और डिफ़ॉल्ट प्रतिक्रिया को फ़िल्टर करने के लिए ffuf के auto-calibration का उपयोग करें।<sup>[[2]](#references)</sup>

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

### <span class="translation-source-anchor" id="cors-brute-force"></span>**CORS पर ब्रूट फ़ोर्स हमला**

कभी-कभी आपको ऐसे पेज मिलेंगे जो केवल तभी _**Access-Control-Allow-Origin**_ हेडर लौटाते हैं, जब _**Origin**_ हेडर में कोई मान्य डोमेन/सबडोमेन सेट हो। ऐसी स्थितियों में, आप इस व्यवहार का दुरुपयोग करके नए **सबडोमेन** **खोज** सकते हैं।

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**बकेट Brute Force**

**सबडोमेन** ढूँढ़ते समय ध्यान दें कि क्या वे किसी भी प्रकार के **बकेट** की ओर **इशारा** कर रहे हैं, और ऐसा होने पर [**अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)**।**\
इसके अलावा, चूँकि इस बिंदु पर आपको दायरे के सभी डोमेन पता होंगे, संभावित बकेट नामों पर [**ब्रूट फोर्स करें और अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)।

### <span class="translation-source-anchor" id="monitorization"></span>**निगरानी**

आप **निगरानी** करके पता लगा सकते हैं कि किसी डोमेन के **नए सबडोमेन** बनाए गए हैं या नहीं। [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py)के ज़रिए **सर्टिफ़िकेट ट्रांसपेरेंसी** लॉग की निगरानी करें।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**कमज़ोरियों की तलाश**

संभावित [**सबडोमेन टेकओवर**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover) की जाँच करें।\
अगर **सबडोमेन** किसी **S3 बकेट** की ओर इंगित करता है, तो [**अनुमतियाँ जाँचें**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum)।

अगर आपको ऐसा कोई **सबडोमेन मिलता है जिसका IP अलग** है उन IP से जिन्हें आपने एसेट डिस्कवरी में पहले ही पाया है, तो आपको **बुनियादी कमज़ोरी स्कैन** (Nessus या OpenVAS का इस्तेमाल करके) और [**पोर्ट स्कैन**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **nmap/masscan/shodan** के साथ करना चाहिए। चल रही सेवाओं के आधार पर, आप **इस किताब में उन पर "हमला" करने के कुछ तरीके** पा सकते हैं।\
_ध्यान दें कि कभी-कभी सबडोमेन ऐसे IP पर होस्ट होता है जो क्लाइंट के नियंत्रण में नहीं होता, इसलिए वह दायरे में नहीं आता। सावधान रहें।_

## <span class="translation-source-anchor" id="ips"></span>IP

शुरुआती चरणों में आपने शायद **कुछ IP रेंज, डोमेन और सबडोमेन खोजे होंगे**।\
अब **उन रेंज के सभी IP इकट्ठा करने** और **डोमेन/सबडोमेन के लिए DNS क्वेरी करने** का समय है।

निम्नलिखित जैसी सेवाओं का उपयोग करके, आप **डोमेन और सबडोमेन द्वारा पहले इस्तेमाल किए गए IP** भी खोज सकते हैं। ये IP अब भी क्लाइंट के स्वामित्व में हो सकते हैं (और आपको [**CloudFlare बायपास**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md) खोजने में मदद कर सकते हैं)।

- [**SecurityTrails**](https://securitytrails.com/) (ऐतिहासिक DNS/IP डेटा के लिए सशुल्क प्लान आवश्यक है)

किसी खास IP पते की ओर इंगित करने वाले डोमेन भी [**hakip2host**](https://github.com/hakluke/hakip2host) टूल या [**NetAPI**](https://netapi.com/lookup-ip/) जैसी ऑनलाइन रिवर्स IP लुकअप सेवा से जाँच सकते हैं।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**कमज़ोरियों की तलाश**

**CDN से संबंधित न होने वाले सभी IP का पोर्ट स्कैन करें** (क्योंकि वहाँ आपको शायद कुछ दिलचस्प नहीं मिलेगा)। खोजी गई चल रही सेवाओं में आपको **कमज़ोरियाँ मिल सकती हैं**।

**होस्ट स्कैन करने के तरीके के बारे में** **एक** [**गाइड**](../pentesting-network/index.html) ढूँढ़ें।

## <span class="translation-source-anchor" id="web-servers-hunting"></span>वेब सर्वरों की खोज

> हमने सभी कंपनियाँ और उनकी एसेट खोज ली हैं और हमें दायरे के IP रेंज, डोमेन और सबडोमेन पता हैं। अब वेब सर्वर खोजने का समय है।

पिछले चरणों में आपने शायद पहले ही **खोजे गए IP और डोमेन की टोही** कर ली होगी, इसलिए संभव है कि आपको **सभी संभावित वेब सर्वर पहले ही मिल गए हों**। लेकिन अगर ऐसा नहीं हुआ है, तो अब हम दायरे के भीतर वेब सर्वर खोजने के कुछ **तेज़ तरीके** देखेंगे।

ध्यान दें कि यह **वेब ऐप्स की खोज पर केंद्रित** होगा, इसलिए आपको **कमज़ोरी स्कैन** और **पोर्ट स्कैनिंग** भी करनी चाहिए (**अगर दायरे के नियमों में इसकी अनुमति हो** )।

**वेब** सर्वरों से संबंधित **खुले पोर्ट** खोजने का एक **तेज़ तरीका** यहाँ [**masscan उपलब्ध है** ](../pentesting-network/index.html#http-port-discovery)।\
वेब सर्वरों को खोजने के लिए एक और आसान टूल है [**httprobe**](https://github.com/tomnomnom/httprobe)**,** [**fprobe**](https://github.com/theblackturtle/fprobe) और [**httpx**](https://github.com/projectdiscovery/httpx)। आप बस डोमेन की एक सूची देते हैं और यह पोर्ट 80 (http) और 443 (https) से कनेक्ट करने की कोशिश करेगा। इसके अतिरिक्त, आप अन्य पोर्ट आज़माने का निर्देश दे सकते हैं:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**स्क्रीनशॉट**

अब जब आपने दायरे में मौजूद **सभी वेब सर्वरों** (कंपनी के **IP** और सभी **डोमेन** तथा **सबडोमेन** में से) का पता लगा लिया है, तो शायद आपको **समझ नहीं आ रहा होगा कि शुरुआत कहाँ से करें**। तो इसे आसान बनाते हैं और सबसे पहले उन सभी के स्क्रीनशॉट लेते हैं। सिर्फ़ **नज़र डालने** से ही **मुख्य पृष्ठ** पर आपको ऐसे **अजीब** एंडपॉइंट मिल सकते हैं जिनके **अधिक** **असुरक्षित होने की संभावना** है।

इस विचार को आज़माने के लिए आप [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), [**Gowitness**](https://github.com/sensepost/gowitness) या [**webscreenshot**](https://github.com/maaaaz/webscreenshot)**।**

इसके अलावा, आप [**eyeballer**](https://github.com/BishopFox/eyeballer) का इस्तेमाल करके सभी **स्क्रीनशॉट** की जाँच करवा सकते हैं, ताकि यह बता सके कि **किनमें कमज़ोरियाँ होने की संभावना है** और किनमें नहीं।

## <span class="translation-source-anchor" id="public-cloud-assets"></span>पब्लिक क्लाउड एसेट

किसी कंपनी से जुड़े संभावित क्लाउड एसेट खोजने के लिए आपको **उस कंपनी की पहचान करने वाले कीवर्ड की सूची से शुरुआत करनी चाहिए**। उदाहरण के लिए, किसी क्रिप्टो कंपनी के लिए आप ऐसे शब्द इस्तेमाल कर सकते हैं: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`।

आपको **बकेट में इस्तेमाल होने वाले आम शब्दों** की वर्डलिस्ट भी चाहिए होंगी:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

फिर, इन शब्दों से आपको **संयोजन** बनाने चाहिए (ज़्यादा जानकारी के लिए [**दूसरा चरण: DNS ब्रूट-फोर्स**](#second-dns-bruteforce-round) देखें)।

बनी हुई वर्डलिस्ट के साथ आप [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **या** [**S3Scanner**](https://github.com/sa7mon/S3Scanner)**।**

याद रखें कि क्लाउड एसेट खोजते समय आपको **AWS में सिर्फ़ बकेट ही नहीं, दूसरी चीज़ें भी तलाशनी चाहिए**।

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**कमज़ोरियों की तलाश**

अगर आपको **खुले बकेट या उजागर किए गए क्लाउड फ़ंक्शन** जैसी चीज़ें मिलें, तो आपको **उन तक पहुँचकर** यह देखना चाहिए कि वे क्या उपलब्ध कराते हैं और क्या आप उनका दुरुपयोग कर सकते हैं।

## <span class="translation-source-anchor" id="emails"></span>ईमेल

दायरे में मौजूद **डोमेन** और **सबडोमेन** से आपके पास **ईमेल खोजना शुरू करने के लिए ज़रूरी सब कुछ** है। कंपनी के ईमेल खोजने के लिए मेरे लिए ये **API** और **टूल** सबसे अच्छे साबित हुए हैं:

- [**theHarvester**](https://github.com/laramies/theHarvester) - API के साथ
- [**https://hunter.io/**](https://hunter.io/) का API (मुफ़्त संस्करण)
- [**https://app.snov.io/**](https://app.snov.io/) का API (मुफ़्त संस्करण)
- [**https://minelead.io/**](https://minelead.io/) का API (मुफ़्त संस्करण)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**कमज़ोरियों की तलाश**

बाद में **वेब लॉगिन और प्रमाणीकरण सेवाओं (जैसे SSH) पर ब्रूट-फ़ोर्स हमले करने** के लिए ईमेल काम आएंगे। **फ़िशिंग हमलों** के लिए भी इनकी ज़रूरत होती है। इसके अलावा, ये API आपको ईमेल के पीछे मौजूद व्यक्ति के बारे में और भी **जानकारी** देंगे, जो फ़िशिंग अभियान के लिए उपयोगी है।

## <span class="translation-source-anchor" id="credential-leaks"></span>क्रेडेंशियल लीक

**डोमेन,** **सबडोमेन** और **ईमेल** की मदद से आप उन ईमेल से जुड़े ऐसे क्रेडेंशियल खोजना शुरू कर सकते हैं जो पहले लीक हुए हैं:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**कमज़ोरियों की तलाश**

अगर आपको **मान्य लीक हुए** क्रेडेंशियल मिलते हैं, तो यह बहुत आसान जीत है।

## <span class="translation-source-anchor" id="secrets-leaks"></span>सीक्रेट लीक

क्रेडेंशियल लीक कंपनियों के उन हैक से जुड़े होते हैं जिनमें **संवेदनशील जानकारी लीक करके बेची गई** थी। हालाँकि, कंपनियाँ **अन्य लीक** से भी प्रभावित हो सकती हैं, जिनकी जानकारी उन डेटाबेस में नहीं होती:

### <span class="translation-source-anchor" id="github-leaks"></span>GitHub लीक

क्रेडेंशियल और API, **कंपनी** के **सार्वजनिक रिपॉज़िटरी** या उस कंपनी में काम करने वाले **उपयोगकर्ताओं** के रिपॉज़िटरी में लीक हो सकते हैं।\
आप **Leakos** [**टूल**](https://github.com/carlospolop/Leakos) का उपयोग करके किसी **संगठन** और उसके **डेवलपर्स** के सभी **सार्वजनिक रिपॉज़िटरी** **डाउनलोड** कर सकते हैं और उन पर [**gitleaks**](https://github.com/gitleaks/gitleaks) अपने आप चला सकते हैं।

**Leakos** का उपयोग उसे दिए गए **URL** के **टेक्स्ट** पर भी **gitleaks** चलाने के लिए किया जा सकता है, क्योंकि कभी-कभी **वेब पेजों में भी सीक्रेट होते हैं**।

#### <span class="translation-source-anchor" id="github-dorks"></span>GitHub डॉर्क्स

संगठन में खोजने के लिए संभावित **GitHub डॉर्क्स** देखने हेतु [GitHub dorks और leaks पेज](github-leaked-secrets.md) देखें।

### <span class="translation-source-anchor" id="pastes-leaks"></span>पेस्ट साइटों पर लीक

कभी-कभी हमलावर या सिर्फ़ कर्मचारी **कंपनी की सामग्री किसी पेस्ट साइट पर प्रकाशित कर देते हैं**। इसमें **संवेदनशील जानकारी** हो भी सकती है और नहीं भी, लेकिन इसे खोजना बहुत उपयोगी है।\
एक ही समय में 80 से अधिक पेस्ट साइटों पर खोज करने के लिए आप [**Pastos**](https://github.com/carlospolop/Pastos) टूल का उपयोग कर सकते हैं।

### <span class="translation-source-anchor" id="google-dorks"></span>Google डॉर्क्स

पुराने लेकिन असरदार Google डॉर्क्स, **ऐसी उजागर जानकारी खोजने के लिए हमेशा उपयोगी होते हैं जो वहाँ नहीं होनी चाहिए**। एकमात्र समस्या यह है कि [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) में कई **हज़ार** संभावित क्वेरीज़ हैं, जिन्हें आप मैन्युअल रूप से नहीं चला सकते। इसलिए, आप अपने पसंदीदा 10 चुन सकते हैं या उन सभी को **चलाने के लिए** [**Gorks**](https://github.com/carlospolop/Gorks) **जैसे किसी टूल का** इस्तेमाल कर सकते हैं।

_ध्यान दें कि जो टूल नियमित Google ब्राउज़र का उपयोग करके पूरा डेटाबेस चलाने की कोशिश करते हैं, वे कभी खत्म नहीं होंगे, क्योंकि Google आपको बहुत जल्द ब्लॉक कर देगा।_

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**कमज़ोरियों की तलाश**

अगर आपको **मान्य लीक हुए** क्रेडेंशियल या API टोकन मिलते हैं, तो यह बहुत आसान सफलता है।

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>सार्वजनिक कोड की कमज़ोरियाँ

अगर आपको पता चलता है कि कंपनी के पास **ओपन-सोर्स कोड** है, तो आप उसका **विश्लेषण** कर सकते हैं और उसमें **कमज़ोरियाँ** खोज सकते हैं।

**भाषा के आधार पर** , आप अलग-अलग **टूल** इस्तेमाल कर सकते हैं; [सोर्स-कोड समीक्षा टूल की](../../network-services-pentesting/pentesting-web/code-review-tools.md) सूची देखें।

कुछ मुफ़्त सेवाएँ भी हैं जो आपको सार्वजनिक रिपॉज़िटरी **स्कैन करने** देती हैं, जैसे:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**पेंटेस्टिंग वेब कार्यप्रणाली**](../../network-services-pentesting/pentesting-web/index.html)

बग हंटर्स द्वारा पाई गई **ज़्यादातर कमज़ोरियाँ** **वेब एप्लिकेशन** में होती हैं, इसलिए इस बिंदु पर मैं **वेब एप्लिकेशन परीक्षण कार्यप्रणाली** के बारे में बात करना चाहूँगा, और आप यह जानकारी [**यहाँ पा सकते हैं**](../../network-services-pentesting/pentesting-web/index.html)।

मैं [**वेब ऑटोमेटेड स्कैनर के ओपन-सोर्स टूल**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners) वाले अनुभाग का विशेष रूप से उल्लेख करना चाहता हूँ, क्योंकि, भले ही आपको उनसे बहुत संवेदनशील कमज़ोरियाँ मिलने की उम्मीद नहीं करनी चाहिए, वे शुरुआती वेब जानकारी पाने के लिए उन्हें **वर्कफ़्लो में शामिल करने** के काम आते हैं।

## <span class="translation-source-anchor" id="recapitulation"></span>पुनरावलोकन

> बधाई हो! इस बिंदु पर आपने **सभी बुनियादी गणना** पहले ही कर ली है। हाँ, यह बुनियादी है, क्योंकि इससे कहीं ज़्यादा गणना की जा सकती है (आगे और तरकीबें देखेंगे)।

तो आप पहले ही यह कर चुके हैं:

1. दायरे में आने वाली सभी **कंपनियों** को खोज लिया
2. कंपनियों की सभी **संपत्तियाँ** खोज लीं (और अगर दायरे में था तो कुछ कमज़ोरियों के लिए स्कैन भी किया)
3. कंपनियों से जुड़े सभी **डोमेन** खोज लिए
4. डोमेन के सभी **सबडोमेन** खोज लिए (क्या किसी सबडोमेन पर कब्ज़ा किया जा सकता है?)
5. स्कोप के अंदर सभी **IP** (CDN से आने वाले और **CDN से नहीं आने वाले**) खोजे।
6. सभी **वेब सर्वर** खोजे और उनका **स्क्रीनशॉट** लिया (क्या कुछ अजीब दिखा, जिसकी और गहराई से जाँच करनी चाहिए?)
7. कंपनी से संबंधित सभी **संभावित सार्वजनिक क्लाउड एसेट** खोजे।
8. **ईमेल**, **क्रेडेंशियल लीक** और **सीक्रेट लीक** , जिनसे आपको **बहुत आसानी से बड़ी सफलता** मिल सकती है।
9. **आपको मिली सभी वेबसाइटों का पेंटेस्ट करना**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**पूर्ण रिकॉन के स्वचालित टूल**

ऐसे कई टूल उपलब्ध हैं जो किसी दिए गए स्कोप पर प्रस्तावित कार्रवाइयों का कुछ हिस्सा करते हैं।

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - थोड़ा पुराना है और अपडेट नहीं किया गया



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [जेसन हैडिक्स – बग हंटर की कार्यप्रणाली v4.0: रिकॉन संस्करण](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: गार्जियन](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – फ़ेविकॉन पर: ब्राउज़र आइकन से लेकर अटैक सरफ़ेस इंटेलिजेंस तक](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [देवांश बाथम (@Asm0d3us) – बग बाउंटीज़, OSINT आदि के लिए favicon.ico का हथियारीकरण](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [आर्सेनी शारोग्लाज़ोव – सर्टिफिकेट ट्रांसपेरेंसी पर समय-सहसंबंध हमले के ज़रिए डोमेन खोज](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – निष्क्रिय अधिग्रहण: एक महँगे सबडोमेन अधिग्रहण अभियान का पर्दाफ़ाश (और अनुकरण)](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: उपडोमेन खोजने की एक अनूठी विधि](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – संपूर्ण सबडोमेन खोज कार्यप्रवाह, भाग 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – स्वचालित Trickest वर्कफ़्लो का उपयोग करके पूर्ण सबडोमेन ब्रूट-फोर्स खोज, भाग 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – favihash आउटपुट का स्क्रीनशॉट](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
