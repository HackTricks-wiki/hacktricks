# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>रिकॉनिसेंस और खतरा-खुफिया एपीआई

{{#include ../../banners/hacktricks-training.md}}

ये सेवाएँ रिकॉनिसेंस, प्रतिष्ठा, डेटा उल्लंघन या डेटा संवर्धन संबंधी कार्यप्रवाहों में सहायता करती हैं। इनके एपीआई, कोटा, मूल्य निर्धारण और अनुमत उपयोग में अक्सर बदलाव होते रहते हैं; ग्राहक पहचानकर्ता या संवेदनशील डेटा भेजने से पहले विक्रेता के मौजूदा दस्तावेज़ और कार्य की अनुमति की पुष्टि करें। एसेट खोज के क्रम के लिए, [बाहरी रिकॉन पद्धति](README.md) देखें।

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[प्रोजेक्ट हनी पॉट](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

जाँचें कि क्या किसी IP पते का संबंध संदिग्ध या दुर्भावनापूर्ण गतिविधि से रहा है। इसके लिए खाते या API कुंजी की आवश्यकता हो सकती है।

## <span class="translation-source-anchor" id="botscout-2"></span>[**बॉटस्काउट**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

जाँचें कि क्या किसी IP पते, उपयोगकर्ता नाम या ईमेल पते का संबंध स्वचालित खाता पंजीकरण या अन्य रिपोर्ट की गई बॉट गतिविधि से रहा है।

## <span class="translation-source-anchor" id="hunter-3"></span>[हंटर](https://hunter.io/) <sup>[[3]](#references)</sup>

पेशेवर ईमेल पते और डोमेन-संबंधी संपर्क पैटर्न खोजें और सत्यापित करें। अनुरोध सीमाओं और अनुमत उपयोगों के लिए मौजूदा प्लान देखें।

## <span class="translation-source-anchor" id="alienvault-otx-4"></span>[एलियनवॉल्ट OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

IP पतों और डोमेन से जुड़े खतरा-खुफिया संकेतकों और गतिविधियों को खोजें।

## <span class="translation-source-anchor" id="clearbit-5"></span>[क्लियरबिट](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

उपलब्ध व्यावसायिक/प्रोफ़ाइल डेटा से किसी ईमेल पते, डोमेन या कंपनी की जानकारी समृद्ध करें। कवरेज, पहुँच और गोपनीयता संबंधी सीमाएँ मौजूदा उत्पाद और प्लान पर निर्भर करती हैं।

## <span class="translation-source-anchor" id="builtwith-6"></span>[बिल्टविथ](https://builtwith.com/) <sup>[[6]](#references)</sup>

वेबसाइटों पर देखी गई तकनीकों की पहचान करें और, जहाँ चुना गया प्लान अनुमति देता हो, ऐतिहासिक या संबंधपरक डेटा प्राप्त करें।

## <span class="translation-source-anchor" id="fraudguard-7"></span>[फ्रॉडगार्ड](https://fraudguard.io/) <sup>[[7]](#references)</sup>

जाँचें कि क्या किसी IP पते का संबंध संदिग्ध या दुर्भावनापूर्ण गतिविधि से है। मौजूदा API प्लान और सीमाओं की पुष्टि करें।

## <span class="translation-source-anchor" id="fortiguard-8"></span>[फोर्टिगार्ड](https://fortiguard.com/) <sup>[[8]](#references)</sup>

डोमेन, URL या IP पतों के लिए फोर्टिगार्ड वर्गीकरण और खतरा-खुफिया जानकारी देखें। उपलब्धता सेवा के अनुसार अलग-अलग होती है।

## <span class="translation-source-anchor" id="spamcop-9"></span>[स्पैमकॉप](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

जाँचें कि क्या किसी IP पते को रिपोर्ट की गई स्पैम गतिविधि के लिए सूचीबद्ध किया गया है।

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

सेवा के समुदाय और अन्य संकेतों के आधार पर किसी डोमेन की प्रतिष्ठा प्राप्त करें।

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

किसी IP पते के लिए भू-स्थान, ASN, संगठन और संबंधित मेटाडेटा प्राप्त करें। कोटा जानने के लिए मौजूदा प्लान देखें।

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

यह प्लेटफ़ॉर्म DNS और इन्फ्रास्ट्रक्चर संबंधी जानकारी देता है, जैसे ऐतिहासिक रिज़ॉल्यूशन, IP या नाम सर्वर से जुड़े डोमेन और संबंधित रिकॉर्ड। ऐतिहासिक DNS से पहले का ओरिजिन पता मिल सकता है, लेकिन इससे CDN को विश्वसनीय रूप से बायपास नहीं किया जा सकता और इसकी पुष्टि करना आवश्यक है।

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

उपलब्ध पहचान और व्यावसायिक विशेषताओं से ईमेल पते, डोमेन या कंपनी के नाम की जानकारी बढ़ाएँ। व्यक्तिगत डेटा को प्राधिकरण और गोपनीयता संबंधी आवश्यकताओं के अनुसार संभालें।

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (पुराने संस्करण से संक्रमण) <sup>[[14]](#references)</sup>

RiskIQ की PassiveTotal क्षमताएँ Microsoft Defender Threat Intelligence में स्थानांतरित हो गई हैं। उत्पाद की पहुँच, API और उपलब्ध सुविधाएँ बदल गई हैं, इसलिए PassiveTotal के पुराने अनुमानों के बजाय Microsoft के मौजूदा दस्तावेज़ देखें।

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

सेवा के पहुँच नियंत्रणों के अधीन, डोमेन, IP पते, ईमेल पते और अनुक्रमित ऐतिहासिक या लीक हुए डेटा खोजें।

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[IBM X-Force एक्सचेंज](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

खतरा-खुफिया और प्रतिष्ठा संबंधी डेटा के लिए IP पते और अन्य संकेतक खोजें।

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

इंटरनेट स्कैनिंग और सामान्य सेवा गतिविधि के अवलोकनों के लिए IP पते या रेंज खोजें। मौजूदा परीक्षण और सामुदायिक पहुँच की शर्तें देखें।

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

किसी IP पते, होस्ट या खोज क्वेरी के लिए इंटरनेट स्कैन और सेवा संबंधी जानकारी प्राप्त करें। API की पहुँच खाते के प्लान पर निर्भर करती है।

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

होस्ट, प्रमाणपत्र, डोमेन और इंटरनेट सेवाओं के डेटासेट खोजें; इसका डेटा मॉडल और कवरेज Shodan से अलग है।

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[GrayHatWarfare बकेट खोज](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

कीवर्ड के आधार पर सार्वजनिक रूप से देखे गए क्लाउड स्टोरेज ऑब्जेक्ट और बकेट का प्रदाता का इंडेक्स खोजें।

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

ईमेल पते, उपयोगकर्ता नाम, डोमेन और संबंधित रिकॉर्ड के लिए अनुक्रमित डेटा उल्लंघन जानकारी खोजें। इसका उपयोग केवल प्राधिकरण के साथ करें और उल्लंघन संबंधी डेटा को अनावश्यक रूप से उजागर करने से बचें।

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

ईमेल पते या किसी अन्य शब्द के उल्लेख के लिए अनुक्रमित पेस्ट सामग्री खोजें। इसे एकीकृत करने से पहले पुष्टि करें कि सेवा अब भी उपलब्ध है।

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

किसी ईमेल पते की प्रतिष्ठा और जोखिम संकेत प्राप्त करें।

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (ऐतिहासिक) <sup>[[24]](#references)</sup>

ऐतिहासिक रूप से लीक हुए ईमेल/पासवर्ड डेटा की खोज का प्रचार करता था। इस सेवा को उच्च जोखिम वाली तृतीय-पक्ष डेटा हैंडलिंग मानें और उपयोग से पहले इसकी उपलब्धता, वैधता और प्राधिकरण की पुष्टि करें।

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (बंद) <sup>[[25]](#references)</sup>

यह IP पतों और संबंधित एसेट के लिए इंटरनेट-स्कैन, एक्सपोज़र और खतरा-खुफिया डेटा प्रदान करता था। इसकी साइट अब Coalition के संक्रमण-संबंधी नोटिस पर रीडायरेक्ट होती है और API अनुरोध अस्वीकार करती है, इसलिए इसे अनुपलब्ध मानें।

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[क्या मेरा डेटा चोरी हुआ है](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

जाँचें कि कोई ईमेल पता या सत्यापित डोमेन ज्ञात डेटा उल्लंघनों में दिखाई देता है या नहीं। अलग Pwned Passwords सेवा प्रीफ़िक्स के आधार पर पासवर्ड हैश जाँचती है; यह प्लेनटेक्स्ट पासवर्ड **नहीं** दिखाती।

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[क्या मुझे फिरौती के लिए हैक किया गया है?](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

जाँचें कि कोई ईमेल पता, फ़ोन नंबर, उपयोगकर्ता नाम या डोमेन रैनसमवेयर लीक डेटा, स्टीलर लॉग या डेटा उल्लंघनों में दिखाई देता है या नहीं। API के लिए सशुल्क प्लान के साथ मिलने वाला निजी टोकन आवश्यक है, जिसे `Authorization: Bearer <token>` के रूप में भेजा जाता है।

## <span class="translation-source-anchor" id="breach-house-34"></span>[ब्रीच हाउस](https://breach.house/) <sup>[[34]](#references)</sup>

लीक साइटों से एकत्रित रैनसमवेयर और डेटा उल्लंघन संबंधी पोस्ट खोजें; हर पोस्ट का स्रोत और खोजे जाने की तारीख भी देखें। API एक्सेस प्रोफेशनल प्लान के साथ मिलता है; टोकन `Authorization: Bearer <token>` में या `X-API-Key` हेडर में दिया जाता है।

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

IP जियोलोकेशन, डेटा-सेंटर, ASN, प्रॉक्सी/VPN और संबंधित संवर्धन फ़ील्ड प्राप्त करें। कोटा मौजूदा प्लान पर निर्भर करता है।

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
चुनिंदा डेटा बिंदुओं के साथ IP जियोलोकेशन और OSINT-उन्मुख संवर्धन। व्यावसायिक उपयोग के लिए मौजूदा शर्तें जाँचें।

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
किसी डोमेन (रजिस्ट्रार, पंजीकरण और समाप्ति की तारीखें, नेम सर्वर, होस्टिंग IP और देश) या IP पते (उस पर होस्ट किए गए अन्य डोमेन) की जानकारी प्राप्त करें, और जाँचें कि कोई डोमेन या IP इसकी मुफ़्त, समझौता-सूचियों में है या नहीं: फ़िशिंग और सिंकहोल किए गए मैलवेयर डोमेन, और वे पते जिन्होंने पिछले 48 घंटों में इसके हनीपॉट सेंसरों पर हमला किया। वेब लुकअप और समझौता-जाँच API के लिए खाते की आवश्यकता नहीं है; लुकअप तक API पहुँच के लिए सशुल्क प्लान चाहिए।


[DNSDumpster](https://dnsdumpster.com/) DNS-रिकॉनिसेंस के परिणाम प्रदान करता है।<sup>[[29]](#references)</sup>

[Netcraft](https://www.netcraft.com/) साइट, होस्टिंग और इंटरनेट इंफ़्रास्ट्रक्चर संबंधी खुफिया जानकारी प्रदान करता है।<sup>[[30]](#references)</sup>

[NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) सबडोमेन खोजने के लिए ऑनलाइन इंटरफ़ेस प्रदान करता है।<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [प्रोजेक्ट हनी पॉट](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [AlienVault OTX एपीआई](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [विश्वास का जाल](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Microsoft Defender खतरा खुफिया जानकारी](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [IBM X-Force एक्सचेंज](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [कॉर्नेल शोध — समझौता किए गए क्रेडेंशियल की जाँच के लिए प्रोटोकॉल (GhostProject सहित)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [क्या मेरा डेटा लीक हुआ है API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [नेटक्राफ़्ट](https://www.netcraft.com/)
- [31] [NMMapper सबडोमेन फ़ाइंडर](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [NetAPI API दस्तावेज़](https://netapi.com/help/api/)
- [33] [क्या मुझे रैनसमवेयर का शिकार बनाया गया है? API](https://haveibeenransom.com/howapi)
- [34] [Breach House API दस्तावेज़ीकरण](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
