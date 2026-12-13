# <span class="translation-source-anchor" id="database-leaks"></span>डेटाबेस लीक

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>डेटा उल्लंघन खोज इंजन

उल्लंघन या प्रतिष्ठा संबंधी डेटा खोजते समय API एक्सेस और सेवा-विशिष्ट सावधानियों के लिए, [Reconnaissance और Threat-Intelligence APIs कैटलॉग](reconnaissance-and-threat-intelligence-apis.md) देखें।

- [GreyNoise Visualizer](https://viz.greynoise.io/) - IP और CIDR खोजें, और टैग, CVE तथा मेटाडेटा के आधार पर स्कैनर गतिविधि की क्वेरी करें।<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - उपयोगकर्ता नाम, ईमेल पते, IP पते और अन्य मानदंडों के आधार पर उजागर डेटा खोजें; निगरानी और API भी उपलब्ध हैं।<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - जाँचें कि कोई ईमेल पता ज्ञात डेटा उल्लंघनों या पेस्ट रिकॉर्ड में मौजूद है या नहीं; सूचनाएँ और API भी उपलब्ध हैं।<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - प्रोफ़ाइल चित्र, ईमेल, उपयोगकर्ता नाम, फ़ोन नंबर, क्रिप्टो पते या वेबसाइट के आधार पर रिपोर्ट किए गए स्कैमर रिकॉर्ड खोजें।<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - अनुक्रमित स्रोतों में ईमेल पते, डोमेन, URL, IP और CIDR जैसे मानदंड खोजें।<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - किसी व्यावसायिक ईमेल या डोमेन में उजागर क्रेडेंशियल, इन्फ़ोस्टीलर से संक्रमित पहचान और चोरी की गई सेशन कुकीज़ की जाँच करें।<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - डोमेन, नाम, ईमेल, ID, फ़ोन, IP, URL या हैश का उपयोग करके लीक हुए डेटाबेस खोजें।<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - जाँचें कि आपका ईमेल या उपयोगकर्ता नाम समझौता किए गए डेटा में शामिल था या नहीं।
- [LeakCheck](https://leakcheck.io/) - उजागर ईमेल, उपयोगकर्ता नाम, फ़ोन, हैश या डोमेन डेटा खोजें और नई प्रविष्टियों की निगरानी करें।<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - किसी दी गई कंपनी के ईमेल पते खोजें।
- [Library of Leaks](https://search.libraryofleaks.org/) - सार्वजनिक दस्तावेज़, कंपनियाँ और लोग खोजें, जिनमें लीक डेटासेट भी शामिल हैं।<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - ईमेल, डोमेन या मूल स्ट्रिंग के आधार पर लीक हुए क्रेडेंशियल खोजें और नए खुलासों की निगरानी करें।<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - संक्रमित डिवाइसों से मिले इन्फ़ोस्टीलर लॉग खोजें और नए डेटा की निगरानी करें।<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - डेटा उल्लंघनों में खोजें और क्रेडेंशियल उजागर होने की निगरानी करें।<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - समुदाय-संचालित डेटाबेस उल्लंघन खोज इंजन।
- [Leaked.domains](https://leaked.domains/) - डोमेन, ईमेल, उपयोगकर्ता नाम, पासवर्ड, IP और अन्य मानदंडों के आधार पर लीक हुए क्रेडेंशियल और संबंधित रिकॉर्ड खोजें।<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - डार्क वेब गतिविधि, क्रेडेंशियल लीक, इन्फ़ोस्टीलर डेटा और ब्रांड उल्लेखों की निगरानी करें।<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Pastebin डंप खोज और निगरानी प्लेटफ़ॉर्म।
- [Have I Been Ransomed?](https://haveibeenransom.com/) - जाँचें कि कोई ईमेल पता, फ़ोन नंबर, उपयोगकर्ता नाम या डोमेन रैनसमवेयर लीक डेटा, स्टीलर लॉग या डेटा उल्लंघनों में मौजूद है या नहीं; API भी उपलब्ध है।<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - लीक साइटों से एकत्र की गई रैनसमवेयर और डेटा उल्लंघन पोस्ट खोजें; हर पोस्ट का स्रोत और खोज की तारीख भी देखें। API भी उपलब्ध है।<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>डेटा लीक की गणना करने के टूल

- [लीकर](https://github.com/vflame6/leaker) - निष्क्रिय लीक खोजने वाला CLI, जो ईमेल, उपयोगकर्ता नाम, डोमेन, कीवर्ड या फ़ोन के ज़रिए कई ऑनलाइन स्रोतों में खोज करता है।<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [GreyNoise विज़ुअलाइज़र का उपयोग करना](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [क्या मेरा डेटा लीक हुआ है](https://haveibeenpwned.com/)
- [4] [वैश्विक स्कैमर डेटाबेस - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [अपना डेटा एक्सपोज़र जाँचें - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [डेटा उल्लंघन खोज इंजन - LeakCheck](https://leakcheck.io/)
- [9] [लीक की लाइब्रेरी](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - डेटा उल्लंघन खोज इंजन](https://leak-lookup.com/)
- [13] [Leaked.Domains - यूनिवर्सल खोज](https://leaked.domains/)
- [14] [WhiteIntel - डार्क वेब इंटेलिजेंस और निगरानी प्लेटफ़ॉर्म](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [क्या मुझसे फिरौती माँगी गई है? API](https://haveibeenransom.com/howapi)
- [17] [Breach House API दस्तावेज़](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
