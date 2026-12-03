# <span class="translation-source-anchor" id="shadow-credentials"></span>शैडो क्रेडेंशियल्स

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>परिचय <a href="#3f17" id="3f17"></a>

**इस तकनीक के बारे में [सभी जानकारी](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab) के लिए मूल पोस्ट देखें।**<sup>[[1]](#references)</sup>

संक्षेप में, किसी उपयोगकर्ता या कंप्यूटर के **`msDS-KeyCredentialLink`** पर नियंत्रण होने से हमलावर एक की क्रेडेंशियल जोड़ सकता है, PKINIT के साथ उस ऑब्जेक्ट के रूप में प्रमाणित हो सकता है, और—जब KDC और खाता आवश्यक फ़्लो का समर्थन करते हों—परिणामी टिकट का `S4U2Self`/उपयोगकर्ता-से-उपयोगकर्ता के साथ उपयोग करके ऑब्जेक्ट का NT हैश प्राप्त कर सकता है।<sup>[[1]](#references)</sup>

पोस्ट में, लक्ष्य के NTLM हैश वाला विशिष्ट **सर्विस टिकट** प्राप्त करने के लिए **सार्वजनिक-निजी कुंजी प्रमाणीकरण क्रेडेंशियल** सेट अप करने की विधि बताई गई है। इस प्रक्रिया में Privilege Attribute Certificate (PAC) के भीतर एन्क्रिप्टेड NTLM_SUPPLEMENTAL_CREDENTIAL शामिल होता है, जिसे डिक्रिप्ट किया जा सकता है।<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>आवश्यकताएँ

इस तकनीक को लागू करने के लिए कुछ शर्तें पूरी होनी चाहिए:<sup>[[1]](#references)</sup>

- कम से कम एक Windows Server 2016 डोमेन कंट्रोलर आवश्यक है।
- डोमेन कंट्रोलर पर सर्वर प्रमाणीकरण डिजिटल प्रमाणपत्र इंस्टॉल होना चाहिए।
- डायरेक्टरी स्कीमा में `msDS-KeyCredentialLink` होना चाहिए; शोध में व्यावहारिक प्लेटफ़ॉर्म आवश्यकताओं के रूप में Windows Server 2016 या उससे नया DC और KDC पर PKINIT-सक्षम प्रमाणपत्र बताए गए हैं। डोमेन के स्कीमा/DC संयोजन की जाँच करें; यह न मानें कि केवल डोमेन के फ़ंक्शनल-लेवल का लेबल ही शोषण की संभावना तय करता है।
- लक्ष्य ऑब्जेक्ट के msDS-KeyCredentialLink एट्रिब्यूट को संशोधित करने के लिए प्रत्यायोजित अधिकारों वाला खाता आवश्यक है।

## <span class="translation-source-anchor" id="abuse"></span>दुरुपयोग

कंप्यूटर ऑब्जेक्ट के लिए Key Trust का दुरुपयोग करने में Ticket Granting Ticket (TGT) और NTLM हैश प्राप्त करने से आगे के चरण शामिल हैं। विकल्पों में शामिल हैं:<sup>[[1]](#references)</sup>

1. निर्धारित होस्ट पर विशेषाधिकार-प्राप्त उपयोगकर्ताओं के रूप में कार्य करने के लिए **RC4 सिल्वर टिकट** बनाना।
2. **S4U2Self** के साथ TGT का उपयोग करके **विशेषाधिकार-प्राप्त उपयोगकर्ताओं** का रूप धारण करना; इसके लिए सर्विस नाम में सर्विस क्लास जोड़ने हेतु सर्विस टिकट में बदलाव करना आवश्यक है।

Key Trust के दुरुपयोग का एक बड़ा लाभ यह है कि यह हमलावर द्वारा बनाई गई निजी कुंजी तक सीमित रहता है, संभावित रूप से असुरक्षित खातों को प्रत्यायोजित करने से बचाता है और कंप्यूटर खाता बनाने की आवश्यकता नहीं होती, जिसे हटाना चुनौतीपूर्ण हो सकता है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>टूल

### <span class="translation-source-anchor" id="whisker"></span>[**व्हिस्कर**](https://github.com/eladshamir/Whisker)

Whisker, C# से `msDS-KeyCredentialLink` में बदलाव करने के लिए DSInternals का उपयोग करता है। Whisker और इसका Python समकक्ष **pyWhisker** की क्रेडेंशियल जोड़ने, सूचीबद्ध करने, हटाने और साफ़ करने का समर्थन करते हैं।<sup>[[2]](#references)[[4]](#references)</sup>

**Whisker** के कार्यों में शामिल हैं:

- **जोड़ें**: एक की पेयर बनाता है और की क्रेडेंशियल जोड़ता है।
- **सूची**: सभी प्रमुख क्रेडेंशियल प्रविष्टियाँ दिखाता है।
- **हटाएँ**: निर्दिष्ट प्रमुख क्रेडेंशियल हटाता है।
- **सभी साफ़ करें**: सभी प्रमुख क्रेडेंशियल मिटाता है, जिससे वैध WHfB उपयोग बाधित हो सकता है।

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

pyWhisker, Impacket और PyDSInternals के साथ इस वर्कफ़्लो को **UNIX-जैसे सिस्टम** पर लाता है। इसमें सूची बनाने/जोड़ने/हटाने और JSON आयात/निर्यात की सुविधाएँ शामिल हैं।<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

ShadowSpray उन डोमेन ऑब्जेक्ट्स की गणना करता है जिन पर ऑपरेटर के पास `GenericWrite`/`GenericAll` जैसे अधिकार हैं, व्यापक रूप से प्रमुख क्रेडेंशियल जोड़ने का प्रयास करता है और इसमें सफ़ाई/पुनरावर्ती मोड शामिल हैं। व्यापक रूप से स्प्रे करना विघटनकारी और आसानी से ध्यान खींचने वाला है; स्पष्ट लक्ष्य इस्तेमाल करें और सटीक रूप से हटाने के लिए जोड़े गए प्रत्येक DeviceID को सुरक्षित रखें।<sup>[[3]](#references)</sup>

यदि सीधे LDAP को फ़िल्टर किया गया हो, तो ADWS के ज़रिए प्रमुख क्रेडेंशियल लिखा जा सकता है। [SOAPy ADWS वर्कफ़्लो](../adws-enumeration.md#shadow-credentials-over-adws) देखें।<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [शैडो क्रेडेंशियल: खाता अधिग्रहण के लिए Key Trust खाता मैपिंग का दुरुपयोग](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - msDS-KeyCredentialLink में बदलाव करके AD खाते अपने कब्ज़े में लेने का टूल](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - किसी डोमेन में शैडो क्रेडेंशियल स्प्रे करने का टूल](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - शैडो क्रेडेंशियल टूल का Python संस्करण](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – पोस्ट-एक्सप्लॉइटेशन](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
