# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Windows इवेंट लॉग विश्लेषण

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>लॉग के स्थान और दर्शक

प्रोवाइडर के आधार पर, Windows इवेंट में यह जानकारी हो सकती है:

- क्या हुआ
- `TimeCreated` टाइमस्टैम्प, जिसकी व्याख्या इवेंट स्कीमा और होस्ट के समय-संदर्भ के अनुसार की जानी चाहिए
- शामिल उपयोगकर्ता
- शामिल होस्ट (होस्टनाम, IP)
- एक्सेस की गई संपत्तियाँ (फ़ाइलें, फ़ोल्डर, प्रिंटर या सेवाएँ)।<sup>[[6]](#references)</sup>

Windows Vista से पहले, इवेंट लॉग आम तौर पर `C:\Windows\System32\config` के अंतर्गत पुराने बाइनरी फ़ॉर्मैट का उपयोग करते थे; Vista और इसके बाद के संस्करण Windows इवेंट लॉग फ़ॉर्मैट का उपयोग करते हैं, जो सामान्यतः `C:\Windows\System32\winevt\Logs` के अंतर्गत होता है; इसकी `.evtx` फ़ाइलों में XML के रूप में प्रस्तुत इवेंट डेटा होता है।<sup>[[3]](#references)[[4]](#references)</sup>

SYSTEM रजिस्ट्री चैनल कॉन्फ़िगरेशन को **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`** के अंतर्गत संग्रहीत करती है, जिसमें कॉन्फ़िगर किया गया फ़ाइल पथ और प्रतिधारण सेटिंग शामिल हैं।<sup>[[4]](#references)</sup>

इन्हें Windows इवेंट व्यूअर (**`eventvwr.msc`**) या [**Event Log Explorer**](https://eventlogxp.com) जैसे टूल और [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md) से देखा जा सकता है।<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Windows सुरक्षा इवेंट लॉगिंग को समझना

Vista और इसके बाद के संस्करणों में, Security चैनल आम तौर पर `C:\Windows\System32\winevt\Logs\Security.evtx` पर संग्रहीत होता है। इसका अधिकतम आकार और प्रतिधारण नीति कॉन्फ़िगर की जा सकती है; चक्रीय लॉगिंग में, फ़ाइल अपनी सीमा तक पहुँचने पर पुराने रिकॉर्ड अधिलेखित किए जा सकते हैं। प्रासंगिक ऑडिटिंग सक्षम होने पर यह चैनल प्रमाणीकरण, लॉगऑफ़, विशेषाधिकार, ऑडिट-नीति और ऑब्जेक्ट-एक्सेस इवेंट रिकॉर्ड कर सकता है।<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>उपयोगकर्ता प्रमाणीकरण के लिए मुख्य इवेंट ID:

- **इवेंट ID 4624**: किसी खाते का सफल लॉगऑन।<sup>[[7]](#references)</sup>
- **इवेंट ID 4625**: किसी खाते का असफल लॉगऑन।<sup>[[8]](#references)</sup>
- **इवेंट ID 4634**: लॉगऑन सत्र समाप्त किया गया।<sup>[[9]](#references)</sup>
- **इवेंट ID 4647**: उपयोगकर्ता ने लॉगऑफ़ शुरू किया।<sup>[[10]](#references)</sup>
- **इवेंट ID 4672**: नए लॉगऑन को विशेष विशेषाधिकार दिए गए; सिस्टम और व्यवस्थापक खातों के लिए यह आम है, इसलिए अपने आप में यह दुर्भावनापूर्ण गतिविधि का प्रमाण नहीं है।<sup>[[11]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>4624, 4625, 4634 और 4647 में आम तौर पर रिकॉर्ड किए जाने वाले लॉगऑन प्रकार:

- **इंटरैक्टिव (2)**: स्थानीय इंटरैक्टिव लॉगऑन।
- **नेटवर्क (3)**: साझा संसाधन तक पहुँच।
- **बैच (4)**: बैच-प्रक्रिया लॉगऑन।
- **सेवा (5)**: सेवा लॉगऑन।
- **अनलॉक (7)**: वर्कस्टेशन अनलॉक करना।
- **NetworkCleartext (8)**: नेटवर्क लॉगऑन, जो प्रमाणीकरण पैकेज को क्रेडेंशियल स्पष्ट-पाठ रूप में देता है।
- **NewCredentials (9)**: आउटबाउंड कनेक्शनों के लिए दिए गए वैकल्पिक क्रेडेंशियल का उपयोग करके लॉगऑन।
- **RemoteInteractive (10)**: रिमोट डेस्कटॉप या टर्मिनल सर्विसेज़ लॉगऑन।
- **CachedInteractive (11)**: कैश किए गए डोमेन क्रेडेंशियल का उपयोग करके इंटरैक्टिव लॉगऑन।
- **CachedRemoteInteractive (12)**: कैश किया गया रिमोट-इंटरैक्टिव लॉगऑन।
- **CachedUnlock (13)**: कैश किए गए क्रेडेंशियल का उपयोग करके अनलॉक करना।<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>EventID 4625 के लिए स्थिति और उप-स्थिति कोड:

- **0xC0000064**: ऐसा कोई उपयोगकर्ता नहीं।
- **0xC000006A**: सही उपयोगकर्ता नाम, लेकिन गलत पासवर्ड।
- **0xC0000234**: खाता लॉक हो गया है।
- **0xC0000072**: खाता अक्षम है।
- **0xC000006F**: अनुमत समय के बाहर लॉगऑन।
- **0xC0000070**: वर्कस्टेशन प्रतिबंध का उल्लंघन।
- **0xC0000193**: खाते की समय-सीमा समाप्त हो गई है।
- **0xC0000071**: पासवर्ड की समय-सीमा समाप्त हो गई है।
- **0xC0000133**: क्लाइंट और सर्वर के समय का अंतर बहुत अधिक है।
- **0xC0000224**: खाते को अपना पासवर्ड बदलना होगा।
- **0xC0000225**: `STATUS_NOT_FOUND`; केवल इस कोड से सिस्टम की खराबी या हमले की पहचान नहीं होती।
- **0xC000015B**: खाते को अनुरोधित लॉगऑन प्रकार की अनुमति नहीं दी गई है।<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>इवेंट ID 4616:

- **समय परिवर्तन**: सिस्टम का समय बदल दिया गया था। कई घटनाएँ नियमित समय-सेवा सुधार को दर्शाती हैं, इसलिए इसे छेड़छाड़ मानने से पहले कर्ता और समय-स्रोत का मिलान करें।<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Event IDs 12, 13, 1074, 6005, 6006, 6008, और 6009:

- **पावर और सेवा का संदर्भ**: इवेंट 12 OS के शुरू होने को दर्ज करता है, 13 OS के बंद होने को, 1074 नियोजित शटडाउन या रीस्टार्ट को, 6008 अप्रत्याशित शटडाउन को दर्शाता है, और 6009 बूट के समय Windows संस्करण दर्ज करता है। इवेंट 6005 और 6006 क्रमशः दर्शाते हैं कि इवेंट लॉग सेवा शुरू और बंद हुई; ये अपने आप में OS के शुरू और बंद होने का प्रमाण नहीं हैं।<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>इवेंट ID 1102:

- **लॉग हटाना**: इवेंट 1102 दर्ज करता है कि सुरक्षा ऑडिट लॉग साफ़ किया गया था; केवल इस इवेंट के आधार पर मंशा मानने के बजाय कर्ता और आसपास की घटनाओं की जाँच करें।<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>USB डिवाइस ट्रैकिंग के लिए EventIDs:

- **20001 / 20003**: `UserPnp` डिवाइस-इंस्टॉलेशन इवेंट, जो पहली बार उपयोग या इंस्टॉलेशन गतिविधि की पुष्टि करने में मदद कर सकते हैं।
- **10000 / 10100**: `DriverFrameworks-UserMode` इवेंट, जो डिवाइस गतिविधि के साथ हो सकते हैं।
- **इवेंट ID 112**: `DeviceSetupManager/Admin` गतिविधि, जो डिवाइस जोड़ने से जुड़े टाइमस्टैम्प दे सकती है।
- प्रोवाइडर, चैनल और इवेंट के अर्थ Windows संस्करण के अनुसार बदलते हैं; अर्थ निर्धारित करने से पहले प्रोवाइडर का नाम और इवेंट पेलोड देखें।<sup>[[16]](#references)</sup>

लॉगऑन प्रकारों और उनसे जुड़ी क्रेडेंशियल सामग्री के व्यावहारिक उदाहरणों के लिए, [Altered Security की विस्तृत गाइड](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them) देखें।<sup>[[17]](#references)</sup>

लॉगऑन प्रकार, स्थिति, उपस्थिति-स्थिति, स्रोत पता और प्रक्रिया फ़ील्ड सहित इवेंट के विवरण, इवेंट ID 4625 के संदर्भ को समझने में मदद करते हैं; स्थिति कोड या बार-बार विफलता का पैटर्न जाँच का सुराग है, निष्कर्ष नहीं।<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Windows इवेंट पुनर्प्राप्त करना

चूँकि इवेंट लॉग आम तौर पर चक्रीय होते हैं, इसलिए लॉगर द्वारा अधिलेखित किए गए रिकॉर्ड शायद पुनर्प्राप्त नहीं किए जा सकते। लाइव सिस्टम से संपर्क करने से पहले फॉरेंसिक इमेज या कार्यशील प्रति सुरक्षित रखें; किसी मान्य पार्सर या कार्वर, जैसे **Bulk_extractor** , का उपयोग तभी करें जब यह पुष्टि कर लें कि टूल का संस्करण लक्ष्य `.evtx` डेटा का समर्थन करता है, और केवल घटनाओं को पुनर्प्राप्त करने की कोशिश के लिए चालू सिस्टम का प्लग न निकालें।<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Windows इवेंट के ज़रिए आम हमलों की पहचान करना

इवेंट ID के व्यावहारिक संदर्भ के लिए, मौजूदा [Red Team Recipe](https://redteamrecipe.com/event-codes/) लिंक देखें और उसके उदाहरणों को ऊपर दिए गए प्रदाता के दस्तावेज़ों से सत्यापित करें।

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>ब्रूट फ़ोर्स हमले

बार-बार होने वाली इवेंट ID 4625 विफलताओं का बाद की 4624 सफलता, लॉगऑन प्रकार, स्थिति, स्रोत और खाते के संदर्भ से मिलान करें; यह क्रम जाँच का संकेत है, हमले का प्रमाण नहीं।<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>समय में बदलाव

इवेंट ID 4616 सिस्टम-समय में बदलाव दर्ज करता है, जिससे समयरेखा का विश्लेषण जटिल हो सकता है; इसकी तुलना समय-सेवा और होस्ट से जुड़े साक्ष्यों से करें।<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>USB डिवाइस ट्रैकिंग

USB इवेंट ID प्रदाता-विशिष्ट होते हैं; `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 और `DeviceSetupManager/Admin` 112 का [SetupAPI](README.md#setupapi) और [रजिस्ट्री आर्टिफ़ैक्ट](interesting-windows-registry-keys.md#usb-information) से मिलान करें।<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>सिस्टम पावर इवेंट

OS के शुरू होने, बंद होने, पुनः प्रारंभ होने और अप्रत्याशित बिजली जाने का संदर्भ जानने के लिए 12/13/1074/6008/6009 का उपयोग करें; 6005/6006 Event Log सेवा के शुरू/बंद होने को दर्शाते हैं।<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>लॉग हटाना

Security Event ID 1102 दर्ज करता है कि Security ऑडिट लॉग साफ़ किया गया था; इसे ज़िम्मेदार खाते और प्रक्रिया से मिलाकर देखना चाहिए।<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Windows से संबंधित आर्टिफ़ैक्ट

फ़ाइल सिस्टम, ऐप्लिकेशन और रजिस्ट्री के साक्ष्य के लिए [Windows आर्टिफ़ैक्ट कैटलॉग](README.md#choose-by-evidence-type) का उपयोग करें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Eric Zimmerman के फ़ॉरेंसिक टूल](https://ericzimmerman.github.io/#!index.md)
- [2] [SetupAPI डिवाइस इंस्टॉलेशन लॉग प्रविष्टियाँ](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Event Log फ़ाइल फ़ॉर्मैट](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Eventlog रजिस्ट्री कुंजी](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [TimeCreated इवेंट प्रॉपर्टी](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [इवेंट 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [इवेंट 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [इवेंट 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [इवेंट 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [इवेंट 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: NTSTATUS मान](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [इवेंट 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [सिस्टम इवेंट लॉग का उपयोग करके अप्रत्याशित रीबूट की समस्या हल करें](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [प्रक्रिया के दौरान शटडाउन की समस्या हल करें](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Windows 10 के लिए USB स्टोरेज डिवाइस फ़ॉरेंसिक्स](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Windows लॉगऑन प्रकारों की शानदार जानकारी](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [इवेंट लॉग एक्सप्लोरर](https://eventlogxp.com)
- [19] [इवेंट 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
