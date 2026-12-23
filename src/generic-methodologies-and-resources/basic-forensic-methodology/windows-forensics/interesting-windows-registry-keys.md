# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>दिलचस्प Windows Registry कुंजियाँ

{{#include ../../../banners/hacktricks-training.md}}

Windows Registry हाइव, _क्या हुआ?_ से _कौन-सा उपयोगकर्ता, कब और कहाँ से?_ तक पहुँचने के सबसे तेज़ तरीकों में से एक हैं। लाइव विश्लेषण के लिए `CurrentControlSet` को प्राथमिकता दें; ऑफ़लाइन हाइव विश्लेषण के लिए, `ControlSet001` को हार्डकोड करने के बजाय पहले पता करें कि कौन-सा `ControlSet00x` सक्रिय था।

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Windows संस्करण और स्वामी की जानकारी

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: Windows संस्करण/बिल्ड, इंस्टॉल करने का समय, पंजीकृत स्वामी, उत्पाद का नाम और बिल्ड से जुड़ा अन्य मेटाडेटा।
- `SYSTEM\Select`: `Current`, `Default` और `LastKnownGood` को सिस्टम द्वारा उपयोग किए गए वास्तविक `ControlSet00x` मानों से मैप करता है।

### <span class="translation-source-anchor" id="computer-name"></span>कंप्यूटर का नाम

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: वर्तमान होस्टनाम।

### <span class="translation-source-anchor" id="time-zone-setting"></span>समय क्षेत्र की सेटिंग

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: कॉन्फ़िगर किया गया समय क्षेत्र और DST-संबंधित मान।

### <span class="translation-source-anchor" id="access-time-tracking"></span>एक्सेस समय ट्रैकिंग

- `SYSTEM\CurrentControlSet\Control\FileSystem`: `NtfsDisableLastAccessUpdate` बताता है कि NTFS के अंतिम-एक्सेस टाइमस्टैम्प अपडेट किए जा रहे हैं या नहीं।
- इसे सक्षम करने के लिए, यह चलाएँ: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>शटडाउन का विवरण

- `SYSTEM\CurrentControlSet\Control\Windows`: पिछली बार शटडाउन होने का समय।
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: पुराने सिस्टम शटडाउन काउंटर भी दिखा सकते हैं।

### <span class="translation-source-anchor" id="network-configuration"></span>नेटवर्क कॉन्फ़िगरेशन

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: इंटरफ़ेस IP, DHCP लीज़, गेटवे और DNS डेटा।<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: नेटवर्क प्रोफ़ाइल का नाम/SSID और पहले तथा आखिरी कनेक्शन का समय।
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` और `...\Unmanaged\{GUID}`: प्रोफ़ाइल सहसंबंध डेटा, जैसे गेटवे MAC पता और DNS प्रत्यय।
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: होस्ट द्वारा प्रकाशित स्थानीय साझा फ़ोल्डर।

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>रिमोट एक्सेस और नेटवर्क शेयर का इतिहास

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: आउटबाउंड RDP की MRU सूची (`MRU0`..`MRU9`)।<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: प्रति-होस्ट आउटबाउंड RDP इतिहास। सबकीज़ में आम तौर पर `UsernameHint` होता है, और कुंजी का `LastWrite` समय उपयोगी पड़ताल बिंदु है।
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: मैप की गई नेटवर्क ड्राइव, UNC शेयर और किसी विशिष्ट उपयोगकर्ता से जुड़े रिमूवेबल-मीडिया माउंट पॉइंट।

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>स्वचालित रूप से शुरू होने वाले प्रोग्राम और निर्धारित स्थायित्व

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` और `...\Tasks\{GUID}`: निर्धारित कार्य का मेटाडेटा। यदि यहाँ कोई कार्य मौजूद है, लेकिन `Tree\<TaskName>` में `SD` मान मौजूद नहीं है, तो छिपी हुई Tarrask-शैली की कार्य-छेड़छाड़ का संदेह करें और उसका `C:\Windows\System32\Tasks\<TaskName>` से मिलान करें।

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>खोजें, टाइप किए गए पाथ और MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: फ़ाइल एक्सप्लोरर के खोज शब्द।<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: एक्सप्लोरर में मैन्युअल रूप से टाइप किए गए पाथ।
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: पिछले 26 `Win + R` कमांड। `MRUList` उनका क्रम सुरक्षित रखता है।
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: हाल ही में खोले गए दस्तावेज़ और फ़ोल्डर।
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: Office की हाल की फ़ाइलें।

### <span class="translation-source-anchor" id="user-activity-tracking"></span>उपयोगकर्ता गतिविधि की ट्रैकिंग

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: GUI के ज़रिए किए गए निष्पादन का इतिहास। मानों के नाम ROT13-एन्कोडेड होते हैं, और बाइनरी डेटा में रन काउंटर तथा अंतिम रन का समय शामिल होता है।<sup>[[1]](#references)</sup>
- `UserAssist` को मज़बूत सहायक साक्ष्य मानें, अकेले निर्णायक निष्कर्ष नहीं: यह मुख्यतः एक्सप्लोरर के ज़रिए लॉन्च किए गए ऐप्स या `.lnk` फ़ाइलों को ट्रैक करता है और कमांड-लाइन या सेवा के निष्पादन को छोड़ सकता है। Windows 10+ पर, कुछ प्रविष्टियों का अर्थ यह ज़रूरी नहीं कि प्रक्रिया पूरी तरह चली हो।
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` और `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: SID एट्रिब्यूशन और अंतिम निष्पादन समय वाले आधुनिक Windows 10/11 निष्पादन ट्रेस। ये स्थानीय रूप से निष्पादित बाइनरी के लिए विशेष रूप से उपयोगी हैं, लेकिन पुरानी प्रविष्टियाँ जल्दी हट सकती हैं और नेटवर्क शेयरों/रिमूवेबल मीडिया से किए गए निष्पादन कम विश्वसनीय होते हैं।
- Prefetch, Amcache, ShimCache और SRUM जैसे व्यापक निष्पादन आर्टिफ़ैक्ट के लिए, मुख्य [Windows forensics overview](./#programs-executed) देखें।

### <span class="translation-source-anchor" id="shellbags"></span>शेलबैग्स

- Shellbag, `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` और `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`—दोनों में संग्रहीत होते हैं।<sup>[[1]](#references)</sup>
- `NTUSER.DAT` की प्रविष्टियाँ UNC/नेटवर्क ब्राउज़िंग के लिए विशेष रूप से उपयोगी हैं, जबकि Windows Vista+ में स्थानीय/रिमूवेबल फ़ोल्डर के shellbag आमतौर पर `UsrClass.dat` में संग्रहीत होते हैं।
- फ़ोल्डर हटाए जाने के बाद भी ये उसके अस्तित्व, उसमें जाने-आने और फ़ोल्डर-व्यू की प्राथमिकताओं के संकेत दे सकते हैं। आर्काइव फ़ाइलों तक एक्सप्लोरर-जैसी पहुँच से भी shellbag ट्रेस छूट सकते हैं।<sup>[[1]](#references)</sup>
- हर shellbag सफल फ़ोल्डर पहुँच का प्रमाण नहीं होता, इसलिए LNK, Jump Lists, टाइमस्टैम्प या वॉल्यूम मैपिंग से इसकी पुष्टि करें।
- इन्हें पार्स करने के लिए **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** या **SBECmd** का उपयोग करें।

### <span class="translation-source-anchor" id="usb-information"></span>USB जानकारी

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: USB मास-स्टोरेज डिवाइसों की मुख्य सूची (विक्रेता, उत्पाद, संशोधन, सीरियल/डिवाइस इंस्टेंस)।
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: USB डिवाइसों की व्यापक सूची, जिसमें गैर-स्टोरेज डिवाइस भी शामिल हैं।
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: Windows 10/11 के हालिया बिल्ड में, यह प्रति-डिवाइस जीवनचक्र टाइमस्टैम्प—जैसे इंस्टॉल, पहली बार इंस्टॉल, अंतिम बार जुड़ना और अंतिम बार हटना—देखने के लिए एक अहम स्थान है।<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: वॉल्यूम और डिवाइस पहचानकर्ताओं को ड्राइव अक्षरों / वॉल्यूम GUID से मैप करता है। किसी दिए गए ड्राइव अक्षर के लिए केवल अंतिम मैपिंग ही बच सकती है।
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: वॉल्यूम सीरियल नंबर और पिछले मीडिया मेटाडेटा के लिए उपयोगी पिवट।
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: उपयोगकर्ता-विशिष्ट ड्राइव-अक्षर और शेयर इंटरैक्शन इतिहास।<sup>[[2]](#references)</sup>
- MTP/PTP के ज़रिए कनेक्ट किए गए आधुनिक फ़ोन और टैबलेट **शायद** `USBSTOR` के अंतर्गत न दिखें। `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` और `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices` भी देखें।<sup>[[2]](#references)</sup>
- किसी डिवाइस को उपयोगकर्ता से जोड़ने के लिए, डिवाइस या वॉल्यूम पहचानकर्ताओं से शेलबैग, LNK, जंप लिस्ट, `RecentDocs`, और `MountPoints2` जैसे प्रति-उपयोगकर्ता आर्टिफ़ैक्ट्स तक पिवट करें।<sup>[[2]](#references)</sup>

प्रदाता-विशिष्ट लॉग रिकॉर्ड से सहसंबंध के लिए, [USB डिवाइस-ट्रैकिंग इवेंट](windows-event-logs.md#eventids-for-usb-device-tracking) देखें।



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [विंडोज़ रजिस्ट्री फॉरेंसिक्स चीट शीट 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Windows 10 और 11 पर USB डिवाइस फ़ॉरेंसिक्स - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
