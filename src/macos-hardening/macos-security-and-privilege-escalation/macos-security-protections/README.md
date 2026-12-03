# <span class="translation-source-anchor" id="macos-security-protections"></span>macOS सुरक्षा सुरक्षा-उपाय

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="gatekeeper"></span>गेटकीपर

गेटकीपर का उपयोग आम तौर पर **क्वारंटीन + गेटकीपर + एक्सप्रोटेक्ट** के संयोजन के लिए किया जाता है। ये macOS के 3 सुरक्षा मॉड्यूल हैं, जो **डाउनलोड किए गए संभावित रूप से दुर्भावनापूर्ण सॉफ़्टवेयर को उपयोगकर्ताओं द्वारा निष्पादित किए जाने से रोकने** का प्रयास करते हैं।

अधिक जानकारी यहाँ:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>प्रोसेस लिमिटेंट्स

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - सिस्टम इंटीग्रिटी प्रोटेक्शन


{{#ref}}
macos-sip.md
{{#endref}}

### <span class="translation-source-anchor" id="sandbox"></span>सैंडबॉक्स

macOS सैंडबॉक्स में चलने वाले **ऐप्लिकेशन सीमित होते हैं** और वे केवल **सैंडबॉक्स प्रोफ़ाइल में निर्दिष्ट अनुमत कार्रवाइयाँ** कर सकते हैं, जिसके तहत ऐप चल रहा होता है। इससे यह सुनिश्चित करने में मदद मिलती है कि **ऐप्लिकेशन केवल अपेक्षित संसाधनों तक ही पहुँच पाए**।


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **पारदर्शिता, सहमति और नियंत्रण**

**TCC (पारदर्शिता, सहमति और नियंत्रण)** एक सुरक्षा फ़्रेमवर्क है। इसे ऐप्लिकेशन की **अनुमतियों को प्रबंधित करने** के लिए बनाया गया है, खास तौर पर संवेदनशील सुविधाओं तक उनकी पहुँच को नियंत्रित करके। इसमें **लोकेशन सेवाएँ, संपर्क, फ़ोटो, माइक्रोफ़ोन, कैमरा, एक्सेसिबिलिटी और पूरी डिस्क तक पहुँच** जैसी चीज़ें शामिल हैं। TCC यह सुनिश्चित करता है कि ऐप्स इन सुविधाओं तक केवल उपयोगकर्ता की स्पष्ट सहमति मिलने के बाद ही पहुँच सकें, जिससे गोपनीयता और व्यक्तिगत डेटा पर नियंत्रण बेहतर होता है।


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>लॉन्च/एनवायरनमेंट प्रतिबंध और ट्रस्ट कैश

macOS में लॉन्च प्रतिबंध एक सुरक्षा सुविधा है, जो यह तय करके **प्रोसेस शुरू होने को नियंत्रित** करती है कि कोई प्रोसेस **कौन शुरू कर सकता है** , **कैसे** और **कहाँ से**। macOS Ventura में शुरू की गई यह सुविधा, सिस्टम बाइनरी को **ट्रस्ट कैश** के भीतर प्रतिबंध श्रेणियों में वर्गीकृत करती है। प्रत्येक निष्पादन योग्य बाइनरी के **लॉन्च** के लिए **नियम** निर्धारित होते हैं, जिनमें **स्वयं**, **मूल प्रक्रिया** और **उत्तरदायी** संबंधी प्रतिबंध शामिल हैं। macOS Sonoma में तीसरे पक्ष के ऐप्स तक **एनवायरनमेंट** प्रतिबंधों के रूप में विस्तारित ये सुविधाएँ, प्रोसेस लॉन्च करने की स्थितियों को नियंत्रित करके संभावित सिस्टम शोषण को कम करने में मदद करती हैं।


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - मैलवेयर रिमूवल टूल

मैलवेयर रिमूवल टूल (MRT), macOS के सुरक्षा ढाँचे का एक और हिस्सा है। नाम से स्पष्ट है कि MRT का मुख्य काम **संक्रमित सिस्टम से ज्ञात मैलवेयर हटाना** है।

Mac पर मैलवेयर का पता चलने के बाद (XProtect या किसी अन्य तरीके से), MRT का उपयोग मैलवेयर को स्वचालित रूप से **हटाने** के लिए किया जा सकता है। MRT बैकग्राउंड में चुपचाप काम करता है और आम तौर पर सिस्टम अपडेट होने पर या मैलवेयर की नई परिभाषा डाउनलोड होने पर चलता है (ऐसा लगता है कि MRT द्वारा मैलवेयर का पता लगाने के नियम बाइनरी के भीतर होते हैं)।

XProtect और MRT दोनों macOS के सुरक्षा उपायों का हिस्सा हैं, लेकिन उनके कार्य अलग-अलग हैं:

- **XProtect** एक निवारक टूल है। यह **फ़ाइलें डाउनलोड होते समय उनकी जाँच करता है** (कुछ खास ऐप्लिकेशन के ज़रिए), और अगर इसे किसी ज्ञात प्रकार के मैलवेयर का पता चलता है, तो यह **फ़ाइल को खुलने से रोकता है**, जिससे मैलवेयर शुरुआत में ही आपके सिस्टम को संक्रमित नहीं कर पाता।
- दूसरी ओर, **MRT** एक **प्रतिक्रियात्मक टूल** है। यह सिस्टम पर मैलवेयर का पता चलने के बाद काम करता है, और इसका उद्देश्य सिस्टम को साफ़ करने के लिए नुकसान पहुँचाने वाले सॉफ़्टवेयर को हटाना है।

MRT ऐप्लिकेशन **`/Library/Apple/System/Library/CoreServices/MRT.app`** में मौजूद है

## <span class="translation-source-anchor" id="background-tasks-management"></span>बैकग्राउंड टास्क प्रबंधन

**macOS** अब हर बार **अलर्ट देता है** , जब कोई टूल कोड निष्पादन को स्थायी बनाए रखने की **जानी-मानी तकनीक** (जैसे लॉगिन आइटम, डेमन...) का इस्तेमाल करता है, ताकि उपयोगकर्ता बेहतर ढंग से जान सके कि **कौन-सा सॉफ़्टवेयर स्थायी रूप से चल रहा है**।<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

यह `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` में मौजूद **डेमन** और `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup> में मौजूद **एजेंट** के साथ चलता है

**`backgroundtaskmanagementd`** को कैसे पता चलता है कि कोई चीज़ स्थायी फ़ोल्डर में इंस्टॉल की गई है? यह **FSEvents प्राप्त करता है** और उनके लिए कुछ **हैंडलर** बनाता है।<sup>[[1]](#references)</sup>

इसके अलावा, एक plist फ़ाइल में **जाने-माने ऐप्लिकेशन** शामिल हैं, जिन्हें Apple द्वारा अनुरक्षित किया जाता है और जो अक्सर स्थायी रूप से चलते रहते हैं। यह यहाँ मौजूद है: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>गणना

Apple के CLI टूल को चलाकर कॉन्फ़िगर किए गए सभी बैकग्राउंड आइटम की **सूची बनाई** जा सकती है:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

इसके अलावा, [**DumpBTM**](https://github.com/objective-see/DumpBTM) से भी यह जानकारी सूचीबद्ध की जा सकती है।<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

यह जानकारी **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** में संग्रहीत होती है और Terminal को FDA की ज़रूरत होती है।<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>BTM के साथ छेड़छाड़

जब किसी नए स्थायी आइटम का पता चलता है, तो **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`** प्रकार का एक इवेंट बनता है। इसलिए, इस **इवेंट** को भेजे जाने से **रोकने** या **एजेंट को अलर्ट देने से रोकने** का कोई भी तरीका, एक हमलावर की मदद करेगा जो BTM को _**चकमा**_ दे सके।<sup>[[1]](#references)</sup>

- **डेटाबेस रीसेट करना**: यह कमांड चलाने से डेटाबेस रीसेट हो जाता है (और इसे शुरू से फिर से बनाया जाना चाहिए)। हालाँकि, ऐसा करने के बाद, **सिस्टम रीबूट होने तक स्थायी आइटम के बारे में कोई नया अलर्ट नहीं दिखाई देता**।<sup>[[1]](#references)</sup>
  - इसके लिए **root** होना ज़रूरी है।

```bash
# Reset the database
sfltool resettbtm
```

- **एजेंट रोकें**: एजेंट को रोकने का सिग्नल भेजा जा सकता है, ताकि नई पहचान मिलने पर वह **उपयोगकर्ता को अलर्ट न दे**।<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **बग**: अगर **स्थायी आइटम बनाने वाली प्रक्रिया तुरंत बाद बंद हो जाती है**, तो डेमन उसके बारे में **जानकारी प्राप्त करने** की कोशिश करता है, लेकिन **विफल रहता है**, और यह बताने वाला इवेंट **नहीं भेज पाता** कि कोई नया आइटम स्थायी रूप से चल रहा है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OBTS v6.0: "macOS के बैकग्राउंड टास्क प्रबंधन को समझना (और उसे चकमा देना)" - Patrick Wardle और Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [नया (डेवलपर) टूल: "DumpBTM" - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Mac पर लॉगिन आइटम और बैकग्राउंड टास्क प्रबंधित करें - Apple Platform Deployment](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
