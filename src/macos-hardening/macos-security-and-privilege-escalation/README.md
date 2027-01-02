# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>macOS सुरक्षा और विशेषाधिकार वृद्धि

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>macOS की मूल बातें

यदि आप macOS से परिचित नहीं हैं, तो नीचे दी गई मूल बातों और घटना-प्रतिक्रिया, मैलवेयर विश्लेषण और कमांड संदर्भों से शुरुआत करें।<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- विशेष macOS **फ़ाइलें और अनुमतियाँ:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- macOS के सामान्य **उपयोगकर्ता**


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- **कर्नेल** का **आर्किटेक्चर**


{{#ref}}
mac-os-architecture/
{{#endref}}

- macOS की सामान्य **नेटवर्क सेवाएँ और प्रोटोकॉल**


{{#ref}}
macos-protocols.md
{{#endref}}

- **ओपन-सोर्स macOS:** [Apple Open Source](https://opensource.apple.com/) अपने [Releases catalog](https://opensource.apple.com/releases/) के माध्यम से प्रकाशित ऑपरेटिंग-सिस्टम घटकों के लिंक देता है। स्रोत देखने के लिए पुराने `/source/...` URL के बजाय कैटलॉग के GitHub लिंक इस्तेमाल करें।<sup>[[6]](#references)</sup>
  - [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) में macOS रिलीज़ टैग चुनें और उस रिलीज़ के लिए प्रकाशित स्रोत देखने हेतु घटक के पिन किए गए सबमॉड्यूल का अनुसरण करें; यह न मानें कि घटक की `main` शाखा उसी से मेल खाती है।<sup>[[7]](#references)</sup>
  - [dyld](https://github.com/apple-oss-distributions/dyld) जैसे अलग-अलग घटकों के लिए, संस्करण चुनने और उसका **tar.gz** या **zip** स्नैपशॉट डाउनलोड करने हेतु **टैग** का उपयोग करें (उदाहरण के लिए, [dyld-852.2 स्रोत संग्रह](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz))।<sup>[[8]](#references)[[9]](#references)</sup> [XNU कर्नेल आर्किटेक्चर](mac-os-architecture/) भी देखें।

### macOS MDM

कॉर्पोरेट परिवेशों में, macOS सिस्टम अक्सर मोबाइल डिवाइस प्रबंधन (MDM) के ज़रिए प्रबंधित किए जाते हैं। इसलिए, हमलावर के नज़रिए से यह समझना उपयोगी है कि MDM कैसे काम करता है:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - निरीक्षण, डिबगिंग और फ़ज़िंग


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>macOS सुरक्षा सुरक्षा-उपाय


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>हमले की सतह

### <span class="translation-source-anchor" id="file-permissions"></span>फ़ाइल अनुमतियाँ

यदि **रूट के रूप में चल रही कोई प्रक्रिया** ऐसी फ़ाइल लिखती है जिसे कोई उपयोगकर्ता नियंत्रित कर सकता है, तो उपयोगकर्ता इसका दुरुपयोग करके **विशेषाधिकार बढ़ा** सकता है।\
ऐसा इन स्थितियों में हो सकता है:

- उपयोग की गई फ़ाइल पहले से किसी उपयोगकर्ता ने बनाई हो (उस उपयोगकर्ता के स्वामित्व में हो)
- समूह के कारण उपयोगकर्ता के पास इस्तेमाल की जा रही फ़ाइल में लिखने की अनुमति हो
- इस्तेमाल की गई फ़ाइल किसी उपयोगकर्ता के स्वामित्व वाली निर्देशिका के अंदर हो (उपयोगकर्ता फ़ाइल बना सकता हो)
- इस्तेमाल की गई फ़ाइल रूट के स्वामित्व वाली निर्देशिका के अंदर हो, लेकिन समूह के कारण उपयोगकर्ता को उसमें लिखने की अनुमति हो (उपयोगकर्ता फ़ाइल बना सकता हो)

**ऐसी फ़ाइल बनाना** जिसका **रूट द्वारा उपयोग** किया जाएगा, उपयोगकर्ता को उसकी **सामग्री का फ़ायदा उठाने** या उसे किसी दूसरी जगह की ओर इंगित करने वाले **सिमलिंक/हार्डलिंक** बनाने की अनुमति देता है।

इस तरह की कमज़ोरियों के लिए, **कमज़ोर `.pkg` इंस्टॉलर जाँचना** न भूलें:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>फ़ाइल एक्सटेंशन और URL स्कीम ऐप हैंडलर

फ़ाइल एक्सटेंशन या URL स्कीम के लिए पंजीकृत अप्रत्याशित ऐप्लिकेशन उपयोगी हमले के सतह-क्षेत्र या हैंडलर हाइजैक करने के अवसर उजागर कर सकते हैं।


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>macOS TCC / SIP विशेषाधिकार वृद्धि

macOS में **ऐप्लिकेशन और बाइनरी को फ़ोल्डर या सेटिंग ऐक्सेस करने की अनुमतियाँ** मिल सकती हैं, जिससे उन्हें दूसरों की तुलना में अधिक विशेषाधिकार प्राप्त होते हैं।

इसलिए, macOS मशीन को सफलतापूर्वक हैक करने का लक्ष्य रखने वाले हमलावर को **अपने TCC विशेषाधिकार बढ़ाने** होंगे (या अपनी ज़रूरतों के अनुसार **SIP को बायपास** भी करना पड़ सकता है)।

ये विशेषाधिकार आम तौर पर कोड-साइनिंग **एंटाइटलमेंट** के ज़रिए या उपयोगकर्ता द्वारा स्वीकृत पहुँच के ज़रिए दिए जाते हैं, जिसका रिकॉर्ड **TCC डेटाबेस** में होता है। सुरक्षा और निष्पादन शृंखला के आधार पर, कुछ विशेषाधिकार पैरेंट प्रक्रिया से भी विरासत में मिल सकते हैं।<sup>[[5]](#references)</sup>

TCC विशेषाधिकार [**बढ़ाने**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**TCC को बायपास करने**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), और यह समझने के लिए कि अतीत में [**SIP को कैसे बायपास किया गया है**](macos-security-protections/macos-sip.md#sip-bypasses)।

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>macOS में पारंपरिक विशेषाधिकार वृद्धि

रेड-टीम के नज़रिए से, रूट तक विशेषाधिकार बढ़ाना एक और महत्वपूर्ण लक्ष्य है। अगले पृष्ठ में आम तरीकों की जानकारी दी गई है:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>macOS अनुपालन

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [OS X घटना प्रतिक्रिया: स्क्रिप्टिंग और विश्लेषण](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [द आर्ट ऑफ़ मैक मालवेयर, खंड 1 - विश्लेषण](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - macOS/Linux/Windows कमांड और सुरक्षा टूल](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - macOS सुरक्षा संसाधन](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - macOS स्थानीय सुरक्षा: सैंडबॉक्स से बाहर निकलना और TCC को बायपास करना (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple ओपन सोर्स - रिलीज़](https://opensource.apple.com/releases/)
- [7] [Apple ओपन सोर्स - macOS वितरण](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Apple ओपन सोर्स - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub दस्तावेज़ - सोर्स कोड आर्काइव डाउनलोड करना](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
