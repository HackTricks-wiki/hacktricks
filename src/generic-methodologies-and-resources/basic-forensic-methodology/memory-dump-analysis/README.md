# <span class="translation-source-anchor" id="memory-dump-analysis"></span>मेमोरी डंप का विश्लेषण

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>साक्ष्य या कार्य के आधार पर चुनें

आपके पास पहले से मौजूद साक्ष्य के लिए विश्लेषण का रास्ता चुनें, या प्लेटफ़ॉर्म-विशिष्ट अधिग्रहण लिंक का अनुसरण करें। संग्रह की पूर्वापेक्षाएँ और सीमाएँ हर कार्यप्रवाह के साथ दी गई हैं।

| साक्ष्य या कार्य | यहाँ से शुरू करें |
| --- | --- |
| अधिग्रहित सिस्टम-मेमोरी इमेज | [Volatility का परिचय](#volatility) और [OS सिंबल और प्रोफ़ाइल](volatility-cheatsheet.md#os-profiles) |
| छोटा क्रैश डंप | [मिनी-डंप क्रैश रिपोर्ट का निरीक्षण](#mini-dump-crash-report) |
| चल रहे Linux सिस्टम से मेमोरी अधिग्रहित करें | [LiME अधिग्रहण, मेल खाते कर्नेल हेडर और आउटपुट फ़ॉर्मैट](../linux-forensics.md#memory-dump) |
| Android की भौतिक मेमोरी अधिग्रहित करें | [LiME अधिग्रहण और डिवाइस/कर्नेल की पूर्वापेक्षाएँ](../android-forensics.md#memory) |
| समर्थित पुराने Intel Mac से भौतिक मेमोरी अधिग्रहित करें | [osxpmem कार्यप्रवाह और आधुनिक macOS की सीमाएँ](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| macOS प्रोसेस कोर कैप्चर करें | [LLDB से प्रोसेस डंप करना और अटैच करने की पूर्वापेक्षाएँ](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| macOS हीप/VM स्नैपशॉट कैप्चर करें या उसका निरीक्षण करें | [`.memgraph` कैप्चर, ऑफ़लाइन निरीक्षण और अंतर-आधारित प्राथमिक जाँच](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Volatility मेमोरी डंप के विश्लेषण के लिए एक ओपन-सोर्स फ़्रेमवर्क है**। यह Python टूल बाहरी स्रोतों या VMware VM से प्राप्त डंप का विश्लेषण करता है और डंप के OS प्रोफ़ाइल के आधार पर प्रोसेस और पासवर्ड जैसी जानकारी पहचानता है। इसमें प्लगइन जोड़े जा सकते हैं, जिससे यह फ़ॉरेंसिक जाँचों के लिए बेहद बहुमुखी बन जाता है।<sup>[[1]](#references)[[2]](#references)</sup>

[**यहाँ चीटशीट देखें**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>मिनी डंप क्रैश रिपोर्ट

जब डंप छोटा होता है (बस कुछ KB, शायद कुछ MB), तो यह पूर्ण मेमोरी डंप के बजाय मिनी डंप क्रैश रिपोर्ट हो सकता है।<sup>[[3]](#references)</sup>

![Volatility - मिनी डंप क्रैश रिपोर्ट: एक छोटी डंप फ़ाइल, जिसकी पहचान मिनी डम्प क्रैश रिपोर्ट के रूप में की गई है](<../../../images/image (532).png>)

यदि आपके पास Visual Studio इंस्टॉल है, तो आप इस फ़ाइल को खोलकर प्रक्रिया का नाम, आर्किटेक्चर, अपवाद का विवरण और लोड किए गए मॉड्यूल जैसी बुनियादी जानकारी देख सकते हैं:<sup>[[4]](#references)</sup>

![Volatility - मिनी डंप क्रैश रिपोर्ट: यदि आपके पास Visual Studio इंस्टॉल है, तो आप इस फ़ाइल को खोलकर प्रक्रिया का नाम, आर्किटेक्चर, अपवाद की जानकारी और...](<../../../images/image (263).png>)

आप अपवाद की जाँच भी कर सकते हैं और मॉड्यूल का डिसअसेंबली दृश्य देख सकते हैं।<sup>[[4]](#references)</sup>

![Visual Studio मिनीडंप का Actions पैनल, जिसमें नेटिव तरीके से डीबग करने और सिंबल पथ सेट करने के विकल्प हैं](<../../../images/image (142).png>)

![मिनीडंप अपवाद के निर्देशों का Visual Studio डिसअसेंबली दृश्य](<../../../images/image (610).png>)

खैर, डंप का गहराई से विश्लेषण करने के लिए Visual Studio सबसे अच्छा टूल नहीं है।

इसे **खोलना** चाहिए और **IDA** या **Radare** का उपयोग करके इसकी **गहराई** से जाँच करनी चाहिए।

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>संबंधित PCAP साक्ष्य

PCAP में **मैलवेयर** **खोजना** शुरू करें। [**मैलवेयर विश्लेषण**](../malware-analysis.md) में बताए गए **टूल** इस्तेमाल करें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Volatility Framework](https://github.com/volatilityfoundation/volatility)
- [2] [Volatility का उपयोग](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [मिनीडंप फ़ाइलें](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Visual Studio डीबगर में डंप फ़ाइलों का उपयोग](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
