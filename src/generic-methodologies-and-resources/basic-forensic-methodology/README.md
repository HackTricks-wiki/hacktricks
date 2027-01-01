# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>बुनियादी फॉरेंसिक कार्यप्रणाली

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>साक्ष्य के प्रकार के अनुसार चुनें

पुस्तक के नेविगेशन में **डिजिटल फोरेंसिक्स** अनुभाग का उपयोग करें, या आपके पास पहले से मौजूद साक्ष्य के लिए शुरुआती बिंदु चुनें। नीचे दिए गए अनुभागों में प्लेटफ़ॉर्म-विशिष्ट आर्टिफ़ैक्ट और मैलवेयर विश्लेषण के लिंक भी हैं।

| साक्ष्य या कार्य | यहाँ से शुरू करें |
| --- | --- |
| अधिग्रहित करने के लिए डिवाइस या डिस्क इमेज | [इमेज अधिग्रहण और सत्यापन](image-acquisition-and-mount.md#acquisition) |
| जाँच के लिए माउंट की जाने वाली इमेज | [इमेज माउंट करना और संदिग्ध फ़ाइल सिस्टम को संभालना](image-acquisition-and-mount.md#mount) |
| लाइव-सिस्टम मेमोरी प्राप्त करना | [प्लैटफ़ॉर्म के अनुसार मेमोरी प्राप्त करने के प्रवेश बिंदु](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| मेमोरी इमेज | [मेमोरी डंप विश्लेषण और Volatility](memory-dump-analysis/README.md#volatility) |
| छोटा क्रैश डंप | [मिनी-डंप क्रैश रिपोर्ट का निरीक्षण](memory-dump-analysis/README.md#mini-dump-crash-report) |
| नेटवर्क कैप्चर | [PCAP का निरीक्षण और जानकारी निकालना](pcap-inspection/README.md#extract-information) |
| Zeek लॉग | [Zeek कनेक्शन और DNS लॉग विश्लेषण](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Windows फ़ाइल सिस्टम, एप्लिकेशन या रजिस्ट्री साक्ष्य | [Windows आर्टिफ़ैक्ट कैटलॉग](windows-forensics/README.md#choose-by-evidence-type) |
| Windows इवेंट लॉग (EVTX) | [लॉग के स्थान, व्यूअर और इवेंट विश्लेषण](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Linux सिस्टम/प्रमाणीकरण लॉग और इतिहास | [Linux लॉग फ़ाइलें और इतिहास आर्टिफ़ैक्ट](linux-log-analysis.md#system-and-authentication-log-files) |
| Linux systemd जर्नल या ऑडिट रिकॉर्ड | [जर्नल संरक्षण, ऑफ़लाइन निरीक्षण और फ़िल्टरिंग](linux-log-analysis.md#systemd-journal-triage-journalctl); [auditd एट्रिब्यूशन और कुंजी-आधारित खोजें](linux-log-analysis.md#audit-framework-triage-auditd) |
| फ़ाइल में बदलाव या बेसलाइन में विचलन | [फ़ाइल इंटेग्रिटी मॉनिटरिंग (FIM) और बेसलाइन की तुलना](file-integrity-monitoring.md#baseline) |
| पुनर्प्राप्त एप्लिकेशन या फ़ाइल-फ़ॉर्मैट आर्टिफ़ैक्ट | [सॉफ़्टवेयर और फ़ाइल प्रकार के अनुसार विशिष्ट निरीक्षण](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>इमेज बनाना और माउंट करना


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>मैलवेयर विश्लेषण

**इमेज मिलने के बाद यह पहला कदम उठाना ज़रूरी नहीं है**। लेकिन अगर आपके पास कोई फ़ाइल, फ़ाइल-सिस्टम इमेज, मेमोरी इमेज, pcap आदि है, तो आप मैलवेयर विश्लेषण की इन तकनीकों का स्वतंत्र रूप से उपयोग कर सकते हैं... इसलिए **इन कार्रवाइयों को ध्यान में रखना** अच्छा है:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>इमेज का निरीक्षण

अगर आपको किसी डिवाइस की **फॉरेंसिक इमेज** दी गई है, तो आप इस्तेमाल किए गए **पार्टिशन और फ़ाइल-सिस्टम का विश्लेषण** करना और संभावित रूप से **दिलचस्प फ़ाइलों** को **रिकवर** करना शुरू कर सकते हैं (हटाई गई फ़ाइलों को भी)। जानें कैसे:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

इस्तेमाल किए गए OS और प्लेटफ़ॉर्म के आधार पर, अलग-अलग दिलचस्प आर्टिफ़ैक्ट खोजे जाने चाहिए:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

लॉक किए गए Android डिवाइस, अधिग्रहण के तरीकों और मेमोरी इमेजिंग के लिए, [Android फॉरेंसिक्स](android-forensics.md) देखें।

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>विशिष्ट फ़ाइल प्रकारों और सॉफ़्टवेयर का गहन निरीक्षण

अगर आपके पास कोई बहुत **संदिग्ध** **फ़ाइल** है, तो उसे बनाने वाले **फ़ाइल प्रकार और सॉफ़्टवेयर के आधार पर** कई **तरकीबें** काम आ सकती हैं।\
कुछ दिलचस्प तरकीबें जानने के लिए यह पेज पढ़ें:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

ऐसी इमेज, ऑडियो, दस्तावेज़ या अन्य रिकवर की गई फ़ाइल के लिए जिसमें डेटा छिपा हो सकता है, फ़ॉर्मैट-विशिष्ट निष्कर्षण से पहले [स्टेगनोग्राफ़ी ट्रायाज वर्कफ़्लो](../../stego/workflow/README.md#quick-triage-checklist) का उपयोग करें।

मैं इस पेज का विशेष रूप से उल्लेख करना चाहता हूँ:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>मेमोरी डंप का निरीक्षण


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Pcap का निरीक्षण


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**एंटी-फॉरेंसिक तकनीकें**

एंटी-फॉरेंसिक तकनीकों के संभावित उपयोग को ध्यान में रखें:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>फ़ाइल की अखंडता की निगरानी और आधाररेखाएँ


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>संदर्भ

{{#include ../../banners/hacktricks-training.md}}
