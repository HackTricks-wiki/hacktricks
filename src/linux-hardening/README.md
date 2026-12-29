# <span class="translation-source-anchor" id="linux-hardening"></span>Linux को सुदृढ़ करना

{{#include ../banners/hacktricks-training.md}}

Linux होस्ट की जाँच करने, विशेषाधिकार सीमाओं को समझने और स्थानीय पहुँच को सीमित करने वाले नियंत्रणों की समीक्षा करने के लिए इस अनुभाग का उपयोग करें। सामान्य आकलन के लिए [Linux की बुनियादी बातें](linux-basics/README.md) और [विशेषाधिकार वृद्धि चेकलिस्ट](main-system-information/linux-privilege-escalation-checklist.md) से शुरुआत करें, फिर नीचे दिए गए प्रासंगिक विषय पर जाएँ।

- [Linux की बुनियादी बातें](linux-basics/README.md): विशेषाधिकार वृद्धि की कार्य-पद्धति, उपयोगी कमांड, पर्यावरण चर और प्रतिबंधों को बायपास करने के तरीके।
- [मुख्य सिस्टम जानकारी](main-system-information/README.md): कर्नेल, मॉड्यूल, sudo, फ़ाइल सिस्टम का व्यवहार, जेल और विशेषाधिकार वृद्धि चेकलिस्ट।
- [उपयोगकर्ता जानकारी](user-information/README.md): Linux पहचान, समूह, SSH एजेंट फ़ॉरवर्डिंग और Active Directory एकीकरण।
- [दिलचस्प फ़ाइलें और अनुमतियाँ](interesting-files-permissions/README.md): लिखने योग्य पथ, क्षमताएँ, SUID का व्यवहार, NFS, वाइल्डकार्ड विस्तार और SELinux।
- [नेटवर्क जानकारी](network-information/README.md): स्थानीय सेवाएँ, सॉकेट और नेटवर्क-संबंधी शोषण के उदाहरण।
- [सॉफ़्टवेयर जानकारी](software-information/README.md): प्रमाणीकरण मॉड्यूल और अनुप्रयोग-विशिष्ट आक्रमण सतहें।
- [प्रक्रियाएँ, crontab, systemd और D-Bus](processes-crontab-systemd-dbus/README.md): निर्धारित निष्पादन और अंतर-प्रक्रिया संचार।
- [कंटेनर और नेमस्पेस](containers-namespaces/README.md): रनटाइम, पृथक्करण सीमाएँ और कंटेनर सुदृढ़ीकरण।
- [AppArmor नीति-नियंत्रण फ़ाइल का दुरुपयोग](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): आकलन करें कि क्या कोई विशेषाधिकार-प्राप्त हेल्पर ऐसी AppArmor नियंत्रण फ़ाइल में लिख सकता है जिसे किसी स्थानीय उपयोगकर्ता ने खोला हो।
- [शोषण के बाद](post-exploitation/README.md): क्रेडेंशियल खोज, स्थायित्व और होस्ट-स्तर पर आगे की जाँच की तकनीकें।

प्रभावित कर्नेल पर, किसी गैर-विशेषाधिकार-प्राप्त उपयोगकर्ता द्वारा AppArmor securityfs नीति-नियंत्रण फ़ाइल खोलना सफल हो सकता है, भले ही सीधे उसमें लिखने की अनुमति न हो। यदि कोई विशेषाधिकार-प्राप्त हेल्पर उस फ़ाइल को stdout के रूप में विरासत में पाता है, तो उसमें उसका लेखन लोड की गई नीति को बदल सकता है; यह केवल किसी कमज़ोर कंटेनर प्रोफ़ाइल का पता लगाने से अलग स्थानीय आक्रमण-पथ है। इसका परीक्षण करने से पहले विक्रेता के कर्नेल और हेल्पर संबंधी सुधारों की जाँच करें।<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>घटना प्रतिक्रिया

लाइव होस्ट से डेटा जुटाने, फ़ाइल सिस्टम साक्ष्य और syscall ट्रेस की प्रारंभिक छँटाई के लिए [Linux फॉरेंसिक्स](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task) का उपयोग करें। इसका [eBPF टेलीमेट्री और रूटकिट खोज](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) अनुभाग BPF प्रोग्राम और मैप्स को कवर करता है। syslog, जर्नल, auditd, कमांड इतिहास और USB इवेंट इतिहास के लिए [Linux लॉग विश्लेषण](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files) का उपयोग करें।

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [Qualys CrackArmor तकनीकी सलाह](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Ubuntu CrackArmor भेद्यता ज्ञान-आधार](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
