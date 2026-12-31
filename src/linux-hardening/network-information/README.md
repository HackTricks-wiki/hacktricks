# <span class="translation-source-anchor" id="network-information"></span>नेटवर्क जानकारी

{{#include ../../banners/hacktricks-training.md}}

स्थानीय लिसनर, Unix सॉकेट और नेटवर्क से जुड़ा सॉफ़्टवेयर ऐसे रास्ते उजागर कर सकते हैं जो बाहरी स्कैन में दिखाई नहीं देते। होस्ट की लिसनिंग सेवाओं और हर एंडपॉइंट के स्वामी प्रोसेस से शुरुआत करें।

- [ट्रैफ़िक कैप्चर, फ़ायरवॉल और एग्रेस ट्रायेज](traffic-capture-and-firewall-egress.md) में पैकेट कैप्चर, फ़िल्टरिंग, प्रॉक्सी और कनेक्टिविटी परीक्षण शामिल हैं।
- [Iptables फ़ायरवॉल और Suricata IDS/IPS](iptables-and-suricata.md) में नियमों के उदाहरण, स्थायित्व, सिग्नेचर और इनलाइन निरीक्षण शामिल हैं।
- [स्थानीय नेटवर्क और सॉकेट ट्रायेज](local-network-and-socket-triage.md) में लूपबैक सेवाएँ, Unix सॉकेट और कंटेनर नेटवर्क शामिल हैं।
- [सॉकेट कमांड इंजेक्शन](socket-command-injection.md) में उजागर स्थानीय सॉकेट के ज़रिए स्वीकार किए जाने वाले कमांड शामिल हैं।
- Cisco SD-WAN Manager उपकरणों पर foothold के लिए, [vManage स्थानीय विशेषाधिकार वृद्धि](../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md) देखें; इसका ConfD CLI, REST API और root के स्वामित्व वाले import paths, सामान्य socket triage से अलग हैं।

[socket-activated सेवाओं](local-network-and-socket-triage.md#socket-activated-services-and-inherited-network-access) का भी मानचित्रण करें: systemd द्वारा listener को थामे रखने पर निष्क्रिय daemon तक भी पहुँचा जा सकता है।<sup>[[1]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [systemd.socket — Socket यूनिट कॉन्फ़िगरेशन](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
{{#include ../../banners/hacktricks-training.md}}
