# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>ट्रैफ़िक कैप्चर, फ़ायरवॉल और एग्रेस ट्रायेज

{{#include ../../banners/hacktricks-training.md}}

[लोकल लिसनर और Unix सॉकेट](local-network-and-socket-triage.md) ढूँढ़ने के बाद देखें कि उनका ट्रैफ़िक किन इंटरफ़ेस से गुज़रता है और कौन-से फ़ायरवॉल या प्रॉक्सी नियम उनकी पहुँच को प्रभावित करते हैं। केवल लूपबैक पर चलने वाली सेवा में भी संवेदनशील HTTP हेडर हो सकते हैं, भले ही वह किसी दूसरे होस्ट से पहुँच योग्य न हो।

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>कैप्चर की अनुमतियाँ जाँचें और इंटरफ़ेस चुनें

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

मौजूदा उपयोगकर्ता के पास sudo पहुँच न होने पर भी `dumpcap` में पैकेट-कैप्चर क्षमताएँ हो सकती हैं। एक्ज़ीक्यूटेबल की वास्तविक क्षमताएँ और समूह अनुमतियाँ जाँचें। सबसे छोटा उपयोगी इंटरफ़ेस, अवधि और फ़िल्टर चुनकर कैप्चर करें; कैप्चर में क्रेडेंशियल या निजी डेटा हो सकता है।

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow` सादे-पाठ वाले TCP स्ट्रीम फिर से बनाता है; `tshark` कैप्चर से फ़िल्टर लगा सकता है और फ़ील्ड निकाल सकता है। TLS ट्रैफ़िक को डिक्रिप्ट करने के लिए एंडपॉइंट कुंजियाँ या कनेक्शन से पहले `SSLKEYLOGFILE` के लिए कॉन्फ़िगर किया गया समर्थित क्लाइंट ज़रूरी है। [लोकल नेटवर्क ट्रायेज पेज](local-network-and-socket-triage.md#tls-key-logging) में यह कार्यप्रवाह दिखाया गया है। एन्क्रिप्टेड कैप्चर को पढ़ने योग्य सादा-पाठ न मानें।

संग्रहीत घटना-संबंधी आर्टिफ़ैक्ट इस आकलन को बदल सकते हैं। [Linux कोर डंप, प्रोसेस मेमोरी की एक छवि होता है](https://man7.org/linux/man-pages/man5/core.5.html), जिसमें सेशन कुंजी बनी रह सकती है; यदि पढ़ने योग्य डंप और पैकेट कैप्चर एक ही प्रोसेस और सेशन से आए हों, तो विश्लेषक उस ट्रैफ़िक को डिक्रिप्ट कर सकता है। पहले आर्टिफ़ैक्ट के पथ और अनुमतियों की सूची बनाएँ, फिर प्रोसेस की पहचान, कैप्चर का समय, प्रोटोकॉल और कुंजी के फ़ॉर्मैट को अलग-अलग सत्यापित करें। डिक्रिप्ट किया गया ट्रैफ़िक या बरामद आर्काइव, जानकारी उजागर होने का संकेत है—किसी दूसरे खाते की पहुँच का प्रमाण नहीं। SSH कुंजी की बची हुई आंशिक सामग्री को अब भी फिर से बनाना होगा, संबंधित सार्वजनिक कुंजी से मिलाना होगा और उस खाते की SSH नीति से स्वीकृत कराना होगा। व्यापक गणना के आउटपुट में कोर डंप की सामग्री या कैप्चर पेलोड न डालें।

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>फ़ायरवॉल की परतें पहचानें

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables` और `iptables`, UFW या firewalld जैसे डिस्ट्रिब्यूशन रैपर के ज़रिए उपलब्ध हो सकते हैं। सक्रिय नियम और रैपर का सहेजा हुआ कॉन्फ़िगरेशन पढ़ें; किसी एक रूप में दिखने वाला नियम किसी दूसरे टूल ने बनाया हो सकता है। किसी अवरुद्ध सेवा का कारण किसी विशेष नियम को मानने से पहले इंटरफ़ेस, दिशा, स्रोत, गंतव्य, प्रोटोकॉल, पोर्ट और कनेक्शन की स्थिति जाँचें। केंद्रित उदाहरण के लिए [nftables नियमों की समीक्षा](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes) देखें।

नियमों के संदर्भ के लिए [iptables चेन, फ़िल्टरिंग और स्थायित्व](iptables-and-suricata.md#iptables) देखें। IDS/IPS की स्थापना, इनलाइन कॉन्फ़िगरेशन और सिग्नेचर के लिए [Suricata सेटअप और नियम](iptables-and-suricata.md#suricata) देखें।

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>एग्रेस और प्रॉक्सी व्यवहार की जाँच करें

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

DNS विफलता को TCP, TLS या प्रॉक्सी विफलता से अलग पहचानें। आकलन के लिए प्रासंगिक विशिष्ट गंतव्य और प्रोटोकॉल की जाँच करें; ICMP से पहुँच होना यह नहीं दर्शाता कि TCP या UDP की अनुमति है। यदि प्रॉक्सी कॉन्फ़िगर की गई है, तो अपेक्षित प्रॉक्सी अनुरोध की तुलना उसी लक्ष्य पर लागू `no_proxy` नियमों के तहत किए गए अनुरोध से करें। लोकल पोर्ट फ़ॉरवर्ड किसी लूपबैक सेवा को दूसरी जगह भी उपलब्ध करा सकता है, इसलिए जब फ़ायरवॉल का दृश्य और देखी गई पहुँच में अंतर हो, तो सक्रिय लिसनर और SSH टनल की समीक्षा करें।
{{#include ../../banners/hacktricks-training.md}}
