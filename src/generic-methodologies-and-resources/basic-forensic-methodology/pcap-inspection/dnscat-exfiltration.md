# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap विश्लेषण

{{#include ../../../banners/hacktricks-training.md}}

यदि आपके पास ऐसा PCAP है जिसमें डेटा **DNSCat द्वारा बाहर निकाला गया** है (एन्क्रिप्शन के बिना), तो आप बाहर निकाली गई सामग्री पुनः प्राप्त कर सकते हैं।

DNSCat2 कमांड-एंड-कंट्रोल टनल सेट अप करने के अलग कार्य के लिए, [DNSCat2 के साथ DNS टनलिंग](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2) देखें। नीचे दिया गया डिकोडिंग, कैप्चर किए गए अनएन्क्रिप्टेड ट्रैफ़िक पर लागू होता है।

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>अनएन्क्रिप्टेड क्लाइंट क्वेरीज़ को डिकोड करें

[BSidesSF 2017 का लेख](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) ने क्वेरी लेबल डिकोड करके, प्रोटोकॉल मेटाडेटा छोड़कर और पुनःप्रेषण हटाकर एक PNG पुनर्प्राप्त की। आस-पास के पेलोड की तुलना करना उस कैप्चर के लिए विशिष्ट एक शॉर्टकट था, सामान्य स्ट्रीम पुनर्संयोजन नहीं।<sup>[[2]](#references)</sup>

**अनएन्क्रिप्टेड `MSG` पैकेट (`message_type = 0x01`)** के लिए, पहले 9 डिकोड किए गए बाइट `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) और `ack` (2) होते हैं; सभी मल्टीबाइट फ़ील्ड नेटवर्क बाइट क्रम में होते हैं। केवल इस हेडर के बाद के बाइट ही स्ट्रीम डेटा होते हैं। इस लेआउट को `SYN`, `FIN` या एन्क्रिप्टेड बॉडी पर लागू न करें।<sup>[[1]](#references)[[4]](#references)</sup>

पहले [Wireshark फ़िल्टरिंग प्रक्रिया](wireshark-tricks.md#filters) का उपयोग करके एक क्लाइंट का ट्रैफ़िक अलग करें, फिर नीचे कैप्चर पाथ और टनल डोमेन सेट करें। Python 3 का उदाहरण टैब से अलग की गई **चंक सूची** देता है, बाइनरी पेलोड को हेक्स के रूप में रखता है और उत्तर रिकॉर्ड की अनुपस्थिति से दिशा का अनुमान लगाने के बजाय क्वेरी चुनने के लिए `DNS.qr == 0` का उपयोग करता है।<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: पुनःप्रेषण हटाए बिना अनएन्क्रिप्टेड MSG चंक्स की जाँच करें</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

यह उदाहरण पूर्ण DNS संदेशों और `<encoded-data>.<domain>` क्वेरी फ़ॉर्म को मानकर चलता है। इसके बजाय डायरेक्ट-मोड क्वेरीज़ में `dnscat.<encoded-data>` का उपयोग किया जा सकता है। केवल क्वेरी से डेटा निकालने पर DNS उत्तरों में मौजूद सर्वर-से-क्लाइंट डेटा पुनर्प्राप्त नहीं होता, क्योंकि उसकी फ़्रेमिंग रिकॉर्ड प्रकार पर निर्भर करती है।<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>फ़ाइल के अंश निकालने से पहले पुनर्संयोजन करें

एक ही पेलोड अलग-अलग स्ट्रीम ऑफ़सेट पर वैध हो सकते हैं, इसलिए केवल सामग्री के आधार पर डुप्लिकेट हटाने से पुनर्प्राप्त फ़ाइल बिगड़ सकती है।<sup>[[6]](#references)</sup> इसके बजाय प्रोटोकॉल के सेशन और सीक्वेंस फ़ील्ड का उपयोग करें:<sup>[[1]](#references)[[8]](#references)</sup>

- हर एंडपॉइंट/डोमेन, सेशन की अवधि और दिशा को अलग रखें। शुरुआती सीक्वेंस नंबर और सेशन विकल्प पहचानने के लिए `SYN` एक्सचेंज का उपयोग करें।
- पेलोड बाइट को उनके सीक्वेंस ऑफ़सेट पर रखें। अपेक्षित सीक्वेंस को पेलोड की लंबाई के अनुसार 65536 के मॉड्यूलो में आगे बढ़ाएँ। सभी 16-बिट मानों को संख्यात्मक क्रम में सॉर्ट करने के बजाय रैपअराउंड का ध्यान रखें, और अंतरालों को जोड़ने के बजाय छूटी हुई रेंज को चिह्नित करें।
- पुनःप्रेषण पहचानने के लिए ओवरलैप करती बाइट रेंज की तुलना करें। अलग-अलग ऑफ़सेट पर समान सामग्री को बनाए रखें। रैंडमाइज़ किया गया `packet_id` DNS कैशिंग से बचने के लिए है, स्ट्रीम क्रम तय करने या डुप्लिकेट हटाने के लिए नहीं।
- कौन-से बाइट स्वीकार किए गए, यह जाँचने के लिए विपरीत दिशा के `ack` का उपयोग करें। कैप्चर में मौजूद अंतरालों को डिलीवर होने की पुष्टि किए गए बाइट से अलग रखें।

जब क्लाइंट के `SYN` में `OPT_COMMAND` (`0x20`) हो, तो पुनर्संयोजित स्ट्रीम डेटा में कमांड पैकेट होते हैं: 4-बाइट बिग-एंडियन लंबाई (लंबाई फ़ील्ड को छोड़कर), 2-बाइट `packed_id`, 2-बाइट `command_id`, फिर कमांड-विशिष्ट फ़ील्ड। एक कमांड कई `MSG` पैकेट में फैल सकती है। `COMMAND_DOWNLOAD` (`0x0003`) का उत्तर इस कमांड हेडर के बाद फ़ाइल बाइट रखता है, इसलिए हर DNS पैकेट से एक और निश्चित हेडर हटाने के बजाय स्ट्रीम पुनर्संयोजन के बाद कमांड की लंबाई पार्स करें।<sup>[[7]](#references)</sup>

रॉ कंसोल स्ट्रीम या अन्य एम्बेडेड आर्टिफ़ैक्ट के लिए, स्ट्रीम का पुनर्निर्माण करने के बाद ही [फ़ाइल कार्विंग](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) लागू करें। BSidesSF नमूने में अतिरिक्त एप्लिकेशन मेटाडेटा के बाद PNG सिग्नेचर था, हर DNSCat हेडर के तुरंत बाद नहीं।<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>टेक्स्ट-आधारित डिकोडर

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) रिपॉज़िटरी में एक Python 3 हेल्पर है, जो निर्दिष्ट डोमेन के लिए DNS क्वेरी नामों से पढ़ने योग्य टेक्स्ट निकालता है। यह उन खंडों को छोड़ देता है जिन्हें UTF-8 के रूप में डिकोड नहीं किया जा सकता, गैर-मुद्रणीय वर्णों को फ़िल्टर करता है और पाठ की सामग्री के आधार पर डुप्लिकेट हटाता है, इसलिए **यह बाइनरी फ़ाइलों या क्रम-जागरूक स्ट्रीम डिकोडर के लिए लॉसलेस नहीं है**।<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [dnscat2 प्रोटोकॉल दस्तावेज़](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap फॉरेंसिक्स लेख – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [dnscat2 पैकेट पार्सर और सीरियलाइज़र](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Scapy DNS लेयर संदर्भ](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – DNSCap वॉकथ्रू](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [dnscat2 कमांड प्रोटोकॉल](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [dnscat2 सत्र प्रबंधन और सीक्वेंस रैपअराउंड](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
