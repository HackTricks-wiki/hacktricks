# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap विश्लेषण

{{#include ../../../banners/hacktricks-training.md}}

यदि आपके पास ऐसा PCAP है जिसमें डेटा **DNSCat द्वारा बाहर निकाला गया** है (एन्क्रिप्शन के बिना), तो आप बाहर निकाली गई सामग्री पुनः प्राप्त कर सकते हैं।

DNSCat2 कमांड-एंड-कंट्रोल टनल सेट अप करने के अलग कार्य के लिए, [DNSCat2 के साथ DNS टनलिंग](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2) देखें। नीचे दिया गया डिकोडिंग, कैप्चर किए गए अनएन्क्रिप्टेड ट्रैफ़िक पर लागू होता है।

नीचे संदर्भित BSidesSF 2017 कैप्चर के लिए, लेख में अनुमान लगाया गया था कि डिकोड की गई प्रत्येक क्वेरी में स्थानांतरित सामग्री से पहले dnscat-विशिष्ट डेटा के 9 बाइट होते हैं। चूँकि dnscat2 में अलग-अलग पैकेट प्रकार और हेडर लेआउट निर्धारित हैं, इसलिए अन्य ट्रैफ़िक पर यह ऑफ़सेट लागू करने से पहले संबंधित फ़्रेमिंग की पुष्टि करें।<sup>[[1]](#references)[[2]](#references)</sup>

```python
from scapy.all import rdpcap, DNSQR, DNSRR
import struct

f = ""
last = ""
for p in rdpcap('ch21.pcap'):
	if p.haslayer(DNSQR) and not p.haslayer(DNSRR):

		qry = p[DNSQR].qname.replace(".jz-n-bs.local.","").strip().split(".")
		qry = ''.join(_.decode('hex') for _ in qry)[9:]
		if last != qry:
			print(qry)
			f += qry
		last = qry

#print(f)
```

अधिक जानकारी के लिए, [BSidesSF 2017 का लेख](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) और [dnscat2 प्रोटोकॉल दस्तावेज़](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md) देखें।

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) रिपॉज़िटरी में Python 3 डिकोडर दिया गया है, जो निर्दिष्ट डोमेन के लिए DNS क्वेरी फ़िल्टर करके PCAP से स्ट्रीम निकालता है।<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [dnscat2 प्रोटोकॉल दस्तावेज़](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap फॉरेंसिक्स लेख – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
