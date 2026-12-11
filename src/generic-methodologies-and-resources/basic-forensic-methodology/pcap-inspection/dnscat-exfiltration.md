# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat pcap analizi

{{#include ../../../banners/hacktricks-training.md}}

DNSCat tarafından **şifrelenmeden dışarı aktarılan** verileri içeren bir PCAP dosyanız varsa, dışarı aktarılan içeriği kurtarabilirsiniz.

DNSCat2 komuta-kontrol tüneli kurmaya yönelik ayrı görev için [DNSCat2 ile DNS tünelleme](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2) bölümüne bakın. Aşağıdaki kod çözme işlemi, yakalanmış şifrelenmemiş trafik için geçerlidir.

Aşağıda referans verilen BSidesSF 2017 yakalaması için yazı, çözümlenen her sorgunun aktarılan içerikten önce dnscat'e özgü 9 baytlık veriyle başladığı sonucuna varmıştır. dnscat2 farklı paket türleri ve üstbilgi düzenleri tanımladığından, bu ofseti diğer trafiğe uygulamadan önce ilgili çerçevelemeyi doğrulayın.<sup>[[1]](#references)[[2]](#references)</sup>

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

Daha fazla bilgi için [BSidesSF 2017 yazısına](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) ve [dnscat2 protokol belgelerine](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md) bakın.

[DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) deposu, belirtilen bir etki alanına yönelik DNS sorgularını filtreleyerek PCAP dosyasından akışları çıkaran bir Python 3 kod çözücüsü sunar.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [dnscat2 protokol belgeleri](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2 pcap adli inceleme yazısı – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
