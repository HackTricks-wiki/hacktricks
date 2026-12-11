# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat-pcap-ontleding

{{#include ../../../banners/hacktricks-training.md}}

As jy ’n PCAP het met data wat **deur DNSCat uitgehaal is** (sonder enkripsie), kan jy moontlik die uitgehaalde inhoud herwin.

Vir die afsonderlike taak om ’n DNSCat2-beheer-en-beveltonnel op te stel, sien [DNS-tonneling met DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Die onderstaande dekodering is van toepassing op vasgelegde, ongeënkripteerde verkeer.

Vir die BSidesSF 2017-opname waarna hieronder verwys word, het die skrywe afgelei dat elke gedekodeerde navraag met 9 grepe dnscat-spesifieke data begin het voordat die oorgedraagde inhoud gevolg het. Omdat dnscat2 verskillende pakkettipes en -kopuitlegte definieer, moet jy die betrokke raamwerk nagaan voordat jy daardie afwyking op ander verkeer toepas.<sup>[[1]](#references)[[2]](#references)</sup>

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

Vir meer inligting, sien die [BSidesSF 2017-skrywe](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) en die [dnscat2-protokoldokumentasie](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Die [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)-bewaarplek verskaf ’n Python 3-dekodeerder wat strome uit ’n PCAP onttrek deur DNS-navrae vir ’n gespesifiseerde domein te filter.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Verwysings

- [1] [dnscat2-protokoldokumentasie](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2-pcap-forensiese ontleding – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-dekodeerder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
