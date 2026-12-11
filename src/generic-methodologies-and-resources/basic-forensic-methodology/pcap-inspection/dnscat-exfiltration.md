# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat analiza PCAP-a

{{#include ../../../banners/hacktricks-training.md}}

Ako imate PCAP sa podacima koji se **iznose putem DNSCat-a** (bez šifrovanja), možda ćete moći da povratite izneseni sadržaj.

Za zaseban zadatak uspostavljanja DNSCat2 komandno-kontrolnog tunela pogledajte [DNS tunelovanje pomoću DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Dekodiranje u nastavku odnosi se na snimljeni, nešifrovani saobraćaj.

Za snimak sa BSidesSF-a 2017. koji se pominje u nastavku, u tekstu se zaključuje da je svaki dekodirani upit počinjao sa 9 bajtova podataka specifičnih za dnscat, pre prenetog sadržaja. Pošto dnscat2 definiše različite tipove paketa i rasporede zaglavlja, proverite relevantno uokviravanje pre nego što primenite taj pomak na drugi saobraćaj.<sup>[[1]](#references)[[2]](#references)</sup>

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

Za više informacija pogledajte [tekst o BSidesSF-u 2017.](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) i [dokumentaciju protokola dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Repozitorijum [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) sadrži dekoder za Python 3 koji izdvaja tokove iz PCAP-a filtriranjem DNS upita za navedeni domen.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Literatura

- [1] [dokumentacija protokola dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [forenzički izveštaj o PCAP-u DNSCat2 – CTF BSidesSF 2017.](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
