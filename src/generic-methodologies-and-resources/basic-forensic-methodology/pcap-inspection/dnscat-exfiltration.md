# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Uchambuzi wa PCAP ya DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Ikiwa una PCAP yenye data **iliyotolewa kwa njia fiche kwa kutumia DNSCat** (bila kutumia usimbaji fiche), huenda ukaweza kurejesha maudhui yaliyotolewa.

Kwa kazi tofauti ya kusanidi handaki la amri na udhibiti la DNSCat2, angalia [Uwekaji handaki wa DNS kwa kutumia DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Udecodi ulio hapa chini unatumika kwa trafiki iliyorekodiwa ambayo haijasimbwa fiche.

Kwa rekodi ya BSidesSF 2017 iliyorejelewa hapa chini, makala ya uchambuzi ilihitimisha kuwa kila swali lililodekodiwa lilianza na baiti 9 za data mahususi kwa dnscat kabla ya maudhui yaliyohamishwa. Kwa kuwa dnscat2 hufafanua aina tofauti za pakiti na mipangilio ya vichwa, hakikisha muundo husika wa fremu kabla ya kutumia nafasi hiyo kwa trafiki nyingine.<sup>[[1]](#references)[[2]](#references)</sup>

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

Kwa maelezo zaidi, angalia [makala ya uchambuzi ya BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) na [hati za itifaki ya dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Hifadhi ya [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) ina dekoda ya Python 3 inayotoa mitiririko kutoka kwa PCAP kwa kuchuja maswali ya DNS kwa kikoa maalum.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Hati za itifaki ya dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Makala ya uchunguzi wa PCAP ya DNSCat2 – CTF ya BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
