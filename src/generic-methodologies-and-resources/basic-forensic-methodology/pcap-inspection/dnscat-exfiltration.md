# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analisi di pcap DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Se hai un PCAP con dati **esfiltrati tramite DNSCat** (senza usare la crittografia), potresti riuscire a recuperare i contenuti esfiltrati.

Per l'attività separata di configurazione di un tunnel di comando e controllo DNSCat2, consulta [Tunneling DNS con DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). La decodifica riportata di seguito si applica al traffico acquisito non crittografato.

Per l'acquisizione di BSidesSF 2017 citata di seguito, l'analisi ha dedotto che ogni query decodificata iniziava con 9 byte di dati specifici di dnscat prima del contenuto trasferito. Poiché dnscat2 definisce tipi di pacchetto e layout di intestazione diversi, verifica l'inquadramento pertinente prima di applicare tale offset ad altro traffico.<sup>[[1]](#references)[[2]](#references)</sup>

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

Per ulteriori informazioni, consulta l'[analisi di BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) e la [documentazione del protocollo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Il repository [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) offre un decoder per Python 3 che estrae flussi da un PCAP filtrando le query DNS per un dominio specificato.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Riferimenti

- [1] [Documentazione del protocollo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Analisi forense di un pcap DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
