# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>DNSCat-PCAP-Analyse

{{#include ../../../banners/hacktricks-training.md}}

Wenn Sie einen PCAP-Mitschnitt haben, in dem Daten **mit DNSCat exfiltriert** werden (ohne Verschlüsselung), können Sie den exfiltrierten Inhalt möglicherweise wiederherstellen.

Informationen zur separaten Aufgabe, einen DNSCat2-Command-and-Control-Tunnel einzurichten, finden Sie unter [DNS-Tunneling mit DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Die folgende Dekodierung gilt für erfassten, unverschlüsselten Datenverkehr.

Für den unten erwähnten Mitschnitt von BSidesSF 2017 wurde in der Analyse abgeleitet, dass jede dekodierte Anfrage mit 9 Byte dnscat-spezifischen Daten vor dem übertragenen Inhalt begann. Da dnscat2 verschiedene Pakettypen und Header-Layouts definiert, sollten Sie die entsprechende Rahmung überprüfen, bevor Sie diesen Versatz auf anderen Datenverkehr anwenden.<sup>[[1]](#references)[[2]](#references)</sup>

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

Weitere Informationen finden Sie in der [Analyse von BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) und in der [dnscat2-Protokolldokumentation](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Das Repository [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) enthält einen Decoder für Python 3, der Streams aus einem PCAP-Mitschnitt extrahiert, indem DNS-Anfragen für eine angegebene Domain gefiltert werden.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [dnscat2-Protokolldokumentation](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [DNSCat2-PCAP-Forensik-Analyse – BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
