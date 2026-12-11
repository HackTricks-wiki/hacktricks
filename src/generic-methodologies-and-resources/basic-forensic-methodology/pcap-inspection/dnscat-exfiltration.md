# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analiza PCAP DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Jeśli masz plik PCAP z danymi **wykradanymi za pomocą DNSCat** (bez użycia szyfrowania), możesz być w stanie odzyskać wykradzioną zawartość.

Informacje o odrębnym zadaniu konfiguracji tunelu dowodzenia i kontroli DNSCat2 znajdziesz w artykule [Tunelowanie DNS za pomocą DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Poniższy sposób dekodowania dotyczy przechwyconego, nieszyfrowanego ruchu.

W przypadku zrzutu z BSidesSF 2017, o którym mowa poniżej, w opisie przyjęto, że każde zdekodowane zapytanie rozpoczynało się od 9 bajtów danych charakterystycznych dla dnscat, przed przesyłaną zawartością. Ponieważ dnscat2 definiuje różne typy pakietów i układy nagłówków, przed zastosowaniem tego przesunięcia do innego ruchu sprawdź odpowiednie ramkowanie.<sup>[[1]](#references)[[2]](#references)</sup>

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

Więcej informacji znajdziesz w [opisie BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) oraz [dokumentacji protokołu dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Repozytorium [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) zawiera dekoder w Pythonie 3, który wyodrębnia strumienie z pliku PCAP, filtrując zapytania DNS dla określonej domeny.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [dokumentacja protokołu dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Analiza kryminalistyczna PCAP DNSCat2 – relacja z CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
