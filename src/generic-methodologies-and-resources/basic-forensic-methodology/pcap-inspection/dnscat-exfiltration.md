# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Аналіз pcap-файлів DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Якщо у вас є PCAP із даними, **викраденими за допомогою DNSCat** (без шифрування), можливо, вам вдасться відновити викрадений вміст.

Окреме завдання з налаштування тунелю керування DNSCat2 описано в матеріалі [DNS-тунелювання за допомогою DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Наведене нижче декодування стосується перехопленого незашифрованого трафіку.

У матеріалі про перехоплення трафіку BSidesSF 2017, на який наведено посилання нижче, зроблено висновок, що кожен декодований запит починався з 9 байтів даних, специфічних для dnscat, перед переданим вмістом. Оскільки dnscat2 використовує різні типи пакетів і структури заголовків, перш ніж застосовувати це зміщення до іншого трафіку, перевірте відповідне форматування даних.<sup>[[1]](#references)[[2]](#references)</sup>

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

Докладніше див. у [матеріалі BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) та [документації протоколу dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

У репозиторії [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) є декодер для Python 3, який витягує потоки з PCAP-файлу, фільтруючи DNS-запити за вказаним доменом.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [документація протоколу dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [аналіз PCAP-файлу DNSCat — змагання BSidesSF 2017 CTF](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Декодер DNScat](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
