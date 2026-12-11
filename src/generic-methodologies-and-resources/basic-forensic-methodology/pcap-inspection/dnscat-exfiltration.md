# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Análise de PCAP do DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Se você tiver um PCAP com dados **exfiltrados pelo DNSCat** (sem usar criptografia), talvez seja possível recuperar o conteúdo exfiltrado.

Para a tarefa separada de configurar um túnel de comando e controle com DNSCat2, consulte [Tunelamento DNS com DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). A decodificação abaixo se aplica ao tráfego capturado e não criptografado.

Para a captura do BSidesSF 2017 mencionada abaixo, o artigo inferiu que cada consulta decodificada começava com 9 bytes de dados específicos do dnscat antes do conteúdo transferido. Como o dnscat2 define diferentes tipos de pacote e layouts de cabeçalho, verifique o enquadramento relevante antes de aplicar esse deslocamento a outro tráfego.<sup>[[1]](#references)[[2]](#references)</sup>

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

Para mais informações, consulte o [artigo do BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) e a [documentação do protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

O repositório [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) fornece um decodificador em Python 3 que extrai fluxos de um PCAP filtrando consultas DNS por um domínio especificado.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Referências

- [1] [documentação do protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [artigo sobre forense de PCAP do DNSCat – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Decodificador de DNScat](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
