# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Análisis de pcap de DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Si tienes un PCAP con datos **exfiltrados mediante DNSCat** (sin cifrar), quizá puedas recuperar el contenido exfiltrado.

Para la tarea independiente de configurar un túnel de comando y control con DNSCat2, consulta [Túnel DNS con DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). La decodificación que se muestra a continuación se aplica al tráfico capturado sin cifrar.

En la captura de BSidesSF 2017 mencionada a continuación, el análisis dedujo que cada consulta decodificada comenzaba con 9 bytes de datos específicos de dnscat antes del contenido transferido. Como dnscat2 define distintos tipos de paquetes y estructuras de encabezado, verifica el encuadre correspondiente antes de aplicar ese desplazamiento a otro tráfico.<sup>[[1]](#references)[[2]](#references)</sup>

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

Para obtener más información, consulta el [análisis de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) y la [documentación del protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

El repositorio [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) ofrece un decodificador para Python 3 que extrae flujos de un PCAP filtrando las consultas DNS por un dominio especificado.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Referencias

- [1] [documentación del protocolo dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Análisis forense de un pcap de DNSCat2: CTF de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Decodificador de DNScat](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
