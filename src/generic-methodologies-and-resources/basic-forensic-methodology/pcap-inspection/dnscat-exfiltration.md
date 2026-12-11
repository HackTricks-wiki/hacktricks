# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Analyse de PCAP DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Si vous disposez d’un PCAP contenant des données **exfiltrées par DNSCat** (sans chiffrement), vous pourrez peut-être récupérer le contenu exfiltré.

Pour la tâche distincte consistant à configurer un tunnel de commande et de contrôle DNSCat2, consultez [Le tunneling DNS avec DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Le décodage ci-dessous s’applique au trafic capturé non chiffré.

Pour la capture BSidesSF 2017 mentionnée ci-dessous, le compte rendu concluait que chaque requête décodée commençait par 9 octets de données spécifiques à dnscat, avant le contenu transféré. Comme dnscat2 définit différents types de paquets et formats d’en-tête, vérifiez le cadrage pertinent avant d’appliquer ce décalage à d’autres trafics.<sup>[[1]](#references)[[2]](#references)</sup>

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

Pour en savoir plus, consultez le [compte rendu de BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) et la [documentation du protocole dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Le dépôt [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) fournit un décodeur Python 3 qui extrait les flux d’un PCAP en filtrant les requêtes DNS pour un domaine donné.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Références

- [1] [Documentation du protocole dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Compte rendu d’analyse forensique d’un PCAP DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Décodeur DNScat](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
