# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Ανάλυση PCAP του DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Αν έχετε ένα PCAP με δεδομένα που **εξήχθησαν μέσω DNSCat** (χωρίς κρυπτογράφηση), ίσως μπορέσετε να ανακτήσετε το περιεχόμενο που εξήχθη.

Για τη διαφορετική εργασία της ρύθμισης μιας σήραγγας εντολών και ελέγχου DNSCat2, δείτε την ενότητα [Σήραγγα DNS με DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Η παρακάτω αποκωδικοποίηση αφορά καταγεγραμμένη, μη κρυπτογραφημένη κίνηση.

Για την καταγραφή του BSidesSF 2017 που αναφέρεται παρακάτω, το άρθρο συμπέρανε ότι κάθε αποκωδικοποιημένο ερώτημα ξεκινούσε με 9 byte δεδομένων ειδικών για το dnscat, πριν από το μεταφερόμενο περιεχόμενο. Επειδή το dnscat2 ορίζει διαφορετικούς τύπους πακέτων και διατάξεις κεφαλίδων, επαληθεύστε την κατάλληλη πλαισίωση προτού εφαρμόσετε αυτήν τη μετατόπιση σε άλλη κίνηση.<sup>[[1]](#references)[[2]](#references)</sup>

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

Για περισσότερες πληροφορίες, δείτε το [άρθρο του BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) και την [τεκμηρίωση πρωτοκόλλου του dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md).

Το αποθετήριο [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) παρέχει έναν αποκωδικοποιητή Python 3 που εξάγει ροές από ένα PCAP, φιλτράροντας ερωτήματα DNS για έναν καθορισμένο τομέα.<sup>[[3]](#references)</sup>

```
python3 dnscat_decoder.py sample.pcap bad_domain
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [τεκμηρίωση πρωτοκόλλου του dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Άρθρο ψηφιακής εγκληματολογίας PCAP του DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Αποκωδικοποιητής DNScat](https://github.com/josemlwdf/DNScat-Decoder)

{{#include ../../../banners/hacktricks-training.md}}
