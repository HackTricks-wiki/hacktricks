# <span class="translation-source-anchor" id="dnscat-pcap-analysis"></span>Ανάλυση PCAP του DNSCat

{{#include ../../../banners/hacktricks-training.md}}

Αν έχετε ένα PCAP με δεδομένα που **εξήχθησαν μέσω DNSCat** (χωρίς κρυπτογράφηση), ίσως μπορέσετε να ανακτήσετε το περιεχόμενο που εξήχθη.

Για τη διαφορετική εργασία της ρύθμισης μιας σήραγγας εντολών και ελέγχου DNSCat2, δείτε την ενότητα [Σήραγγα DNS με DNSCat2](../../../generic-hacking/tunneling-and-port-forwarding.md#dnscat2). Η παρακάτω αποκωδικοποίηση αφορά καταγεγραμμένη, μη κρυπτογραφημένη κίνηση.

## <span class="translation-source-anchor" id="decode-unencrypted-client-queries"></span>Αποκωδικοποίηση μη κρυπτογραφημένων ερωτημάτων πελάτη

Το [άρθρο του BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap) ανέκτησε ένα PNG αποκωδικοποιώντας τις ετικέτες ερωτημάτων, παραλείποντας τα μεταδεδομένα πρωτοκόλλου και αφαιρώντας τις επαναμεταδόσεις. Η σύγκριση γειτονικών ωφέλιμων φορτίων ήταν μια συντόμευση ειδική για τη συγκεκριμένη καταγραφή, όχι μια γενική επανασυναρμολόγηση ροής.<sup>[[2]](#references)</sup>

Για ένα **μη κρυπτογραφημένο πακέτο `MSG` (`message_type = 0x01`)**, τα πρώτα 9 αποκωδικοποιημένα byte είναι τα `packet_id` (2), `message_type` (1), `session_id` (2), `seq` (2) και `ack` (2), με όλα τα πεδία πολλών byte σε σειρά byte δικτύου. Μόνο τα byte μετά από αυτήν την κεφαλίδα αποτελούν δεδομένα ροής. Μην εφαρμόζετε αυτήν τη διάταξη στα `SYN`, `FIN` ή σε κρυπτογραφημένα σώματα.<sup>[[1]](#references)[[4]](#references)</sup>

Αρχικά απομονώστε την κίνηση ενός πελάτη χρησιμοποιώντας τη [διαδικασία φιλτραρίσματος του Wireshark](wireshark-tricks.md#filters) και, στη συνέχεια, ορίστε παρακάτω τη διαδρομή της καταγραφής και τον τομέα της σήραγγας. Το παράδειγμα Python 3 εξάγει ένα **ευρετήριο τμημάτων** με πεδία χωρισμένα με στηλοθέτες, διατηρώντας τα δυαδικά ωφέλιμα φορτία ως δεκαεξαδικά και επιλέγοντας ερωτήματα με το `DNS.qr == 0`, αντί να συμπεραίνει την κατεύθυνση από την απουσία εγγραφών απάντησης.<sup>[[1]](#references)[[5]](#references)</sup>

<details>
<summary>Python 3: επιθεώρηση μη κρυπτογραφημένων τμημάτων MSG χωρίς απόρριψη επαναμεταδόσεων</summary>

```python
from scapy.all import DNS, DNSQR, PcapReader
import struct

suffix = b".jz-n-bs.local"  # Lowercase domain, leading dot, no trailing dot
print("frame\tsession\tseq\tack\tpayload_hex")
with PcapReader("ch21.pcap") as packets:
    for frame, p in enumerate(packets, 1):
        if DNS not in p or p[DNS].qr != 0 or DNSQR not in p:
            continue
        name = p[DNSQR].qname.rstrip(b".").lower()
        if not name.endswith(suffix):
            continue
        encoded = name[:-len(suffix)].replace(b".", b"")
        try:
            data = bytes.fromhex(encoded.decode("ascii"))
        except (UnicodeError, ValueError):
            continue
        if len(data) < 9 or data[2] != 0x01:
            continue
        packet_id, kind, session, seq, ack = struct.unpack(">HBHHH", data[:9])
        print(f"{frame}\t{session:04x}\t{seq}\t{ack}\t{data[9:].hex()}")
```

</details>

Αυτό το παράδειγμα προϋποθέτει πλήρη μηνύματα DNS και τη μορφή ερωτήματος `<encoded-data>.<domain>`. Τα ερωτήματα άμεσης λειτουργίας μπορούν αντί γι’ αυτό να χρησιμοποιήσουν το `dnscat.<encoded-data>`. Η εξαγωγή μόνο ερωτημάτων δεν ανακτά δεδομένα από διακομιστή προς πελάτη μέσω απαντήσεων DNS, καθώς η πλαισίωσή τους εξαρτάται από τον τύπο της εγγραφής.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="reassemble-before-carving"></span>Επανασυναρμολόγηση πριν από την ανάκτηση αρχείων

Πανομοιότυπα ωφέλιμα φορτία μπορούν να είναι έγκυρα σε διαφορετικές μετατοπίσεις ροής, επομένως η αποδιπλοποίηση μόνο βάσει περιεχομένου μπορεί να αλλοιώσει ένα ανακτημένο αρχείο.<sup>[[6]](#references)</sup> Αντί γι’ αυτό, χρησιμοποιήστε τα πεδία συνεδρίας και ακολουθίας του πρωτοκόλλου:<sup>[[1]](#references)[[8]](#references)</sup>

- Διατηρείτε ξεχωριστά κάθε τελικό σημείο/τομέα, διάρκεια ζωής συνεδρίας και κατεύθυνση. Χρησιμοποιήστε την ανταλλαγή `SYN` για να προσδιορίσετε τους αρχικούς αριθμούς ακολουθίας και τις επιλογές συνεδρίας.
- Τοποθετήστε τα byte του ωφέλιμου φορτίου στις μετατοπίσεις ακολουθίας τους. Αυξήστε την αναμενόμενη ακολουθία κατά το μήκος του ωφέλιμου φορτίου, modulo 65536. Λάβετε υπόψη την υπερχείλιση αντί να ταξινομείτε αριθμητικά όλες τις τιμές των 16 bit και σημειώστε τα εύρη που λείπουν αντί να συνενώνετε δεδομένα διασχίζοντας κενά.
- Συγκρίνετε επικαλυπτόμενα εύρη byte για να εντοπίσετε επαναμεταδόσεις. Διατηρήστε το ίδιο περιεχόμενο σε διαφορετικές μετατοπίσεις. Το τυχαιοποιημένο `packet_id` χρησιμοποιείται για την αποφυγή της προσωρινής αποθήκευσης DNS, όχι για τη διάταξη της ροής ή την αποδιπλοποίηση.
- Χρησιμοποιήστε το `ack` της αντίθετης κατεύθυνσης για να ελέγξετε ποια byte επιβεβαιώθηκαν. Διατηρήστε τα κενά της καταγραφής διακριτά από τα byte που επιβεβαιώθηκε ότι παραδόθηκαν.

Όταν το `SYN` του πελάτη έχει `OPT_COMMAND` (`0x20`), τα επανασυναρμολογημένα δεδομένα ροής περιέχουν πακέτα εντολών: ένα μήκος 4 byte σε big-endian (χωρίς το πεδίο μήκους), ένα `packed_id` 2 byte, ένα `command_id` 2 byte και, στη συνέχεια, πεδία ειδικά για την εντολή. Μία εντολή μπορεί να εκτείνεται σε αρκετά πακέτα `MSG`. Μια απάντηση `COMMAND_DOWNLOAD` (`0x0003`) περιέχει τα byte του αρχείου μετά από αυτήν την κεφαλίδα εντολής, επομένως αναλύστε το μήκος της εντολής μετά την επανασυναρμολόγηση της ροής αντί να αφαιρείτε άλλη μία σταθερή κεφαλίδα από κάθε πακέτο DNS.<sup>[[7]](#references)</sup>

Για ακατέργαστες ροές κονσόλας ή άλλα ενσωματωμένα τεχνουργήματα, εφαρμόστε [ανάκτηση αρχείων](../partitions-file-systems-carving/file-data-carving-recovery-tools.md) μόνο αφού ανακατασκευάσετε τη ροή. Το δείγμα του BSidesSF περιείχε υπογραφή PNG μετά από πρόσθετα μεταδεδομένα εφαρμογής, όχι αμέσως μετά από κάθε κεφαλίδα DNSCat.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="text-oriented-decoder"></span>Αποκωδικοποιητής προσανατολισμένος σε κείμενο

Το αποθετήριο [DNScat-Decoder](https://github.com/josemlwdf/DNScat-Decoder) παρέχει ένα βοηθητικό εργαλείο Python 3 που εξάγει αναγνώσιμο κείμενο από ονόματα ερωτημάτων DNS για έναν καθορισμένο τομέα. Παραλείπει τμήματα που αποτυγχάνουν στην αποκωδικοποίηση UTF-8, φιλτράρει τους μη εκτυπώσιμους χαρακτήρες και αφαιρεί τα διπλότυπα με βάση το περιεχόμενο του κειμένου, επομένως **δεν είναι αποκωδικοποιητής ροής χωρίς απώλειες για δυαδικά αρχεία ή με επίγνωση της ακολουθίας**.<sup>[[3]](#references)</sup>

```bash
python3 dnscat_decoder.py sample.pcap bad_domain
```



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [τεκμηρίωση πρωτοκόλλου του dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/protocol.md)
- [2] [Άρθρο ψηφιακής εγκληματολογίας PCAP του DNSCat2 – CTF BSidesSF 2017](https://github.com/jrmdev/ctf-writeups/tree/master/bsidessf-2017/dnscap)
- [3] [Αποκωδικοποιητής DNScat](https://github.com/josemlwdf/DNScat-Decoder)
- [4] [Αναλυτής και σειριοποιητής πακέτων dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/packet.rb)
- [5] [Αναφορά επιπέδου DNS του Scapy](https://scapy.readthedocs.io/en/latest/api/scapy.layers.dns.html)
- [6] [BSidesSF CTF – Οδηγός DNSCap](https://blog.xpnsec.com/bsidessf-dnscap/)
- [7] [Πρωτόκολλο εντολών dnscat2](https://github.com/iagox86/dnscat2/blob/master/doc/command_protocol.md)
- [8] [Διαχείριση συνεδριών και αναδίπλωση ακολουθίας στο dnscat2](https://github.com/iagox86/dnscat2/blob/master/server/controller/session.rb)
{{#include ../../../banners/hacktricks-training.md}}
