# <span class="translation-source-anchor" id="pcap-inspection"></span>Εξέταση Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** και **PCAPNG** είναι διαφορετικές μορφές καταγραφής· **το PCAPNG είναι ένας ευέλικτος, επεκτάσιμος διάδοχος του PCAP**, αλλά η υποστήριξη διαφέρει ανάλογα με το εργαλείο. Αν ένα εργαλείο δεν μπορεί να διαβάσει αρχεία PCAPNG, μετατρέψτε τα σε PCAP με το Wireshark ή με κάποιο άλλο συμβατό εργαλείο.<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Διαδικτυακά εργαλεία για αρχεία pcap

- Αν η κεφαλίδα του αρχείου pcap σας είναι **κατεστραμμένη**, δοκιμάστε να τη **διορθώσετε** χρησιμοποιώντας: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Εξαγάγετε **πληροφορίες** και αναζητήστε **κακόβουλο λογισμικό** μέσα σε ένα αρχείο pcap στο [**PacketTotal**](https://packettotal.com).<sup>[[16]](#references)</sup>
- Αναζητήστε **κακόβουλη δραστηριότητα** χρησιμοποιώντας το [**www.virustotal.com**](https://www.virustotal.com) και το [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Πλήρης ανάλυση pcap από το πρόγραμμα περιήγησης στο** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>
- **Πλήρης ανάλυση pcap/PCAPNG από το πρόγραμμα περιήγησης με τοπική ανάλυση** στο [**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/).

## <span class="translation-source-anchor" id="extract-information"></span>Εξαγωγή πληροφοριών

Τα παρακάτω εργαλεία είναι χρήσιμα για την εξαγωγή στατιστικών στοιχείων, αρχείων κ.λπ.

### Wireshark

> [!TIP]
> **Αν πρόκειται να αναλύσετε ένα PCAP, πρέπει οπωσδήποτε να γνωρίζετε πώς να χρησιμοποιείτε το Wireshark**

Μπορείτε να βρείτε μερικά κόλπα για το Wireshark εδώ:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

Ανάλυση pcap από το πρόγραμμα περιήγησης.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Πλαίσιο εργασίας Xplico

Το [**Xplico**](https://github.com/xplico/xplico) είναι ένα εργαλείο ψηφιακής διερεύνησης δικτύων για συστήματα τύπου Unix, το οποίο αποκωδικοποιεί αρχεία PCAP και μπορεί να εξαγάγει email μέσω POP/IMAP/SMTP, περιεχόμενο HTTP, κλήσεις SIP VoIP, δεδομένα FTP και δεδομένα TFTP.<sup>[[6]](#references)</sup>

**Εγκατάσταση**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**Εκτέλεση**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

Συνδεθείτε στο _**127.0.0.1:9876**_ με τα διαπιστευτήρια _**xplico:xplico**_

Στη συνέχεια, δημιουργήστε μια **νέα υπόθεση**, δημιουργήστε μια **νέα συνεδρία** μέσα στην υπόθεση και **ανεβάστε το αρχείο pcap** .

### NetworkMiner

Όπως το Xplico, το [**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner) αναλύει την κίνηση PCAP για να εξαγάγει τεχνουργήματα, όπως αρχεία, εικόνες, email και κωδικούς πρόσβασης, και συγκεντρώνει πληροφορίες για τους κεντρικούς υπολογιστές· η δωρεάν έκδοσή του προορίζεται κυρίως για Windows.<sup>[[7]](#references)</sup>

### NetWitness Investigator

Μπορείτε να κατεβάσετε το [**NetWitness Investigator από εδώ**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **(Λειτουργεί στα Windows)**.\
Ο κατασκευαστής περιγράφει το δωρεάν λογισμικό ως διαδραστικό εργαλείο ανάλυσης συνεδριών δικτύου για την αρχική διερεύνηση κακόβουλης δραστηριότητας και επί του παρόντος παρέχει πρόσβαση μέσω φόρμας επικοινωνίας.<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

Οι τεκμηριωμένες λειτουργικές μονάδες του BruteShark μπορούν να αναλύσουν διαπιστευτήρια από HTTP, FTP, Telnet, IMAP και SMTP, να εξαγάγουν hashes ελέγχου ταυτότητας Kerberos, NTLM, CRAM-MD5 και HTTP-Digest για το Hashcat, να χαρτογραφήσουν κόμβους και χρήστες δικτύου, να εξαγάγουν ερωτήματα DNS, να ανασυνθέσουν συνεδρίες TCP/UDP και να ανακτήσουν αρχεία.<sup>[[9]](#references)</sup>

### Capinfos

Το `capinfos` του Wireshark εκτυπώνει από προεπιλογή μια εκτενή αναφορά για ένα αρχείο καταγραφής κίνησης.<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

Το `ngrep` αναζητά στα φορτία των πακέτων χρησιμοποιώντας κανονικές εκφράσεις και δέχεται φίλτρα BPF· το `-I` διαβάζει ένα αρχείο καταγραφής συμβατό με pcap.<sup>[[11]](#references)</sup> Το παράδειγμα συνδυάζει αυτές τις δυνατότητες για να αναζητήσει ένα αίτημα HTTP στην επιλεγμένη κίνηση.

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>Ανάκτηση αρχείων

Η χρήση συνήθων τεχνικών ανάκτησης μπορεί να είναι χρήσιμη για την εξαγωγή αρχείων και πληροφοριών από το pcap:


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>Καταγραφή διαπιστευτηρίων

Μπορείτε να χρησιμοποιήσετε το [PCredz](https://github.com/lgandx/PCredz) για να αναλύσετε διαπιστευτήρια από ένα αποθηκευμένο αρχείο PCAP ή μια ζωντανή διεπαφή.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>Έλεγχος για exploits/κακόβουλο λογισμικό

### Suricata

**Εγκατάσταση και ρύθμιση**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**Έλεγχος pcap**

Η επιλογή `-r` του Suricata αναπαράγει ένα PCAP σε λειτουργία εκτός σύνδεσης· σε αυτό το παράδειγμα, η `-k none` απενεργοποιεί τους ελέγχους αθροισμάτων ελέγχου, η `-v` αυξάνει την καταγραφή συμβάντων και η `-l` επιλέγει τον κατάλογο καταγραφής.<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

Για τη ρύθμιση της ζωντανής διεπαφής, τη διαμόρφωση inline IPS και τη σύνταξη υπογραφών, ανατρέξτε στην ενότητα [Εγκατάσταση και κανόνες του Suricata](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata). Η παραπάνω ροή εργασιών με offline PCAP παραμένει εδώ.

### YaraPcap

Το [**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) επεξεργάζεται ροές HTTP από αρχεία PCAP, αποσυμπιέζει προαιρετικά ροές gzip, ελέγχει τα εξαγόμενα αρχεία με το YARA, γράφει το `report.txt` και μπορεί να αποθηκεύσει τα αρχεία που ταιριάζουν σε έναν κατάλογο.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Ανάλυση κακόβουλου λογισμικού

Ελέγξτε αν μπορείτε να εντοπίσετε κάποιο αποτύπωμα γνωστού κακόβουλου λογισμικού:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

Για δομημένα αρχεία καταγραφής αντί για PCAP, χρησιμοποιήστε την [ανάλυση συνδέσεων Zeek και RITA](../network-log-analysis.md#connection-durations-counts-and-beacons) και την [ανάλυση αρχείων καταγραφής DNS](../network-log-analysis.md#dns-queries-record-types-and-domains).

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>Άλλα τεχνάσματα ανάλυσης pcap

Για μια καταγραφή που περιέχει **μη κρυπτογραφημένη εξαγωγή δεδομένων μέσω DNSCat**, ανατρέξτε στην ενότητα [Αποκωδικοποίηση ερωτημάτων DNSCat και ανάκτηση ροής](dnscat-exfiltration.md). Η ρύθμιση της σήραγγας DNSCat είναι ξεχωριστή εργασία.

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οδηγός χρήσης του Wireshark: Άνοιγμα αρχείων καταγραφής](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - διαδικτυακή υπηρεσία επιδιόρθωσης pcap / pcapng](https://f00l.de/hacking/pcapfix.php)
- [3] [Επισκόπηση του VirusTotal API v3](https://docs.virustotal.com/reference/overview)
- [4] [Υβριδική ανάλυση](https://www.hybrid-analysis.com/)
- [5] [Αναλυτής PCAP A-Packets](https://apackets.com/)
- [6] [Xplico - Πληροφορίες](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [Δωρεάν έκδοση του NetWitness Investigator](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [Αποθετήριο BruteShark](https://github.com/odedshimon/BruteShark)
- [10] [Εγχειρίδιο του Wireshark `capinfos`](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [Τεκμηρίωση του ngrep](https://ngrep.sourceforge.net/usage.html)
- [12] [Αποθετήριο PCredz](https://github.com/lgandx/PCredz)
- [13] [Επιλογές γραμμής εντολών του Suricata](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [Αποθετήριο YaraPcap](https://github.com/kevthehermit/YaraPcap)
- [15] [Τεκμηρίωση του Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [Ανακοίνωση API μεταφόρτωσης του PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
