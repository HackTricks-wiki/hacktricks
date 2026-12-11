# <span class="translation-source-anchor" id="pcap-inspection"></span>Εξέταση Pcap

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP** και **PCAPNG** είναι διαφορετικές μορφές καταγραφής· **το PCAPNG είναι ένας ευέλικτος, επεκτάσιμος διάδοχος του PCAP**, αλλά η υποστήριξη διαφέρει ανάλογα με το εργαλείο. Αν ένα εργαλείο δεν μπορεί να διαβάσει PCAPNG, μετατρέψτε το σε PCAP με το Wireshark ή κάποιο άλλο συμβατό εργαλείο.<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>Διαδικτυακά εργαλεία για αρχεία pcap

- Αν η κεφαλίδα του αρχείου pcap σας είναι **κατεστραμμένη**, δοκιμάστε να τη **διορθώσετε** χρησιμοποιώντας: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php).<sup>[[2]](#references)</sup>
- Εξαγάγετε **πληροφορίες** και αναζητήστε **κακόβουλο λογισμικό** μέσα σε ένα αρχείο pcap στο [**PacketTotal**](https://packettotal.com).<sup>[[19]](#references)</sup>
- Αναζητήστε **κακόβουλη δραστηριότητα** χρησιμοποιώντας το [**www.virustotal.com**](https://www.virustotal.com) και το [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com).<sup>[[3]](#references)[[4]](#references)</sup>
- **Πλήρης ανάλυση pcap από το πρόγραμμα περιήγησης στο** [**https://apackets.com/**](https://apackets.com/).<sup>[[5]](#references)</sup>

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

### YaraPcap

Το [**YaraPCAP**](https://github.com/kevthehermit/YaraPcap) επεξεργάζεται ροές HTTP από αρχεία PCAP, αποσυμπιέζει προαιρετικά ροές gzip, ελέγχει τα εξαγόμενα αρχεία με το YARA, γράφει το `report.txt` και μπορεί να αποθηκεύσει τα αρχεία που ταιριάζουν σε έναν κατάλογο.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>Ανάλυση κακόβουλου λογισμικού

Ελέγξτε αν μπορείτε να εντοπίσετε κάποιο αποτύπωμα γνωστού κακόβουλου λογισμικού:


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> Το [Zeek](https://docs.zeek.org/en/master/about.html) είναι ένας παθητικός αναλυτής κίνησης δικτύου ανοικτού κώδικα, ο οποίος χρησιμοποιείται ως Network Security Monitor (NSM) και για ευρύτερη ανάλυση κίνησης, συμπεριλαμβανομένης της μέτρησης επιδόσεων και της αντιμετώπισης προβλημάτων.<sup>[[15]](#references)</sup>

Το Zeek δημιουργεί δομημένα αρχεία καταγραφής αντί για αρχεία PCAP, επομένως χρησιμοποιήστε εργαλεία ανάλυσης αρχείων καταγραφής, όπως το `zeek-cut`, για να τα επιθεωρήσετε.<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>Πληροφορίες συνδέσεων

Τα παρακάτω παραδείγματα χρησιμοποιούν το `zeek-cut` για την επιλογή ονομασμένων πεδίων από αρχεία καταγραφής TSV και στη συνέχεια τυπικά εργαλεία Unix για την κατάταξη και την καταμέτρηση συνδέσεων· το RITA μπορεί επίσης να εισαγάγει αρχεία καταγραφής Zeek για ανάλυση συνδέσεων μεγάλης διάρκειας, beaconing και διοχέτευσης DNS.<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>Πληροφορίες DNS

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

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
- [15] [Τι είναι το Zeek;](https://docs.zeek.org/en/master/about/what.html)
- [16] [Εκμάθηση των αρχείων καταγραφής Zeek](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [Αποθετήριο RITA](https://github.com/activecm/rita)
- [18] [Τεκμηρίωση του Wireshark `editcap`](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [Ανακοίνωση για το API μεταφόρτωσης του PacketTotal](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
