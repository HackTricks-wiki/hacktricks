# <span class="translation-source-anchor" id="iptables-firewall-and-suricata-idsips"></span>Τείχος προστασίας iptables και IDS/IPS Suricata

{{#include ../../banners/hacktricks-training.md}}

Για φιλτράρισμα πακέτων Linux και επιθεώρηση ενσωματωμένη στη ροή, χρησιμοποιήστε τις παρακάτω ενότητες για iptables και Suricata. Για τη δυνατότητα πρόσβασης στον κεντρικό υπολογιστή, ξεκινήστε από την [διερεύνηση του τείχους προστασίας και της εξερχόμενης κίνησης](traffic-capture-and-firewall-egress.md#identify-firewall-layers)· για αποθηκευμένες καταγραφές, χρησιμοποιήστε την [επιθεώρηση PCAP Suricata εκτός σύνδεσης](../../generic-methodologies-and-resources/basic-forensic-methodology/pcap-inspection/README.md#suricata).

## Iptables

### <span class="translation-source-anchor" id="chains"></span>Αλυσίδες

Στο iptables, κάθε αλυσίδα είναι μια διαδοχική λίστα κανόνων αντιστοίχισης πακέτων. Ο προεπιλεγμένος πίνακας `filter` έχει τις ενσωματωμένες αλυσίδες `INPUT`, `FORWARD` και `OUTPUT`· ενδέχεται να είναι διαθέσιμοι και άλλοι πίνακες, όπως ο `nat`, ανάλογα με τη διαμόρφωση του πυρήνα και τις φορτωμένες μονάδες.<sup>[[1]](#references)</sup>

- **Αλυσίδα εισόδου**: Χρησιμοποιείται για τη διαχείριση της συμπεριφοράς των εισερχόμενων συνδέσεων.
- **Αλυσίδα προώθησης**: Χρησιμοποιείται για τον χειρισμό εισερχόμενων συνδέσεων που δεν προορίζονται για το τοπικό σύστημα. Αυτό είναι σύνηθες για συσκευές που λειτουργούν ως δρομολογητές, όπου τα δεδομένα που λαμβάνονται προορίζονται για προώθηση σε άλλον προορισμό. Αυτή η αλυσίδα είναι σχετική κυρίως όταν το σύστημα συμμετέχει σε δρομολόγηση, NAT ή παρόμοιες δραστηριότητες.
- **Αλυσίδα εξόδου**: Είναι αφιερωμένη στη ρύθμιση των εξερχόμενων συνδέσεων.

Αυτές οι αλυσίδες διασφαλίζουν την ομαλή επεξεργασία της κίνησης δικτύου, επιτρέποντας τον καθορισμό λεπτομερών κανόνων που διέπουν τη ροή δεδομένων προς και από ένα σύστημα, καθώς και εντός αυτού.

Τα παραδείγματα αντιστοίχισης συμβολοσειρών χρησιμοποιούν την τυπική αντιστοίχιση `string`· η αντιστοίχιση κάνει διάκριση πεζών-κεφαλαίων, εκτός αν δοθεί το `--icase`, ενώ το `--algo` επιλέγει τη στρατηγική αναζήτησης BM ή KMP.<sup>[[2]](#references)</sup>

```bash
# Delete all rules
iptables -F

# List all rules
iptables -L
iptables -S

# Block IP addresses & ports
iptables -I INPUT -s ip1,ip2,ip3 -j DROP
iptables -I INPUT -p tcp --dport 443 -j DROP
iptables -I INPUT -s ip1,ip2 -p tcp --dport 443 -j DROP

# String based drop
## Strings are case sensitive (pretty easy to bypass if you want to check an SQLi for example)
iptables -I INPUT -p tcp --dport <port_listening> -m string --algo bm --string '<payload>' -j DROP
iptables -I OUTPUT -p tcp --sport <port_listening> -m string --algo bm --string 'CTF{' -j DROP
## You can also check for the hex, base64 and double base64 of the expected CTF flag chars

# Drop every input port except some
iptables -P INPUT DROP # Default to drop
iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
iptables -I INPUT -p tcp --dport 443 -j ACCEPT


# Persist Iptables
## Debian/Ubuntu:
apt-get install iptables-persistent
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6
iptables-restore < /etc/iptables/rules.v4
##RHEL/CentOS:
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
iptables-restore < /etc/sysconfig/iptables
```

### <span class="translation-source-anchor" id="loopback-connection-state-and-default-policies"></span>Loopback, κατάσταση σύνδεσης και προεπιλεγμένες πολιτικές

```bash
#Delete curent rules and chains
iptables --flush
iptables --delete-chain

#allow loopback
iptables -A INPUT -i lo -j ACCEPT
iptables -A OUTPUT -o lo -j ACCEPT

#drop ICMP
iptables -A INPUT -p icmp -m icmp --icmp-type any -j DROP
iptables -A OUTPUT -p icmp -j DROP

#allow established connections
iptables -A INPUT -m state --state RELATED,ESTABLISHED -j ACCEPT

#allow ssh, http, https, dns
iptables -A INPUT -s 10.10.10.10/24 -p tcp -m tcp --dport 22 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 80 -j ACCEPT
iptables -A INPUT -p tcp -m state --state NEW -m tcp --dport 443 -j ACCEPT
iptables -A INPUT -p udp -m udp --sport 53 -j ACCEPT
iptables -A INPUT -p tcp -m tcp --sport 53 -j ACCEPT
iptables -A OUTPUT -p udp -m udp --dport 53 -j ACCEPT
iptables -A OUTPUT -p tcp -m tcp --dport 53 -j ACCEPT

#default policies
iptables -P INPUT DROP
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
```

## Suricata

### <span class="translation-source-anchor" id="install--config"></span>Εγκατάσταση και διαμόρφωση

Οι εντολές πακέτων παρακάτω εξαρτώνται από τη διανομή και την έκδοσή της· ο επίσημος οδηγός εγκατάστασης περιγράφει το PPA του Ubuntu, τα backports του Debian, τα πακέτα RPM και τη διαχείριση της υπηρεσίας systemd.<sup>[[3]](#references)</sup>

```bash
# Package installation details vary by distribution and release; see References.
# Ubuntu
add-apt-repository ppa:oisf/suricata-stable
apt-get update
apt-get install suricata

# Debian
echo "deb http://http.debian.net/debian buster-backports main" > \
    /etc/apt/sources.list.d/backports.list
apt-get update
apt-get install suricata -t buster-backports

# CentOS
yum install epel-release
yum install suricata

# Get rules
suricata-update update-sources
suricata-update list-sources #List sources of the rules
suricata-update enable-source et/open #Add et/open rulesets
suricata-update
## To use the dowloaded rules update the following line in /etc/suricata/suricata.yaml
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# Run
## Add rules in /etc/suricata/rules/suricata.rules
systemctl start suricata
suricata -c /etc/suricata/suricata.yaml -i eth0


# Reload rules
suricatasc -c ruleset-reload-nonblocking

# Validate suricata config
suricata -T -c /etc/suricata/suricata.yaml -v

# Configure Suricata as an IPS
## Config drop to generate alerts
## Search for the following lines in /etc/suricata/suricata.yaml and remove comments:
- drop:
    alerts: yes
    flows: all

## Forward all packages to the queue where suricata can act as IPS
iptables -I INPUT -j NFQUEUE
iptables -I OUTPUT -j NFQUEUE

## Start suricata in IPS mode
suricata -c /etc/suricata/suricata.yaml  -q 0
### or modify the service config file as:
systemctl edit suricata.service

[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid -q 0 -vvv
Type=simple

systemctl daemon-reload
```

Η ακολουθία `suricata-update` ακολουθεί την τεκμηριωμένη ροή εργασιών του Suricata για τη λήψη, την καταχώριση, την ενεργοποίηση, και τη φόρτωση πηγών κανόνων.<sup>[[4]](#references)</sup> Η εντολή `suricatasc` παραπάνω είναι μια τεκμηριωμένη μέθοδος μη αποκλειστικού επαναφορτώματος κανόνων μέσω υποδοχής Unix.<sup>[[8]](#references)</sup> Οι κανόνες NFQUEUE στέλνουν την τοπική εισερχόμενη/εξερχόμενη κίνηση στο Suricata, ενώ το `-q 0` επιλέγει την ουρά 0 για ενσωματωμένη επεξεργασία.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>Ορισμός κανόνων

Ένας κανόνας/υπογραφή Suricata αποτελείται από τρία μέρη.<sup>[[5]](#references)</sup>

- Η **ενέργεια** καθορίζει τι συμβαίνει όταν υπάρχει αντιστοιχία με την υπογραφή.
- Η **κεφαλίδα** επιλέγει το πρωτόκολλο, τις διευθύνσεις IP, τις θύρες και την κατεύθυνση.
- Οι **επιλογές κανόνα** ορίζουν τις λεπτομέρειες που αφορούν τη συνθήκη αντιστοίχισης.

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**Έγκυρες ενέργειες είναι**

- alert - δημιουργία ειδοποίησης
- pass - διακοπή περαιτέρω ελέγχου του πακέτου
- **drop** - απόρριψη του πακέτου και δημιουργία ειδοποίησης
- **reject** - αποστολή σφάλματος RST/ICMP unreachable στον αποστολέα του πακέτου που αντιστοιχεί.
- rejectsrc - όπως ακριβώς το _reject_
- rejectdst - αποστολή πακέτου σφάλματος RST/ICMP στον παραλήπτη του πακέτου που αντιστοιχεί.
- rejectboth - αποστολή πακέτων σφάλματος RST/ICMP και στις δύο πλευρές της επικοινωνίας.

#### <span class="translation-source-anchor" id="protocols"></span>**Πρωτόκολλα**

- tcp (για κίνηση tcp)
- udp
- icmp
- ip (το ip σημαίνει «όλα» ή «οποιοδήποτε»)
- _πρωτόκολλα layer7_: http, ftp, tls, smb, dns, ssh και άλλα.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>Διευθύνσεις προέλευσης και προορισμού

Το Suricata υποστηρίζει εύρη διευθύνσεων IP, άρνηση και ομαδοποιημένες λίστες διευθύνσεων.<sup>[[5]](#references)</sup>

| Παράδειγμα                       | Σημασία                                  |
| ----------------------------- | ---------------------------------------- |
| ! 1.1.1.1                     | Κάθε διεύθυνση IP εκτός από την 1.1.1.1             |
| !\[1.1.1.1, 1.1.1.2]          | Κάθε διεύθυνση IP εκτός από τις 1.1.1.1 και 1.1.1.2 |
| $HOME_NET                     | Η ρύθμιση του HOME_NET στο yaml         |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NET και όχι HOME_NET            |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.0/24 εκτός από 10.0.0.5          |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>Θύρες προέλευσης και προορισμού

Το Suricata υποστηρίζει εύρη θυρών, άρνηση και λίστες θυρών.<sup>[[5]](#references)</sup>

| Παράδειγμα         | Σημασία                                |
| --------------- | -------------------------------------- |
| οποιοδήποτε             | οποιαδήποτε διεύθυνση                            |
| \[80, 81, 82]   | θύρες 80, 81 και 82                     |
| \[80: 82]       | Εύρος από 80 έως 82                  |
| \[1024: ]       | Από 1024 έως τον υψηλότερο αριθμό θύρας |
| !80             | Όλες οι θύρες εκτός από την 80                      |
| \[80:100,!99]   | Εύρος από 80 έως 100, εκτός από την 99 |
| \[1:80,!\[2,4]] | Εύρος από 1 έως 80, εκτός από τις θύρες 2 και 4  |

#### <span class="translation-source-anchor" id="direction"></span>Κατεύθυνση

Οι κανόνες του Suricata μπορούν να καθορίζουν την κατεύθυνση της επικοινωνίας που αξιολογείται.<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>Λέξεις-κλειδιά

Τα παρακάτω παραδείγματα χρησιμοποιούν τις λέξεις-κλειδιά κανόνων του Suricata, συμπεριλαμβανομένων των επιλογών μεταδεδομένων, IP, ICMP, payload και επιπέδου εφαρμογής· η επίσημη τεκμηρίωση κανόνων καταγράφει αυτές τις οικογένειες και τη σύνταξή τους.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
# Meta Keywords
msg: "description"; #Set a description to the rule
sid:123 #Set a unique ID to the rule
rev:1 #Rule revision number
config classification: not-suspicious,Not Suspicious Traffic,3 #Classify
reference: url, www.info.com #Reference
priority:1; #Set a priority
metadata: key value, key value; #Extra metadata

# Filter by geolocation
geoip: src,RU;

# ICMP type & Code
itype:<10;
icode:0

# Filter by string
content: "something"
content: |61 61 61| #Hex: AAA
content: "http|3A|//" #Mix string and hex
content: "abc"; nocase; #Case insensitive
reject tcp any any -> any any (msg: "php-rce"; content: "eval"; nocase; metadata: tag php-rce; sid:101; rev: 1;)

# Replaces string
## Content and replace string must have the same length
## The replace modifier is IPS-only and operates on individual packets
content:"abc"; replace: "def"
alert tcp any any -> any any (msg: "flag replace"; content: "CTF{a6st"; replace: "CTF{u798"; nocase; sid:100; rev: 1;)
## The replace works in both input and output packets
## But it only modifies the first match

# Filter by regex
pcre:"/<regex>/opts"
pcre:"/NICK .*USA.*[0-9]{3,}/i"
drop tcp any any -> any any (msg:"regex"; pcre:"/CTF\{[\w]{3}/i"; sid:10001;)

# Other examples
## Drop by port
drop tcp any any -> any 8000 (msg:"8000 port"; sid:1000;)
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [iptables(8) — σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. Εγκατάσταση — τεκμηρίωση Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Διαχείριση κανόνων με το Suricata-Update — τεκμηρίωση Suricata 8.0.1](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. Μορφή κανόνων — τεκμηρίωση Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. Λέξεις-κλειδιά φορτίου — Τεκμηρίωση Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Ρύθμιση IPS/inline για Linux — Τεκμηρίωση Suricata 7.0.15](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. Επαναφορτώσεις κανόνων — Τεκμηρίωση Suricata 7.0.14](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Κανόνες Suricata — Τεκμηρίωση Suricata 8.0.3](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../banners/hacktricks-training.md}}
