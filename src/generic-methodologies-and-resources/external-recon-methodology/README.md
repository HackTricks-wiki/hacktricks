# <span class="translation-source-anchor" id="external-recon-methodology"></span>Μεθοδολογία εξωτερικής αναγνώρισης

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="assets-discoveries"></span>Εντοπισμός περιουσιακών στοιχείων

Για μια κατηγοριοποιημένη λίστα πρόσθετων έργων OSINT και ανακάλυψης ιστού, δείτε την ενότητα [Εργαλεία και πόροι τρίτων](../third-party-tools-and-resources.md#osint).

> Σας είπαν λοιπόν ότι όλα όσα ανήκουν σε κάποια εταιρεία εμπίπτουν στο πεδίο εφαρμογής και θέλετε να διαπιστώσετε τι πραγματικά κατέχει αυτή η εταιρεία.

Στόχος αυτής της φάσης είναι να βρούμε όλες τις **εταιρείες που ανήκουν στην κύρια εταιρεία** και, στη συνέχεια, όλα τα **περιουσιακά στοιχεία** αυτών των εταιρειών. Για να το κάνουμε αυτό, θα:<sup>[[1]](#references)</sup>

1. Βρούμε τις εξαγορές της κύριας εταιρείας, ώστε να εντοπίσουμε τις εταιρείες που εμπίπτουν στο πεδίο εφαρμογής.
2. Βρούμε το ASN (αν υπάρχει) κάθε εταιρείας, ώστε να εντοπίσουμε τις περιοχές διευθύνσεων IP που ανήκουν σε κάθε εταιρεία.
3. Χρησιμοποιήσουμε αντίστροφες αναζητήσεις WHOIS για να βρούμε άλλες σχετικές καταχωρίσεις (ονόματα οργανισμών, τομείς...) που σχετίζονται με την πρώτη (αυτό μπορεί να γίνει αναδρομικά).
4. Χρησιμοποιήσουμε άλλες τεχνικές, όπως τα φίλτρα `org` και `ssl` του Shodan, για να αναζητήσουμε άλλα περιουσιακά στοιχεία (το τέχνασμα με το `ssl` μπορεί να εφαρμοστεί αναδρομικά).

Για τη σταδιακή μετάβαση από τα επιλυμένα υποτομέα στην ανίχνευση HTTP και την ανακάλυψη θυρών, δείτε τη [Μεθοδολογία δοκιμών διείσδυσης](../pentesting-methodology.md#11-modern-recon-pipeline).

### <span class="translation-source-anchor" id="acquisitions"></span>**Εξαγορές**

Πρώτα απ' όλα, πρέπει να μάθουμε ποιες **άλλες εταιρείες ανήκουν στην κύρια εταιρεία**.\
Μια επιλογή είναι να επισκεφτείτε την [https://www.crunchbase.com/](https://www.crunchbase.com), **αναζητήστε** την **κύρια εταιρεία** και **κάντε κλικ** στις «**εξαγορές**». Εκεί θα δείτε άλλες εταιρείες που εξαγοράστηκαν από την κύρια εταιρεία.\
Μια άλλη επιλογή είναι να επισκεφτείτε τη σελίδα της **Wikipedia** για την κύρια εταιρεία και να αναζητήσετε τις **εξαγορές**.\
Για εισηγμένες εταιρείες, ελέγξτε τις **καταχωρίσεις SEC/EDGAR**, τις σελίδες **σχέσεων με επενδυτές** ή τα τοπικά εταιρικά μητρώα (π.χ. το **Companies House** στο Ηνωμένο Βασίλειο).\
Για παγκόσμιες εταιρικές δομές και θυγατρικές, δοκιμάστε το **OpenCorporates** ([https://opencorporates.com/](https://opencorporates.com/)) και τη βάση δεδομένων **GLEIF LEI** ([https://www.gleif.org/](https://www.gleif.org/)).

> Ωραία, σε αυτό το σημείο θα πρέπει να γνωρίζετε όλες τις εταιρείες που εμπίπτουν στο πεδίο εφαρμογής. Ας δούμε πώς θα βρούμε τα περιουσιακά τους στοιχεία.

### <span class="translation-source-anchor" id="asns"></span>**ASN**

Ένας αριθμός αυτόνομου συστήματος (**ASN**) είναι ένας **μοναδικός αριθμός** που εκχωρείται σε ένα **αυτόνομο σύστημα** (AS) από την **Αρχή Εκχώρησης Αριθμών Διαδικτύου (IANA)**.\
Ένα **AS** αποτελείται από **μπλοκ** **διευθύνσεων IP** με σαφώς καθορισμένη πολιτική πρόσβασης σε εξωτερικά δίκτυα. Διαχειρίζεται από έναν οργανισμό, αλλά μπορεί να αποτελείται από πολλούς φορείς εκμετάλλευσης.

Είναι σημαντικό να διαπιστώσετε αν **έχει εκχωρηθεί ASN στην εταιρεία** , ώστε να βρείτε τις **περιοχές διευθύνσεων IP** της. Θα ήταν χρήσιμο να πραγματοποιήσετε έναν **έλεγχο ευπαθειών** σε όλους τους **κεντρικούς υπολογιστές** που εμπίπτουν στο **πεδίο εφαρμογής** και να **αναζητήσετε τομείς** μέσα σε αυτές τις διευθύνσεις IP.\
Μπορείτε να κάνετε αναζήτηση με βάση το όνομα της εταιρείας, την IP ή τον τομέα στο [https://bgp.he.net/](https://bgp.he.net) ή στο [https://ipinfo.io/](https://ipinfo.io/).\
**Ανάλογα με την περιοχή στην οποία βρίσκεται η εταιρεία, αυτοί οι σύνδεσμοι μπορεί να είναι χρήσιμοι για τη συλλογή περισσότερων δεδομένων:** [**AFRINIC**](https://www.afrinic.net) **(Αφρική),** [**ARIN**](https://www.arin.net/about/welcome/region/)**(Βόρεια Αμερική),** [**APNIC**](https://www.apnic.net) **(Ασία),** [**LACNIC**](https://www.lacnic.net) **(Λατινική Αμερική),** [**RIPE NCC**](https://www.ripe.net) **(Ευρώπη). Σε κάθε περίπτωση, πιθανότατα όλες οι** χρήσιμες πληροφορίες **(περιοχές IP και Whois)** εμφανίζονται ήδη στον πρώτο σύνδεσμο.

```bash
#You can try "automate" this with amass, but it's not very recommended
amass intel -org tesla
amass intel -asn 8911,50313,394161
```

Επίσης, η απαρίθμηση **του** [**BBOT**](https://github.com/blacklanternsecurity/bbot)
  συγκεντρώνει και συνοψίζει αυτόματα τα ASN στο τέλος της σάρωσης.

```bash
bbot -t tesla.com -f subdomain-enum
...
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.244.131.0/24      | 5            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS16509  | 54.148.0.0/15       | 4            | AMAZON-02      | Amazon.com, Inc.           | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS394161 | 8.45.124.0/24       | 3            | TESLA          | Tesla Motors, Inc.         | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.32.0.0/12         | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+
[INFO] bbot.modules.asn: | AS3356   | 8.0.0.0/9           | 1            | LEVEL3         | Level 3 Parent, LLC        | US        |
[INFO] bbot.modules.asn: +----------+---------------------+--------------+----------------+----------------------------+-----------+

```

Μπορείτε επίσης να βρείτε τα εύρη IP ενός οργανισμού μέσω του [ASNLookup](https://asnlookup.com/), το οποίο διαθέτει περιορισμένο δωρεάν επίπεδο χρήσης API.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities"></span>**Αναζήτηση ευπαθειών**

Σε αυτό το σημείο γνωρίζουμε **όλα τα περιουσιακά στοιχεία εντός του πεδίου εφαρμογής**, οπότε, αν έχετε την άδεια, μπορείτε να εκτελέσετε κάποιο **εργαλείο σάρωσης ευπαθειών** (Nessus, OpenVAS, [**Nuclei**](https://github.com/projectdiscovery/nuclei)) σε όλους τους κεντρικούς υπολογιστές.\
Επίσης, μπορείτε να εκτελέσετε ορισμένες [**σαρώσεις θυρών**](../pentesting-network/index.html#discovering-hosts-from-the-outside) **ή να χρησιμοποιήσετε υπηρεσίες όπως** το Shodan, το Censys, ή το ZoomEye **για να εντοπίσετε** ανοιχτές θύρες **και, ανάλογα με τα ευρήματά σας, θα πρέπει** να ανατρέξετε σε αυτό το βιβλίο για το πώς να ελέγξετε διεισδυτικά διάφορες υπηρεσίες που ενδέχεται να εκτελούνται.\
**Επίσης, αξίζει να αναφέρουμε ότι μπορείτε να προετοιμάσετε λίστες με** προεπιλεγμένα ονόματα χρήστη **και** κωδικούς πρόσβασης **και να δοκιμάσετε να κάνετε** επιθέσεις ωμής βίας στις υπηρεσίες με το [https://github.com/x90skysn3k/brutespray](https://github.com/x90skysn3k/brutespray).

## <span class="translation-source-anchor" id="domains"></span>Τομείς

> Γνωρίζουμε όλες τις εταιρείες που βρίσκονται εντός του πεδίου εφαρμογής και τα περιουσιακά τους στοιχεία· τώρα είναι ώρα να εντοπίσουμε τους τομείς που βρίσκονται εντός του πεδίου εφαρμογής.

_Σημειώστε ότι οι τεχνικές που προτείνονται παρακάτω μπορούν επίσης να εντοπίσουν υποτομείς, και δεν πρέπει να υποτιμάτε τη σημασία αυτών των πληροφοριών._

Αρχικά, θα πρέπει να αναζητήσετε τον **κύριο τομέα** κάθε εταιρείας. Για παράδειγμα, για την _Tesla Inc._ θα είναι το _tesla.com_.

### <span class="translation-source-anchor" id="reverse-dns"></span>**Αντίστροφο DNS**

Αφού βρείτε τις περιοχές IP των τομέων, μπορείτε να εκτελέσετε **αντίστροφες αναζητήσεις DNS** σε αυτές τις IP για να βρείτε περισσότερους τομείς εντός του πεδίου εμβέλειας. Χρησιμοποιήστε έναν διακομιστή DNS του στόχου ή έναν γνωστό διακομιστή DNS (1.1.1.1, 8.8.8.8).

```bash
dnsrecon -r <DNS Range> -n <IP_DNS>   #DNS reverse of all of the addresses
dnsrecon -d facebook.com -r 157.240.221.35/24 #Using facebooks dns
dnsrecon -r 157.240.221.35/24 -n 1.1.1.1 #Using cloudflares dns
dnsrecon -r 157.240.221.35/24 -n 8.8.8.8 #Using google dns
```

Για να λειτουργήσει αυτό, ο διαχειριστής πρέπει να ενεργοποιήσει χειροκίνητα την εγγραφή PTR.\
Μπορείτε επίσης να χρησιμοποιήσετε το [SecurityTrails](https://securitytrails.com/) για αυτές τις πληροφορίες, αν και η πρόσβαση σε ιστορικά δεδομένα DNS απαιτεί συνδρομή επί πληρωμή.\
Για μεγάλα εύρη, εργαλεία όπως τα [**massdns**](https://github.com/blechschmidt/massdns) και [**dnsx**](https://github.com/projectdiscovery/dnsx) είναι χρήσιμα για την αυτοματοποίηση των αντίστροφων αναζητήσεων και τον εμπλουτισμό των δεδομένων.

### <span class="translation-source-anchor" id="reverse-whois-loop"></span>**Αντίστροφη αναζήτηση Whois (loop)**

Σε μια εγγραφή **whois** μπορείτε να βρείτε πολλές ενδιαφέρουσες **πληροφορίες** , όπως **το όνομα του οργανισμού**, **τη διεύθυνση**, **διευθύνσεις email**, αριθμούς τηλεφώνου... Αλλά ακόμη πιο ενδιαφέρον είναι ότι μπορείτε να βρείτε **περισσότερα στοιχεία που σχετίζονται με την εταιρεία** αν κάνετε **αντίστροφες αναζητήσεις WHOIS με οποιοδήποτε από αυτά τα πεδία** (για παράδειγμα, σε άλλα μητρώα WHOIS όπου εμφανίζεται το ίδιο email).\
Μπορείτε να χρησιμοποιήσετε διαδικτυακά εργαλεία όπως:

- [https://ip.thc.org/](https://ip.thc.org/) - **Δωρεάν** (ιστός και API)
- [https://viewdns.info/reversewhois/](https://viewdns.info/reversewhois/) - **Δωρεάν**
- [https://www.reversewhois.io/](https://www.reversewhois.io) - **Δωρεάν**
- [https://www.whoxy.com/](https://www.whoxy.com) - **Δωρεάν** διαδικτυακή διεπαφή· API επί πληρωμή.
- [https://reversewhois.domaintools.com/](https://reversewhois.domaintools.com) - Επί πληρωμή
- [https://drs.whoisxmlapi.com/reverse-whois-search](https://drs.whoisxmlapi.com/reverse-whois-search) - Δεν είναι δωρεάν (μόνο **100 δωρεάν** αναζητήσεις)
- [https://www.domainiq.com/](https://www.domainiq.com) - Δεν είναι δωρεάν
- [https://securitytrails.com/](https://securitytrails.com/) - Περιορισμένη δωρεάν πρόσβαση στο API για τρέχοντα DNS/υποτομείς· για ιστορικές και αντίστροφες αναζητήσεις απαιτείται πρόγραμμα επί πληρωμή.
- [https://whoisfreaks.com/](https://whoisfreaks.com/) - 500 δωρεάν μονάδες API κατά την εγγραφή· στη συνέχεια επί πληρωμή.

Μπορείτε να αυτοματοποιήσετε αυτή την εργασία χρησιμοποιώντας το [**DomLink** ](https://github.com/vysecurity/DomLink)(απαιτείται κλειδί API του whoxy).\
Μπορείτε επίσης να κάνετε αυτόματη αντίστροφη αναζήτηση WHOIS με το [amass](https://github.com/owasp-amass/amass): `amass intel -d tesla.com -whois`

**Σημειώστε ότι μπορείτε να χρησιμοποιείτε αυτή την τεχνική για να ανακαλύπτετε περισσότερα ονόματα τομέων κάθε φορά που βρίσκετε έναν νέο τομέα.**

### <span class="translation-source-anchor" id="trackers"></span>**Ανιχνευτές**

Αν βρείτε το **ίδιο αναγνωριστικό του ίδιου ανιχνευτή** σε 2 διαφορετικές σελίδες, μπορείτε να υποθέσετε ότι **και οι δύο σελίδες** **διαχειρίζονται από την ίδια ομάδα**.\
Για παράδειγμα, αν δείτε το ίδιο **αναγνωριστικό Google Analytics** ή το ίδιο **αναγνωριστικό Adsense** σε πολλές σελίδες.

Υπάρχουν ορισμένες σελίδες και εργαλεία που σας επιτρέπουν να κάνετε αναζήτηση με βάση αυτούς τους ανιχνευτές και άλλα στοιχεία:

- [**Udon**](https://github.com/dhn/udon)
- [**BuiltWith**](https://builtwith.com)
- [**Publicwww**](https://publicwww.com)
- [**SpyOnWeb**](https://spyonweb.net/)
- [**StackScan**](https://www.stackscan.com) - Διαδικτυακή υπηρεσία και API **επί πληρωμή** ([τιμολόγηση](https://www.stackscan.com/pricing))· αυτή τη στιγμή δεν διαφημίζεται δωρεάν πρόγραμμα. Αναζητήστε με βάση οποιοδήποτε στοιχείο που παρέχεται από έναν ιστότοπο, όχι μόνο αναγνωριστικά ανιχνευτών: διαδρομή σεναρίου, όνομα αυτοφιλοξενούμενου πακέτου ή ο διακομιστής από τον οποίο φορτώνεται ένα στοιχείο, για να βρείτε κάθε ιστότοπο που το χρησιμοποιεί

Το API επιστρέφει τη στοίβα τεχνολογιών για έναν μεμονωμένο τομέα, κάτι χρήσιμο για να επιβεβαιώσετε ότι ένα υποψήφιο στοιχείο ανήκει στην ίδια ομάδα:

```bash
curl -H "Authorization: Bearer $TOKEN" -H "X-Tenant-Id: $WORKSPACE" \
  "https://api.stackscan.com/v1/tech-lookup/domains/lookup?domain=tesla.com"
```

Επιστρέφει κάθε τεχνολογία που εντοπίστηκε μαζί με την κατηγορία της. Η αναζήτηση βάσει στοιχείων είναι προς το παρόν διαθέσιμη μόνο στον ιστό· το API καλύπτει αναζητήσεις ανά τομέα.

### <span class="translation-source-anchor" id="favicon"></span>**Εικονίδιο ιστοτόπου**

Γνωρίζατε ότι μπορούμε να εντοπίσουμε συναφείς τομείς και υποτομείς του στόχου μας αναζητώντας το ίδιο hash εικονιδίου favicon; Αυτό ακριβώς κάνει το εργαλείο [favihash.py](https://github.com/m4ll0k/BBTz/blob/master/favihash.py) που δημιούργησε ο/η [@m4ll0k2](https://twitter.com/m4ll0k2). Δείτε πώς να το χρησιμοποιήσετε:

```bash
cat my_targets.txt | xargs -I %% bash -c 'echo "http://%%/favicon.ico"' > targets.txt
python3 favihash.py -f https://target/favicon.ico -t targets.txt -s
```

![Αποτελέσματα του Favihash για τον εντοπισμό τομέων με κοινό hash favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)

Με απλά λόγια, το favihash μάς επιτρέπει να εντοπίσουμε τομείς που έχουν το ίδιο hash εικονιδίου favicon με τον στόχο μας.

![Έξοδος του favihash για τον εντοπισμό τομέων με το ίδιο hash favicon](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)<sup>[[11]](#references)</sup>

Χρησιμοποιήστε ένα γνωστό hash favicon ως σημείο εκκίνησης αναζήτησης στο Shodan ή στο FOFA, για να βρείτε άλλα εκτεθειμένα στιγμιότυπα της ίδιας τεχνολογίας.<sup>[[5]](#references)</sup>

```bash
shodan search org:"Target" http.favicon.hash:116323821 --fields ip_str,port --separator " " | awk '{print $1":"$2}'
# FOFA
icon_hash="116323821"
```

Έτσι μπορείτε να **υπολογίσετε το hash του favicon** μιας ιστοσελίδας (MMH3 πάνω από τα bytes του favicon σε **κωδικοποίηση base64** ):

```python
import mmh3
import requests
import codecs

def fav_hash(url):
    response = requests.get(url, timeout=10)
    favicon = codecs.encode(response.content, "base64")
    fhash = mmh3.hash(favicon)
    print(f"{url} : {fhash}")
    return fhash
```

Μπορείτε επίσης να λάβετε μαζικά hash favicon με το [**httpx**](https://github.com/projectdiscovery/httpx) (`httpx -l targets.txt -favicon`) και στη συνέχεια να αναζητήσετε αντίστοιχα αποτελέσματα στο Shodan/Censys.

Αντιμετωπίζετε τα αποτυπώματα favicon ως ενδείξεις και τα επαληθεύετε με βάση τα γύρω χαρακτηριστικά.<sup>[[3]](#references)[[4]](#references)</sup>

- **Αντιμετωπίζετε το hash ως ένδειξη, όχι ως απόδειξη**: το MMH3 είναι συμπαγές· είναι πιθανοί οι ασυμπτωματικοί συνδυασμοί, η επαναχρησιμοποίηση εικονιδίων και η εσκεμμένη παραποίηση.
- **Ελέγχετε περισσότερα από το** `/favicon.ico`: εξετάζετε διαδρομές framework/build, αρχεία manifest, `browserconfig.xml`, `site.webmanifest`, `apple-touch-icon*`, ενσωματωμένα URL δεδομένων και ετικέτες HTML `<link rel="icon">`.
- **Τα στατικά στοιχεία μπορεί να παραμένουν προσβάσιμα πίσω από ελέγχους WAF/SSO/IdP**: ζητήστε απευθείας το εικονίδιο και ελέγξτε τα `ETag`, `Last-Modified`, τις ανακατευθύνσεις και τις κεφαλίδες cache.
- **Επαληθεύετε τις αντιστοιχίες με βάση τα γύρω χαρακτηριστικά**: συγκρίνετε τον τίτλο, το hash HTML/σώματος, τις κεφαλίδες, τα θέματα/SAN του πιστοποιητικού TLS, τα στοιχεία προϊόντος και τις εκτεθειμένες θύρες.
- **Ομαδοποιείτε με βάση το hash HTML/σώματος**: ένα συνεπές πρότυπο ενισχύει το αποτύπωμα· διαφορετικά πρότυπα υποδηλώνουν ένα γενικό ή κοινόχρηστο εικονίδιο.
- **Αντιμετωπίζετε ένα hash που εμφανίζεται σε άσχετες υπογραφές, θύρες και προϊόντα ως πιθανό honeypot ή εικονικό στοιχείο.**
- **Σε αμφίβολους στόχους, συγκρίνετε μια υπαρκτή σελίδα με μια ανύπαρκτη διαδρομή** όπως η `/_favicon_probe_<8-hex>`· οι ίδιες αποκρίσεις φιλοξενίας ή στάθμευσης μπορεί να εξηγούν το κοινό εικονίδιο.
- **Ξεκινήστε την αρχική διαλογή με κανόνες ανίχνευσης του Nuclei ή δημόσια σύνολα δεδομένων** που αντιστοιχίζουν hash favicon σε προϊόντα και CPE.
- **Έχετε υπόψη το κενό κάλυψης που αφορά τις διευθύνσεις IP**: επιφάνειες που βρίσκονται πίσω από CDN, δρομολογούνται μέσω SNI ή anycast, καθώς και επιφάνειες που είναι προσβάσιμες μόνο μέσω τομέα, μπορεί να απουσιάζουν από σύνολα δεδομένων τύπου Shodan.

### <span class="translation-source-anchor" id="copyright--uniq-string"></span>**Πνευματικά δικαιώματα / Μοναδική συμβολοσειρά**

Αναζητήστε μέσα στις ιστοσελίδες **συμβολοσειρές που μπορεί να είναι κοινές σε διαφορετικούς ιστοτόπους του ίδιου οργανισμού**. Η **συμβολοσειρά πνευματικών δικαιωμάτων** θα μπορούσε να είναι ένα καλό παράδειγμα. Στη συνέχεια, αναζητήστε αυτήν τη συμβολοσειρά στο **Google**, σε άλλα **προγράμματα περιήγησης** ή ακόμη και στο **Shodan**: `shodan search http.html:"Copyright string"`

### <span class="translation-source-anchor" id="crt-time"></span>**Ώρα CRT**

Είναι συνηθισμένο να υπάρχει μια εργασία cron όπως η εξής:

```bash
# /etc/crontab
37 13 */10 * * certbot renew --post-hook "systemctl reload nginx"
```

για την ανανέωση όλων των πιστοποιητικών ενός διακομιστή ταυτόχρονα. Η συσχέτιση των χρονικών σημάνσεων των πιστοποιητικών ή των θέσεών τους στα αρχεία καταγραφής διαφάνειας πιστοποιητικών μπορεί να αποκαλύψει συναφείς τομείς.<sup>[[6]](#references)</sup>

Χρησιμοποιήστε επίσης απευθείας τα αρχεία καταγραφής **διαφάνειας πιστοποιητικών** :

- [https://crt.sh/](https://crt.sh/)
- [https://sslmate.com/certspotter/](https://sslmate.com/certspotter/)
- [https://search.censys.io/](https://search.censys.io/)
- [https://chaos.projectdiscovery.io/](https://chaos.projectdiscovery.io/) + [**chaos-client**](https://github.com/projectdiscovery/chaos-client)

### <span class="translation-source-anchor" id="mail-dmarc-information"></span>Πληροφορίες DMARC αλληλογραφίας

Μπορείτε να χρησιμοποιήσετε έναν ιστότοπο όπως το [https://dmarc.live/info/google.com](https://dmarc.live/info/google.com) ή ένα εργαλείο όπως το [https://github.com/Tedixx/dmarc-subdomains](https://github.com/Tedixx/dmarc-subdomains) για να βρείτε **τομείς και υποτομείς που μοιράζονται τις ίδιες πληροφορίες DMARC**.\
Μια άλλη χρήσιμη υπηρεσία είναι το [**dmarcian**](https://dmarcian.com/).

### <span class="translation-source-anchor" id="passive-takeover"></span>**Παθητική κατάληψη**

Μια εγκαταλελειμμένη εγγραφή A μπορεί να γίνει προσβάσιμη όταν ένας πάροχος cloud εκχωρήσει ξανά μια διεύθυνση IP. Η αναφερόμενη έρευνα παρουσιάζει μια ευκαιριακή ροή εργασιών που δημιουργεί ένα στιγμιότυπο και συσχετίζει τη διεύθυνσή του με δεδομένα παθητικού DNS· δοκιμάζετε σενάρια κατάληψης μόνο εντός του εξουσιοδοτημένου πεδίου.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="other-ways"></span>**Άλλοι τρόποι**

Επαναλάβετε τις κατάλληλες διερευνητικές αναζητήσεις κάθε φορά που βρίσκετε έναν νέο τομέα: κάθε αποτέλεσμα μπορεί να αποκαλύψει πρόσθετα ονόματα πιστοποιητικών, σχέσεις παθητικού DNS, αντιστοιχίες favicon και αναγνωριστικά οργανισμών που δεν ήταν ορατά από τον αρχικό τομέα εκκίνησης.<sup>[[9]](#references)[[10]](#references)</sup>

**Shodan**

Αφού γνωρίζετε ήδη το όνομα του οργανισμού στον οποίο ανήκει ο χώρος διευθύνσεων IP, μπορείτε να αναζητήσετε αυτά τα δεδομένα στο Shodan χρησιμοποιώντας: `org:"Tesla, Inc."` Ελέγξτε τους κεντρικούς υπολογιστές που βρέθηκαν για νέα, απροσδόκητα ονόματα τομέων στο πιστοποιητικό TLS.

Μπορείτε να αποκτήσετε πρόσβαση στο **πιστοποιητικό TLS** της κύριας ιστοσελίδας, να λάβετε το **όνομα οργανισμού** και, στη συνέχεια, να αναζητήσετε αυτό το όνομα μέσα στα **πιστοποιητικά TLS** όλων των ιστοσελίδων που γνωρίζει το **Shodan** με το φίλτρο: `ssl:"Tesla Motors"` ή να χρησιμοποιήσετε ένα εργαλείο όπως το [**sslsearch**](https://github.com/HarshVaragiya/sslsearch).

**Assetfinder**

Το [**Assetfinder** ](https://github.com/tomnomnom/assetfinder)είναι ένα εργαλείο που αναζητά **σχετικούς τομείς** με έναν κύριο τομέα, καθώς και τους **υποτομείς** του· είναι πραγματικά εντυπωσιακό.

**Παθητικό DNS / Ιστορικό DNS**

Τα δεδομένα παθητικού DNS είναι εξαιρετικά για τον εντοπισμό **παλιών και ξεχασμένων εγγραφών** που εξακολουθούν να επιλύονται ή μπορούν να καταληφθούν. Δείτε:

- [https://securitytrails.com/](https://securitytrails.com/)
- [https://www.domaintools.com/platform](https://www.domaintools.com/platform)
- [https://docs.domaintools.com/dnsdb/](https://docs.domaintools.com/dnsdb/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-1"></span>**Αναζήτηση ευπαθειών**

Ελέγξτε για τυχόν [κατάληψη τομέα](../../pentesting-web/domain-subdomain-takeover.md#domain-takeover). Ίσως κάποια εταιρεία **χρησιμοποιεί έναν τομέα** , αλλά **έχασε την ιδιοκτησία του**. Απλώς κατοχυρώστε τον (αν είναι αρκετά φθηνός) και ενημερώστε την εταιρεία.

Αν βρείτε κάποιον **τομέα με διαφορετική διεύθυνση IP** από αυτές που έχετε ήδη εντοπίσει κατά την ανακάλυψη των περιουσιακών στοιχείων, θα πρέπει να πραγματοποιήσετε μια **βασική σάρωση ευπαθειών** (με Nessus ή OpenVAS) και κάποια [**σάρωση θυρών**](../pentesting-network/index.html#discovering-hosts-from-the-outside) με **nmap/masscan/shodan**. Ανάλογα με τις υπηρεσίες που εκτελούνται, μπορείτε να βρείτε σε **αυτό το βιβλίο ορισμένα κόλπα για να τις «επιτεθείτε»**.\
_Σημειώστε ότι μερικές φορές ο τομέας φιλοξενείται σε μια διεύθυνση IP που δεν ελέγχεται από τον πελάτη, επομένως δεν εμπίπτει στο πεδίο εφαρμογής· να είστε προσεκτικοί._

## <span class="translation-source-anchor" id="subdomains"></span>Υποτομείς

> Γνωρίζουμε όλες τις εταιρείες που περιλαμβάνονται στο πεδίο εφαρμογής, όλα τα περιουσιακά στοιχεία κάθε εταιρείας και όλους τους τομείς που σχετίζονται με τις εταιρείες.

Ήρθε η ώρα να βρούμε όλα τα πιθανά υποτομέα κάθε τομέα που εντοπίσαμε.

> [!TIP]
> Σημειώστε ότι ορισμένα από τα εργαλεία και τις τεχνικές για την εύρεση τομέων μπορούν επίσης να βοηθήσουν στον εντοπισμό υποτομέων

### **DNS**

Ας προσπαθήσουμε να βρούμε **υποτομείς** από τις εγγραφές **DNS** . Θα πρέπει επίσης να δοκιμάσουμε τη **Μεταφορά ζώνης** (Αν είναι ευάλωτη, θα πρέπει να το αναφέρετε).

```bash
dnsrecon -a -d tesla.com
```

### **OSINT**

Για API και πλατφόρμες που καλύπτουν υποδομές, φήμη, αρχεία παραβιάσεων και εμπλουτισμό δεδομένων πέρα από την ανακάλυψη υποτομέων, δείτε τον [κατάλογο API Αναγνώρισης και Πληροφοριών Απειλών](reconnaissance-and-threat-intelligence-apis.md).

Ο πιο γρήγορος τρόπος για να αποκτήσετε πολλούς υποτομείς είναι να αναζητήσετε εξωτερικές πηγές. Τα πιο διαδεδομένα **εργαλεία** είναι τα εξής (για καλύτερα αποτελέσματα, ρυθμίστε τα κλειδιά API):


- [**BBOT**](https://github.com/blacklanternsecurity/bbot)

```bash
# subdomains
bbot -t tesla.com -f subdomain-enum

# subdomains (passive only)
bbot -t tesla.com -f subdomain-enum -rf passive

# subdomains + port scan + web screenshots
bbot -t tesla.com -f subdomain-enum -m naabu gowitness -n my_scan -o .
```

- [**Amass**](https://github.com/owasp-amass/amass)

```bash
amass enum [-active] [-ip] -d tesla.com
amass enum -d tesla.com | grep tesla.com # To just list subdomains
```

- [**subfinder**](https://github.com/projectdiscovery/subfinder)

```bash
# Subfinder, use -silent to only have subdomains in the output
./subfinder-linux-amd64 -d tesla.com [-silent]
```

- [**findomain**](https://github.com/Findomain/Findomain)

```bash
# findomain, use -silent to only have subdomains in the output
./findomain-linux -t tesla.com [--quiet]
```

- [**OneForAll**](https://github.com/shmilylty/OneForAll/tree/master/docs/en-us)

```bash
python3 oneforall.py --target tesla.com [--dns False] [--req False] [--brute False] run
```

- [**assetfinder**](https://github.com/tomnomnom/assetfinder)

```bash
assetfinder --subs-only <domain>
```

- [**Sudomy**](https://github.com/Screetsec/Sudomy)

```bash
# It requires that you create a sudomy.api file with API keys
sudomy -d tesla.com
```

- [**vita**](https://github.com/junnlikestea/vita)

```
vita -d tesla.com
```

- [**theHarvester**](https://github.com/laramies/theHarvester)

```bash
theHarvester -d tesla.com -b "anubis, baidu, bing, binaryedge, bingapi, bufferoverun, censys, certspotter, crtsh, dnsdumpster, duckduckgo, fullhunt, github-code, google, hackertarget, hunter, intelx, linkedin, linkedin_links, n45ht, omnisint, otx, pentesttools, projectdiscovery, qwant, rapiddns, rocketreach, securityTrails, spyse, sublist3r, threatcrowd, threatminer, trello, twitter, urlscan, virustotal, yahoo, zoomeye"
```

Υπάρχουν **άλλα ενδιαφέροντα εργαλεία/API** που, παρόλο που δεν ειδικεύονται άμεσα στην εύρεση υποτομέων, θα μπορούσαν να φανούν χρήσιμα, όπως:

- [**IP.THC.ORG**](https://ip.thc.org) δωρεάν API

```bash
curl https://ip.thc.org/tesla.com
```

- [**AnubisDB δωρεάν API**](https://github.com/jonluca/Anubis-DB)

```bash
curl https://anubisdb.com/anubis/subdomains/tesla.com | jq -r ".[]"
```

- [**RapidDNS**](https://rapiddns.io) δωρεάν API

```bash
# Get Domains from rapiddns free API
rapiddns(){
 curl -s "https://rapiddns.io/subdomain/$1?full=1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
rapiddns tesla.com
```

- [**https://crt.sh/**](https://crt.sh)

```bash
# Get Domains from crt free API
crt(){
 curl -s "https://crt.sh/?q=%25.$1" \
  | grep -oE "[\.a-zA-Z0-9-]+\.$1" \
  | sort -u
}
crt tesla.com
```

- [**gau**](https://github.com/lc/gau)**:** ανακτά γνωστές διευθύνσεις URL για οποιονδήποτε τομέα από το Open Threat Exchange της AlienVault, το Wayback Machine και το Common Crawl.

```bash
# Get subdomains from GAUs found URLs
gau --subs tesla.com | cut -d "/" -f 3 | sort -u
```

- [**SubDomainizer**](https://github.com/nsonaniya2010/SubDomainizer) **&** [**subscraper**](https://github.com/Cillian-Collins/subscraper): Σαρώνουν τον ιστό αναζητώντας αρχεία JS και εξάγουν από αυτά υποτομείς.

```bash
# Get only subdomains from SubDomainizer
python3 SubDomainizer.py -u https://tesla.com | grep tesla.com

# Get only subdomains from subscraper, this already perform recursion over the found results
python subscraper.py -u tesla.com | grep tesla.com | cut -d " " -f
```

- [**Shodan**](https://www.shodan.io/)

```bash
# Get info about the domain
shodan domain <domain>
# Get other pages with links to subdomains
shodan search "http.html:help.domain.com"
```

- [**Εύρεση υποτομέων Censys**](https://github.com/christophetd/censys-subdomain-finder)

```bash
export CENSYS_API_ID=...
export CENSYS_API_SECRET=...
python3 censys-subdomain-finder.py tesla.com
```

- [**DomainTrail.py**](https://github.com/gatete/DomainTrail)

```bash
python3 DomainTrail.py -d example.com
```

- Η [**SecurityTrails**](https://securitytrails.com/) προσφέρει περιορισμένη δωρεάν πρόσβαση API για τρέχοντα δεδομένα DNS και υποτομέων· για ιστορικά δεδομένα DNS/IP απαιτείται συνδρομή επί πληρωμή.
- [**chaos.projectdiscovery.io**](https://chaos.projectdiscovery.io/#/)
- [**activedns.net**](https://activedns.net/)

Αυτό το έργο προσφέρει **δωρεάν όλους τους υποτομείς που σχετίζονται με προγράμματα bug bounty**. Μπορείτε επίσης να αποκτήσετε πρόσβαση σε αυτά τα δεδομένα μέσω του [chaospy](https://github.com/Moaaz-0x/chaospy) ή ακόμη και να αποκτήσετε πρόσβαση στο εύρος που χρησιμοποιεί αυτό το έργο [https://github.com/projectdiscovery/public-bugbounty-programs](https://github.com/projectdiscovery/public-bugbounty-programs)

Μπορείτε να βρείτε μια **σύγκριση** πολλών από αυτά τα εργαλεία εδώ: [https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off](https://blog.blacklanternsecurity.com/p/subdomain-enumeration-tool-face-off)

### <span class="translation-source-anchor" id="dns-brute-force"></span>**Εξαντλητική αναζήτηση DNS**

Ας προσπαθήσουμε να βρούμε νέους **υποτομείς** δοκιμάζοντας πιθανά ονόματα υποτομέων στους διακομιστές DNS.

Για αυτή την ενέργεια θα χρειαστείτε ορισμένες **λίστες λέξεων με συνηθισμένους υποτομείς, όπως**:

- [https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056](https://gist.github.com/jhaddix/86a06c5dc309d08580a018c66354a056)
- [https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt](https://wordlists-cdn.assetnote.io/data/manual/best-dns-wordlist.txt)
- [https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip](https://localdomain.pw/subdomain-bruteforce-list/all.txt.zip)
- [https://github.com/pentester-io/commonspeak](https://github.com/pentester-io/commonspeak)
- [https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS)

Και επίσης διευθύνσεις IP αξιόπιστων επιλυτών DNS. Για να δημιουργήσετε μια λίστα με αξιόπιστους επιλυτές DNS, μπορείτε να κατεβάσετε τους επιλυτές από το [https://www.wirewiki.com/dns-servers/all.txt](https://www.wirewiki.com/dns-servers/all.txt) και να χρησιμοποιήσετε το [**dnsvalidator**](https://github.com/vortexau/dnsvalidator) για να τους φιλτράρετε. Ή μπορείτε να χρησιμοποιήσετε: [https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt](https://raw.githubusercontent.com/trickest/resolvers/main/resolvers-trusted.txt)

Τα πιο συνιστώμενα εργαλεία για εξαντλητική αναζήτηση DNS είναι:

- [**massdns**](https://github.com/blechschmidt/massdns): Αυτό ήταν το πρώτο εργαλείο που εκτελούσε αποτελεσματική εξαντλητική αναζήτηση DNS. Είναι πολύ γρήγορο, ωστόσο είναι επιρρεπές σε ψευδώς θετικά αποτελέσματα.

```bash
sed 's/$/.domain.com/' subdomains.txt > bf-subdomains.txt
./massdns -r resolvers.txt -w /tmp/results.txt bf-subdomains.txt
grep -E "tesla.com. [0-9]+ IN A .+" /tmp/results.txt
```

- [**gobuster**](https://github.com/OJ/gobuster): Νομίζω ότι αυτό χρησιμοποιεί μόνο έναν επιλυτή.

```
gobuster dns -d mysite.com -t 50 -w subdomains.txt
```

- Το [**shuffledns**](https://github.com/projectdiscovery/shuffledns) είναι ένα περιτύλιγμα για το `massdns`, γραμμένο σε Go, που σας επιτρέπει να απαριθμείτε έγκυρους υποτομείς με ενεργή εξαντλητική αναζήτηση, καθώς και να επιλύετε υποτομείς με χειρισμό wildcard και εύκολη υποστήριξη εισόδου-εξόδου.

```
shuffledns -d example.com -list example-subdomains.txt -r resolvers.txt
```

- [**puredns**](https://github.com/d3mondev/puredns): Χρησιμοποιεί επίσης το `massdns`.

```
puredns bruteforce all.txt domain.com
```

- Το [**aiodnsbrute**](https://github.com/blark/aiodnsbrute) χρησιμοποιεί το asyncio για να δοκιμάζει ασύγχρονα ονόματα τομέων.

```
aiodnsbrute -r resolvers -w wordlist.txt -vv -t 1024 domain.com
```

### <span class="translation-source-anchor" id="second-dns-brute-force-round"></span>Δεύτερος γύρος εξαντλητικής αναζήτησης DNS

Αφού εντοπίσετε υποτομείς μέσω ανοιχτών πηγών και εξαντλητικής αναζήτησης, μπορείτε να δημιουργήσετε παραλλαγές των υποτομέων που βρέθηκαν, για να προσπαθήσετε να εντοπίσετε ακόμη περισσότερους. Για τον σκοπό αυτό είναι χρήσιμα διάφορα εργαλεία:

- Το [**dnsgen**](https://github.com/AlephNullSK/dnsgen)**:** Δεδομένων των τομέων και των υποτομέων, δημιουργεί μεταθέσεις.

```bash
cat subdomains.txt | dnsgen -
```

- [**goaltdns**](https://github.com/subfinder/goaltdns): Δεδομένων των τομέων και των υποτομέων, δημιουργεί μεταθέσεις.
  - Μπορείτε να βρείτε **εδώ** τη [**λίστα λέξεων**](https://github.com/subfinder/goaltdns/blob/master/words.txt) με τις μεταθέσεις του goaltdns.

```bash
goaltdns -l subdomains.txt -w /tmp/words-permutations.txt -o /tmp/final-words-s3.txt
```

- [**gotator**](https://github.com/Josue87/gotator)**:** Με δεδομένους τους τομείς και τους υποτομείς, δημιουργεί παραλλαγές. Αν δεν έχει οριστεί αρχείο παραλλαγών, το gotator θα χρησιμοποιήσει το δικό του.

```
gotator -sub subdomains.txt -silent [-perm /tmp/words-permutations.txt]
```

- [**altdns**](https://github.com/infosec-au/altdns): Εκτός από τη δημιουργία παραλλαγών υποτομέων, μπορεί επίσης να επιχειρήσει να τους επιλύσει (αλλά είναι προτιμότερο να χρησιμοποιήσετε τα προηγούμενα εργαλεία που αναφέρθηκαν).
  - Μπορείτε να βρείτε τη **λίστα λέξεων** παραλλαγών του altdns [**εδώ**](https://github.com/infosec-au/altdns/blob/master/words.txt).

```
altdns -i subdomains.txt -w /tmp/words-permutations.txt -o /tmp/asd3
```

- [**dmut**](https://github.com/bp0lr/dmut): Ένα ακόμη εργαλείο για την παραγωγή παραλλαγών, μεταλλάξεων και τροποποιήσεων υποτομέων. Αυτό το εργαλείο εκτελεί εξαντλητική αναζήτηση στα αποτελέσματα (δεν υποστηρίζει DNS wildcard).
  - Μπορείτε να βρείτε τη λίστα λέξεων παραλλαγών του dmut [**εδώ**](https://raw.githubusercontent.com/bp0lr/dmut/main/words.txt).

```bash
cat subdomains.txt | dmut -d /tmp/words-permutations.txt -w 100 \
    --dns-errorLimit 10 --use-pb --verbose -s /tmp/resolvers-trusted.txt
```

- [**alterx**](https://github.com/projectdiscovery/alterx)**:** Με βάση έναν τομέα, **δημιουργεί ονόματα νέων πιθανών υποτομέων** σύμφωνα με τα καθορισμένα μοτίβα, για να προσπαθήσει να εντοπίσει περισσότερους υποτομείς.

#### <span class="translation-source-anchor" id="smart-permutations-generation"></span>Έξυπνη δημιουργία παραλλαγών

- [**regulator**](https://github.com/cramppet/regulator): Μαθαίνει μοτίβα τύπου regex από τους υποτομείς που έχουν εντοπιστεί και δημιουργεί υποψήφια ονόματα προς επίλυση.<sup>[[8]](#references)</sup>

```bash
python3 main.py adobe.com adobe adobe.rules
make_brute_list.sh adobe.rules adobe.brute
puredns resolve adobe.brute --write adobe.valid
```

- [**subzuf**](https://github.com/elceef/subzuf)**:** Το _subzuf_ είναι ένα εργαλείο fuzzing για εξαντλητική αναζήτηση υποτομέων, σε συνδυασμό με έναν εξαιρετικά απλό αλλά αποτελεσματικό αλγόριθμο που καθοδηγείται από τις αποκρίσεις DNS. Χρησιμοποιεί ένα παρεχόμενο σύνολο δεδομένων εισόδου, όπως μια προσαρμοσμένη λίστα λέξεων ή ιστορικά αρχεία DNS/TLS, για να συνθέσει με ακρίβεια περισσότερα αντίστοιχα ονόματα τομέων και να τα επεκτείνει ακόμη περισσότερο σε επαναληπτικό βρόχο, με βάση τις πληροφορίες που συλλέγονται κατά τη σάρωση DNS.

```
echo www | subzuf facebook.com
```

### <span class="translation-source-anchor" id="subdomain-discovery-workflow"></span>**Ροή εργασίας εντοπισμού υποτομέων**

Τα παραδείγματα ροών εργασίας του Trickest συνδυάζουν OSINT, εξαντλητική αναζήτηση DNS και στάδια δημιουργίας παραλλαγών, για επαναλήψιμη απαρίθμηση υποτομέων.<sup>[[9]](#references)[[10]](#references)</sup>

### <span class="translation-source-anchor" id="vhosts--virtual-hosts"></span>**VHosts / Εικονικοί κεντρικοί υπολογιστές**

Αν εντοπίσατε μια διεύθυνση IP που περιέχει **μία ή περισσότερες ιστοσελίδες** οι οποίες ανήκουν σε υποτομείς, μπορείτε να προσπαθήσετε να **εντοπίσετε άλλους υποτομείς με ιστοσελίδες σε αυτήν την IP** , αναζητώντας σε **πηγές OSINT** τομείς που αντιστοιχούν σε μια IP ή κάνοντας **εξαντλητική αναζήτηση ονομάτων τομέων VHost σε αυτήν την IP**.

#### OSINT

Μπορείτε να εντοπίσετε ορισμένα **VHosts σε διευθύνσεις IP χρησιμοποιώντας το** [**HostHunter**](https://github.com/SpiderLabs/HostHunter) **ή άλλα API**.

**Εξαντλητική αναζήτηση**

Αν υποψιάζεστε ότι κάποιος υποτομέας μπορεί να είναι κρυμμένος σε έναν διακομιστή ιστού, μπορείτε να δοκιμάσετε να τον εντοπίσετε με εξαντλητική αναζήτηση:

Για vhost που βασίζονται σε όνομα, κάντε fuzzing στην κεφαλίδα `Host` και χρησιμοποιήστε την αυτόματη βαθμονόμηση του ffuf για να φιλτράρετε την προεπιλεγμένη απόκριση.<sup>[[2]](#references)</sup>

```bash
ffuf -u http://10.10.10.10 -H "Host: FUZZ.example.com" \
  -w /opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt -ac
```

```bash
ffuf -c -w /path/to/wordlist -u http://victim.com -H "Host: FUZZ.victim.com"

gobuster vhost -u https://mysite.com -t 50 -w subdomains.txt

wfuzz -c -w /usr/share/wordlists/SecLists/Discovery/DNS/subdomains-top1million-20000.txt --hc 400,404,403 -H "Host: FUZZ.example.com" -u http://example.com -t 100

#From https://github.com/allyshka/vhostbrute
vhostbrute.py --url="example.com" --remoteip="10.1.1.15" --base="www.example.com" --vhosts="vhosts_full.list"

#https://github.com/codingo/VHostScan
VHostScan -t example.com
```

> [!TIP]
> Με αυτήν την τεχνική, ίσως μπορέσετε ακόμη και να αποκτήσετε πρόσβαση σε εσωτερικά/κρυφά endpoints.

### <span class="translation-source-anchor" id="cors-brute-force"></span>**Εξαντλητική αναζήτηση CORS**

Μερικές φορές θα συναντήσετε σελίδες που επιστρέφουν την κεφαλίδα _**Access-Control-Allow-Origin**_ μόνο όταν έχει οριστεί έγκυρος τομέας/υποτομέας στην κεφαλίδα _**Origin**_ . Σε αυτά τα σενάρια, μπορείτε να εκμεταλλευτείτε αυτήν τη συμπεριφορά για να **εντοπίσετε** νέους **υποτομείς**.

```bash
ffuf -w subdomains-top1million-5000.txt -u http://10.10.10.208 -H 'Origin: http://FUZZ.crossfit.htb' -mr "Access-Control-Allow-Origin" -ignore-body
```

### <span class="translation-source-anchor" id="buckets-brute-force"></span>**Εξαντλητική αναζήτηση buckets**

Κατά την αναζήτηση για **υποτομείς** , προσέξτε αν **κατευθύνονται** σε κάποιο είδος **bucket**, και σε αυτή την περίπτωση [**ελέγξτε τα δικαιώματα**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).\
Επίσης, αφού σε αυτό το σημείο θα γνωρίζετε όλους τους τομείς εντός του πεδίου εφαρμογής, δοκιμάστε να [**εξαναγκάσετε με brute force πιθανά ονόματα bucket και να ελέγξετε τα δικαιώματα**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

### <span class="translation-source-anchor" id="monitorization"></span>**Παρακολούθηση**

Μπορείτε να **παρακολουθείτε** αν δημιουργούνται **νέοι υποτομείς** ενός τομέα, παρακολουθώντας τα αρχεία καταγραφής **Certificate Transparency** , όπως κάνει το [**sublert** ](https://github.com/yassineaboukir/sublert/blob/master/sublert.py).

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-2"></span>**Αναζήτηση ευπαθειών**

Ελέγξτε για πιθανά [**subdomain takeovers**](../../pentesting-web/domain-subdomain-takeover.md#subdomain-takeover).\
Αν ο **υποτομέας** κατευθύνεται σε κάποιο **S3 bucket**, [**ελέγξτε τα δικαιώματα**](https://cloud.hacktricks.wiki/en/pentesting-cloud/aws-security/aws-unauthenticated-enum-access/aws-s3-unauthenticated-enum.html#aws---s3-unauthenticated-enum).

Αν βρείτε κάποιον **υποτομέα με διαφορετική IP** από αυτές που έχετε ήδη εντοπίσει κατά την ανακάλυψη στοιχείων, θα πρέπει να εκτελέσετε μια **βασική σάρωση ευπαθειών** (με Nessus ή OpenVAS) και κάποια [**σάρωση θυρών**](../pentesting-network/index.html#discovering-hosts-from-the-outside) με **nmap/masscan/shodan**. Ανάλογα με τις υπηρεσίες που εκτελούνται, μπορείτε να βρείτε σε **αυτό το βιβλίο ορισμένα κόλπα για να τις «επιτεθείτε»**.\
_Λάβετε υπόψη ότι μερικές φορές ο υποτομέας φιλοξενείται σε μια IP που δεν ελέγχεται από τον πελάτη, επομένως δεν εμπίπτει στο πεδίο εφαρμογής. Να είστε προσεκτικοί._

## <span class="translation-source-anchor" id="ips"></span>IP

Στα αρχικά βήματα μπορεί να **εντοπίσατε ορισμένα εύρη IP, τομείς και υποτομείς**.\
Ήρθε η ώρα να **συγκεντρώσετε όλες τις IP από αυτά τα εύρη** και για τους **τομείς/υποτομείς (ερωτήματα DNS).**

Χρησιμοποιώντας υπηρεσίες όπως οι παρακάτω, μπορείτε επίσης να βρείτε **IP που χρησιμοποιούσαν παλαιότερα τομείς και υποτομείς**. Αυτές οι IP ενδέχεται να εξακολουθούν να ανήκουν στον πελάτη (και ίσως να σας επιτρέψουν να εντοπίσετε [**παρακάμψεις του CloudFlare**](../../network-services-pentesting/pentesting-web/uncovering-cloudflare.md))

- [**SecurityTrails**](https://securitytrails.com/) (για ιστορικά δεδομένα DNS/IP απαιτείται επί πληρωμή πρόγραμμα)

Μπορείτε επίσης να αναζητήσετε τομείς που δείχνουν σε μια συγκεκριμένη διεύθυνση IP χρησιμοποιώντας το εργαλείο [**hakip2host**](https://github.com/hakluke/hakip2host) ή μια διαδικτυακή υπηρεσία αντίστροφης αναζήτησης IP, όπως το [**NetAPI**](https://netapi.com/lookup-ip/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-3"></span>**Αναζήτηση ευπαθειών**

**Σαρώστε τις θύρες όλων των IP που δεν ανήκουν σε CDN** (καθώς κατά πάσα πιθανότητα δεν θα βρείτε κάτι ενδιαφέρον εκεί). Στις υπηρεσίες που εντοπίστηκαν να εκτελούνται, ίσως **μπορέσετε να βρείτε ευπάθειες**.

**Βρείτε έναν** [**οδηγό**](../pentesting-network/index.html) **για τη σάρωση υπολογιστών-ξενιστών.**

## <span class="translation-source-anchor" id="web-servers-hunting"></span>Εντοπισμός διακομιστών ιστού

> Έχουμε εντοπίσει όλες τις εταιρείες και τα περιουσιακά τους στοιχεία, και γνωρίζουμε τα εύρη IP, τους τομείς και τους υποτομείς εντός του πεδίου εφαρμογής. Ήρθε η ώρα να αναζητήσουμε διακομιστές ιστού.

Στα προηγούμενα βήματα πιθανότατα έχετε ήδη πραγματοποιήσει **αναγνώριση των IP και των τομέων που εντοπίσατε**, οπότε ίσως να **έχετε ήδη βρει όλους τους πιθανούς διακομιστές ιστού**. Ωστόσο, αν δεν το έχετε κάνει, θα δούμε τώρα μερικά **γρήγορα κόλπα για την αναζήτηση διακομιστών ιστού** εντός του πεδίου εφαρμογής.

Παρακαλούμε, σημειώστε ότι αυτό θα είναι **προσανατολισμένο στον εντοπισμό εφαρμογών ιστού**, επομένως θα πρέπει να κάνετε και **έλεγχο ευπαθειών** και **σάρωση θυρών** (**εφόσον επιτρέπεται** από το πεδίο εφαρμογής).

Μια **γρήγορη μέθοδος** για τον εντοπισμό **ανοιχτών θυρών** που σχετίζονται με διακομιστές **ιστού** , με τη χρήση μπορείτε να βρείτε εδώ το [**masscan** ](../pentesting-network/index.html#http-port-discovery).\
Ένα ακόμη εύχρηστο εργαλείο για την αναζήτηση διακομιστών ιστού είναι το [**httprobe**](https://github.com/tomnomnom/httprobe)**,** το [**fprobe**](https://github.com/theblackturtle/fprobe) και το [**httpx**](https://github.com/projectdiscovery/httpx). Απλώς δίνετε μια λίστα τομέων και το εργαλείο θα προσπαθήσει να συνδεθεί στις θύρες 80 (http) και 443 (https). Επιπλέον, μπορείτε να ορίσετε να δοκιμαστούν και άλλες θύρες:

```bash
cat /tmp/domains.txt | httprobe #Test all domains inside the file for port 80 and 443
cat /tmp/domains.txt | httprobe -p http:8080 -p https:8443 #Check port 80, 443 and 8080 and 8443
```

### <span class="translation-source-anchor" id="screenshots"></span>**Στιγμιότυπα οθόνης**

Τώρα που έχετε εντοπίσει **όλους τους διακομιστές ιστού** που περιλαμβάνονται στο πεδίο εφαρμογής (ανάμεσα στις **IP** της εταιρείας και σε όλους τους **τομείς** και τους **υποτομείς**), πιθανότατα **δεν ξέρετε από πού να ξεκινήσετε**. Ας το απλοποιήσουμε, λοιπόν, ξεκινώντας απλώς με τη λήψη στιγμιότυπων οθόνης όλων τους. Απλώς **ρίχνοντας μια ματιά** στην **κύρια σελίδα** , μπορείτε να εντοπίσετε **παράξενα** τελικά σημεία που είναι πιο **πιθανό** να είναι **ευάλωτα**.

Για να εφαρμόσετε την παραπάνω ιδέα, μπορείτε να χρησιμοποιήσετε τα [**EyeWitness**](https://github.com/RedSiege/EyeWitness), [**HttpScreenshot**](https://github.com/breenmachine/httpscreenshot), [**Aquatone**](https://github.com/michenriksen/aquatone), το [**Shutter**](https://shutter-project.org/downloads/third-party-packages/), το [**Gowitness**](https://github.com/sensepost/gowitness) ή το [**webscreenshot**](https://github.com/maaaaz/webscreenshot).

Επιπλέον, μπορείτε στη συνέχεια να χρησιμοποιήσετε το [**eyeballer**](https://github.com/BishopFox/eyeballer) για να αναλύσετε όλα τα **στιγμιότυπα οθόνης** και να σας υποδείξει **ποια είναι πιθανό να περιέχουν ευπάθειες** και ποια όχι.

## <span class="translation-source-anchor" id="public-cloud-assets"></span>Στοιχεία δημόσιου νέφους

Για να εντοπίσετε πιθανά στοιχεία νέφους που ανήκουν σε μια εταιρεία, θα πρέπει να **ξεκινήσετε με μια λίστα λέξεων-κλειδιών που προσδιορίζουν την εταιρεία**. Για παράδειγμα, για μια εταιρεία κρυπτονομισμάτων μπορείτε να χρησιμοποιήσετε λέξεις όπως: `"crypto", "wallet", "dao", "<domain_name>", <"subdomain_names">`.

Θα χρειαστείτε επίσης λίστες λέξεων με **συνηθισμένες λέξεις που χρησιμοποιούνται στα buckets**:

- [https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt](https://raw.githubusercontent.com/cujanovic/goaltdns/master/words.txt)
- [https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt](https://raw.githubusercontent.com/infosec-au/altdns/master/words.txt)
- [https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt](https://raw.githubusercontent.com/jordanpotti/AWSBucketDump/master/BucketNames.txt)

Στη συνέχεια, με αυτές τις λέξεις θα πρέπει να δημιουργήσετε **παραλλαγές** (για περισσότερες πληροφορίες, δείτε τη [**Δεύτερη προσπάθεια DNS brute-force**](#second-dns-bruteforce-round)).

Με τις λίστες λέξεων που προκύπτουν, μπορείτε να χρησιμοποιήσετε εργαλεία όπως τα [**cloud_enum**](https://github.com/initstring/cloud_enum)**,** [**CloudScraper**](https://github.com/jordanpotti/CloudScraper)**,** το [**cloudlist**](https://github.com/projectdiscovery/cloudlist) **ή** το [**S3Scanner**](https://github.com/sa7mon/S3Scanner).

Να θυμάστε ότι, όταν αναζητάτε στοιχεία νέφους, θα πρέπει να **ψάχνετε για περισσότερα από τα buckets στο AWS**.

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-4"></span>**Αναζήτηση ευπαθειών**

Αν βρείτε πράγματα όπως **ανοιχτούς κάδους ή εκτεθειμένες cloud functions** , θα πρέπει να **αποκτήσετε πρόσβαση σε αυτά** και να δείτε τι σας προσφέρουν και αν μπορείτε να τα εκμεταλλευτείτε.

## <span class="translation-source-anchor" id="emails"></span>Email

Με τους **τομείς** και τους **υποτομείς** που περιλαμβάνονται στο πεδίο εφαρμογής, έχετε ουσιαστικά όλα όσα **χρειάζεστε για να αρχίσετε να αναζητάτε email**. Αυτά είναι τα **API** και τα **εργαλεία** που έχουν αποδειχθεί πιο αποτελεσματικά για τον εντοπισμό email μιας εταιρείας:

- [**theHarvester**](https://github.com/laramies/theHarvester) - με API
- API του [**https://hunter.io/**](https://hunter.io/) (δωρεάν έκδοση)
- API του [**https://app.snov.io/**](https://app.snov.io/) (δωρεάν έκδοση)
- API του [**https://minelead.io/**](https://minelead.io/) (δωρεάν έκδοση)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-5"></span>**Αναζήτηση ευπαθειών**

Τα email θα σας φανούν χρήσιμα αργότερα για να **επιχειρήσετε επίθεση brute-force σε συνδέσεις στον ιστό και υπηρεσίες ελέγχου ταυτότητας** (όπως το SSH). Επίσης, χρειάζονται για **επιθέσεις ηλεκτρονικού ψαρέματος**. Επιπλέον, αυτά τα API θα σας δώσουν ακόμη περισσότερες **πληροφορίες για το άτομο** πίσω από τη διεύθυνση email, κάτι χρήσιμο για την εκστρατεία ηλεκτρονικού ψαρέματος.

## <span class="translation-source-anchor" id="credential-leaks"></span>Διαρροές διαπιστευτηρίων

Με τους **τομείς,** τους **υποτομείς** και τα **email** , μπορείτε να αρχίσετε να αναζητάτε διαπιστευτήρια που διέρρευσαν στο παρελθόν και αντιστοιχούν σε αυτές τις διευθύνσεις email:

- [https://leak-lookup.com](https://leak-lookup.com/account/login)
- [https://www.dehashed.com/](https://www.dehashed.com/)

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-6"></span>**Αναζήτηση ευπαθειών**

Αν βρείτε **έγκυρα διαπιστευτήρια που έχουν διαρρεύσει** , πρόκειται για μια πολύ εύκολη επιτυχία.

## <span class="translation-source-anchor" id="secrets-leaks"></span>Διαρροές μυστικών

Οι διαρροές διαπιστευτηρίων σχετίζονται με παραβιάσεις εταιρειών, κατά τις οποίες **διέρρευσαν και πουλήθηκαν ευαίσθητες πληροφορίες**. Ωστόσο, οι εταιρείες μπορεί να έχουν επηρεαστεί από **άλλες διαρροές** , των οποίων οι πληροφορίες δεν περιλαμβάνονται σε αυτές τις βάσεις δεδομένων:

### <span class="translation-source-anchor" id="github-leaks"></span>Διαρροές στο GitHub

Διαπιστευτήρια και API ενδέχεται να έχουν διαρρεύσει στα **δημόσια αποθετήρια** της **εταιρείας** ή των **χρηστών** που εργάζονται σε αυτήν την εταιρεία στο GitHub.\
Μπορείτε να χρησιμοποιήσετε το **εργαλείο** [**Leakos**](https://github.com/carlospolop/Leakos) για να **κατεβάσετε** όλα τα **δημόσια αποθετήρια** ενός **οργανισμού** και των **προγραμματιστών** του και να εκτελέσετε το [**gitleaks**](https://github.com/gitleaks/gitleaks) σε αυτά αυτόματα.

Το **Leakos** μπορεί επίσης να χρησιμοποιηθεί για την εκτέλεση του **gitleaks** σε όλο το **κείμενο** που παρέχεται μέσω **URL** που του δίνονται, καθώς μερικές φορές **και οι ιστοσελίδες περιέχουν μυστικά**.

#### GitHub Dorks

Δείτε τη [σελίδα GitHub dorks και διαρροών](github-leaked-secrets.md) για πιθανά **GitHub dorks** προς αναζήτηση στον οργανισμό.

### <span class="translation-source-anchor" id="pastes-leaks"></span>Διαρροές σε Paste

Μερικές φορές οι επιτιθέμενοι ή απλώς οι εργαζόμενοι **δημοσιεύουν εταιρικό περιεχόμενο σε ιστότοπο επικόλλησης κειμένου**. Αυτό μπορεί να περιέχει ή να μην περιέχει **ευαίσθητες πληροφορίες**, αλλά έχει πολύ ενδιαφέρον να τις αναζητήσει κανείς.\
Μπορείτε να χρησιμοποιήσετε το εργαλείο [**Pastos**](https://github.com/carlospolop/Pastos) για να κάνετε αναζήτηση σε περισσότερους από 80 ιστότοπους επικόλλησης κειμένου ταυτόχρονα.

### <span class="translation-source-anchor" id="google-dorks"></span>Αναζητήσεις Google Dorks

Τα παλιά αλλά διαχρονικά Google dorks είναι πάντα χρήσιμα για να βρίσκετε **εκτεθειμένες πληροφορίες που δεν θα έπρεπε να βρίσκονται εκεί**. Το μόνο πρόβλημα είναι ότι η [**google-hacking-database**](https://www.exploit-db.com/google-hacking-database) περιέχει αρκετές **χιλιάδες** πιθανές αναζητήσεις, τις οποίες δεν μπορείτε να εκτελέσετε χειροκίνητα. Επομένως, μπορείτε να επιλέξετε τις 10 αγαπημένες σας ή να χρησιμοποιήσετε ένα **εργαλείο όπως το** [**Gorks**](https://github.com/carlospolop/Gorks) **για να τις εκτελέσετε όλες**.

_Σημειώστε ότι τα εργαλεία που επιχειρούν να εκτελέσουν ολόκληρη τη βάση δεδομένων μέσω του κανονικού προγράμματος περιήγησης Google δεν θα τελειώσουν ποτέ, καθώς η Google θα σας αποκλείσει πολύ, πολύ σύντομα._

### <span class="translation-source-anchor" id="looking-for-vulnerabilities-7"></span>**Αναζήτηση ευπαθειών**

Αν βρείτε **έγκυρα διαρρεύσαντα** διαπιστευτήρια ή διακριτικά API, πρόκειται για μια πολύ εύκολη επιτυχία.

## <span class="translation-source-anchor" id="public-code-vulnerabilities"></span>Ευπάθειες δημόσιου κώδικα

Αν διαπιστώσατε ότι η εταιρεία διαθέτει **κώδικα ανοιχτού κώδικα** , μπορείτε να τον **αναλύσετε** και να αναζητήσετε σε αυτόν **ευπάθειες** .

**Ανάλογα με τη γλώσσα** , υπάρχουν διάφορα **εργαλεία** που μπορείτε να χρησιμοποιήσετε· δείτε τη λίστα με τα [εργαλεία ελέγχου πηγαίου κώδικα](../../network-services-pentesting/pentesting-web/code-review-tools.md).

Υπάρχουν επίσης δωρεάν υπηρεσίες που σας επιτρέπουν να **σαρώνετε δημόσια αποθετήρια**, όπως:

- [**Snyk**](https://app.snyk.io/)

## <span class="translation-source-anchor" id="pentesting-web-methodology"></span>[**Μεθοδολογία ελέγχου διείσδυσης ιστού**](../../network-services-pentesting/pentesting-web/index.html)

Η **πλειονότητα των ευπαθειών** που εντοπίζουν οι κυνηγοί σφαλμάτων βρίσκεται μέσα σε **διαδικτυακές εφαρμογές**, οπότε σε αυτό το σημείο θα ήθελα να μιλήσω για μια **μεθοδολογία ελέγχου διαδικτυακών εφαρμογών**, και μπορείτε [**να βρείτε αυτές τις πληροφορίες εδώ**](../../network-services-pentesting/pentesting-web/index.html).

Θα ήθελα επίσης να αναφερθώ ειδικά στην ενότητα [**Εργαλεία ανοιχτού κώδικα για αυτοματοποιημένους σαρωτές ιστού**](../../network-services-pentesting/pentesting-web/index.html#automatic-scanners), καθώς, παρόλο που δεν πρέπει να περιμένετε να εντοπίσουν πολύ σοβαρές ευπάθειες, είναι χρήσιμο να τα ενσωματώσετε σε **ροές εργασιών, ώστε να συλλέξετε κάποιες αρχικές πληροφορίες για τον ιστό.**

## <span class="translation-source-anchor" id="recapitulation"></span>Ανακεφαλαίωση

> Συγχαρητήρια! Σε αυτό το σημείο έχετε ήδη ολοκληρώσει **όλη τη βασική απαρίθμηση**. Ναι, είναι βασική, επειδή μπορούν να γίνουν πολλά περισσότερα (θα δούμε κι άλλα κόλπα αργότερα).

Έχετε ήδη:

1. Εντοπίσει όλες τις **εταιρείες** που περιλαμβάνονται στο πεδίο εφαρμογής
2. Βρέθηκαν όλα τα **περιουσιακά στοιχεία** που ανήκουν στις εταιρείες (και εκτελέστε κάποια σάρωση ευπαθειών, αν περιλαμβάνεται στο πεδίο εφαρμογής)
3. Βρέθηκαν όλοι οι **τομείς** που ανήκουν στις εταιρείες
4. Βρέθηκαν όλοι οι **υποτομείς** των τομέων (υπάρχει κάποια κατάληψη υποτομέα;)
5. Βρέθηκαν όλες οι **διευθύνσεις IP** (από **CDN και όχι από CDN**) εντός του πεδίου εφαρμογής.
6. Βρέθηκαν όλοι οι **διακομιστές ιστού** και λήφθηκε ένα **στιγμιότυπο οθόνης** τους (υπάρχει κάτι περίεργο που αξίζει να εξεταστεί πιο διεξοδικά;)
7. Βρέθηκαν όλα τα **πιθανά περιουσιακά στοιχεία δημόσιου cloud** που ανήκουν στην εταιρεία.
8. **Email**, **διαρροές διαπιστευτηρίων** και **διαρροές μυστικών** που θα μπορούσαν να σας προσφέρουν **μια μεγάλη νίκη με μεγάλη ευκολία**.
9. **Δοκιμή διείσδυσης σε όλους τους ιστότοπους που βρήκατε**

## <span class="translation-source-anchor" id="full-recon-automatic-tools"></span>**Πλήρως αυτοματοποιημένα εργαλεία αναγνώρισης**

Υπάρχουν διάφορα εργαλεία που εκτελούν μέρος των προτεινόμενων ενεργειών σε ένα δεδομένο πεδίο εφαρμογής.

- [**https://github.com/yogeshojha/rengine**](https://github.com/yogeshojha/rengine)
- [**https://github.com/j3ssie/Osmedeus**](https://github.com/j3ssie/Osmedeus)
- [**https://github.com/six2dez/reconftw**](https://github.com/six2dez/reconftw)
- [**https://github.com/hackerspider1/EchoPwn**](https://github.com/hackerspider1/EchoPwn) - Λίγο παλιό και δεν ενημερώνεται



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Jason Haddix – Η μεθοδολογία του κυνηγού σφαλμάτων, έκδοση 4.0: Αναγνώριση](https://www.youtube.com/watch?v=p4JgIu1mceI)
- [2] [0xdf – HTB: Φύλακας](https://0xdf.gitlab.io/2026/02/28/htb-guardian.html)
- [3] [Aaron Ringo (Bishop Fox) – Σχετικά με τα favicon: από τα εικονίδια του προγράμματος περιήγησης έως την ευφυΐα επιφάνειας επίθεσης](https://bishopfox.com/blog/on-favicons-from-browser-icons-to-attack-surface-intelligence)
- [4] [BishopFox/Favicons](https://github.com/BishopFox/Favicons)
- [5] [Devansh Batham (@Asm0d3us) – Αξιοποίηση του favicon.ico για BugBounties, OSINT και πολλά ακόμη](https://medium.com/@Asm0d3us/weaponizing-favicon-ico-for-bugbounties-osint-and-what-not-ace3c214e139)
- [6] [Arseniy Sharoglazov – Εντοπισμός τομέων μέσω επίθεσης χρονικής συσχέτισης στο Certificate Transparency](https://swarm.ptsecurity.com/discovering-domains-via-a-time-correlation-attack)
- [7] [Kieran Miyamoto (kmsec.uk) – Παθητική κατάληψη: Αποκάλυψη (και προσομοίωση) μιας δαπανηρής εκστρατείας κατάληψης υποτομέων](https://kmsec.uk/blog/passive-takeover/)
- [8] [cramppet – Regulator: Μια μοναδική μέθοδος απαρίθμησης υποτομέων](https://cramppet.github.io/regulator/index.html)
- [9] [Carlos Polop – Πλήρης ροή εργασιών εντοπισμού υποτομέων, Μέρος 1](https://trickest.com/blog/full-subdomain-discovery-using-workflow/)
- [10] [Carlos Polop – Πλήρης εντοπισμός υποτομέων με brute force μέσω αυτοματοποιημένης ροής εργασιών Trickest, Μέρος 2](https://trickest.com/blog/full-subdomain-brute-force-discovery-using-workflow/)
- [11] [InfoSecMatter – στιγμιότυπο οθόνης εξόδου favihash](https://www.infosecmatter.com/wp-content/uploads/2020/07/favihash.jpg)
{{#include ../../banners/hacktricks-training.md}}
