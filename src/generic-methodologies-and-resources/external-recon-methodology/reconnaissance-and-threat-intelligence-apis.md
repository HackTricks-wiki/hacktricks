# <span class="translation-source-anchor" id="reconnaissance-and-threat-intelligence-apis"></span>API αναγνώρισης και πληροφοριών απειλών

{{#include ../../banners/hacktricks-training.md}}

Αυτές οι υπηρεσίες υποστηρίζουν ροές εργασιών αναγνώρισης, αξιολόγησης φήμης, παραβιάσεων ή εμπλουτισμού δεδομένων. Τα API, τα όρια χρήσης, οι τιμές και οι επιτρεπόμενες χρήσεις τους αλλάζουν συχνά· επιβεβαιώστε την τρέχουσα τεκμηρίωση του παρόχου και την εξουσιοδότηση της έρευνας πριν στείλετε αναγνωριστικά πελατών ή ευαίσθητα δεδομένα. Για την ακολουθία εντοπισμού στοιχείων, δείτε τη [Μεθοδολογία εξωτερικής αναγνώρισης](README.md).

## <span class="translation-source-anchor" id="project-honey-pot-1"></span>[Πρόγραμμα Honey Pot](https://www.projecthoneypot.org/) <sup>[[1]](#references)</sup>

Ελέγξτε αν μια διεύθυνση IP έχει συσχετιστεί με ύποπτη ή κακόβουλη δραστηριότητα. Η πρόσβαση ενδέχεται να απαιτεί λογαριασμό ή κλειδί API.

## [**BotScout**](https://botscout.com/api.htm) <sup>[[2]](#references)</sup>

Ελέγξτε αν μια διεύθυνση IP, ένα όνομα χρήστη ή μια διεύθυνση email έχει συσχετιστεί με αυτοματοποιημένη εγγραφή λογαριασμών ή άλλη αναφερθείσα δραστηριότητα bot.

## [Hunter](https://hunter.io/) <sup>[[3]](#references)</sup>

Βρείτε και επαληθεύστε επαγγελματικές διευθύνσεις email και μοτίβα επικοινωνίας που σχετίζονται με τομείς. Ελέγξτε το τρέχον πρόγραμμα για τα όρια αιτημάτων και τις επιτρεπόμενες χρήσεις.

## [AlienVault OTX](https://otx.alienvault.com/api) <sup>[[4]](#references)</sup>

Αναζητήστε δείκτες πληροφοριών απειλών και δραστηριότητες που σχετίζονται με διευθύνσεις IP και τομείς.

## [Clearbit](https://dashboard.clearbit.com/) <sup>[[5]](#references)</sup>

Εμπλουτίστε μια διεύθυνση email, έναν τομέα ή μια εταιρεία με διαθέσιμα επιχειρηματικά δεδομένα ή δεδομένα προφίλ. Η κάλυψη, η πρόσβαση και οι περιορισμοί απορρήτου εξαρτώνται από το τρέχον προϊόν και πρόγραμμα.

## [BuiltWith](https://builtwith.com/) <sup>[[6]](#references)</sup>

Εντοπίστε τεχνολογίες που έχουν παρατηρηθεί σε ιστότοπους και λάβετε ιστορικά δεδομένα ή δεδομένα σχέσεων, εφόσον το επιτρέπει το επιλεγμένο πρόγραμμα.

## [FraudGuard](https://fraudguard.io/) <sup>[[7]](#references)</sup>

Ελέγξτε αν μια διεύθυνση IP σχετίζεται με ύποπτη ή κακόβουλη δραστηριότητα. Επιβεβαιώστε τα τρέχοντα προγράμματα και όρια API.

## [FortiGuard](https://fortiguard.com/) <sup>[[8]](#references)</sup>

Αναζητήστε την κατηγοριοποίηση και τις πληροφορίες απειλών του FortiGuard για τομείς, URL ή διευθύνσεις IP. Η διαθεσιμότητα διαφέρει ανά υπηρεσία.

## [SpamCop](https://www.spamcop.net/) <sup>[[9]](#references)</sup>

Ελέγξτε αν μια διεύθυνση IP περιλαμβάνεται σε λίστα για αναφερθείσα δραστηριότητα ανεπιθύμητης αλληλογραφίας.

## [myWOT](https://www.mywot.com/) <sup>[[10]](#references)</sup>

Λάβετε τη φήμη ενός τομέα με βάση την κοινότητα της υπηρεσίας και άλλα σήματα.

## [IPinfo](https://ipinfo.io/) <sup>[[11]](#references)</sup>

Λάβετε γεωγραφικά δεδομένα, ASN, πληροφορίες οργανισμού και σχετικά μεταδεδομένα για μια διεύθυνση IP. Ελέγξτε το τρέχον πρόγραμμα για τα όρια χρήσης.

## [SecurityTrails](https://securitytrails.com/app/account) <sup>[[12]](#references)</sup>

Αυτή η πλατφόρμα παρέχει πληροφορίες για DNS και υποδομές, όπως ιστορικές επιλύσεις, τομείς που σχετίζονται με IP ή διακομιστές ονομάτων, καθώς και σχετικές εγγραφές. Τα ιστορικά δεδομένα DNS ενδέχεται να αποκαλύψουν μια προηγούμενη διεύθυνση προέλευσης, αλλά δεν παρακάμπτουν αξιόπιστα ένα CDN και πρέπει να επαληθεύονται.

## [FullContact](https://www.fullcontact.com/) <sup>[[13]](#references)</sup>

Εμπλουτίστε μια διεύθυνση email, έναν τομέα ή μια επωνυμία εταιρείας με διαθέσιμα στοιχεία ταυτότητας και επιχειρηματικά χαρακτηριστικά. Χειριστείτε τα προσωπικά δεδομένα σύμφωνα με τις απαιτήσεις εξουσιοδότησης και προστασίας προσωπικών δεδομένων.

## <span class="translation-source-anchor" id="riskiq--microsoft-defender-threat-intelligence-legacy-transition-14"></span>RiskIQ / Microsoft Defender Threat Intelligence (μετάβαση από παλαιότερη υπηρεσία) <sup>[[14]](#references)</sup>

Οι δυνατότητες του RiskIQ PassiveTotal μεταφέρθηκαν στο Microsoft Defender Threat Intelligence. Η πρόσβαση στο προϊόν, τα API και οι διατηρούμενες λειτουργίες έχουν αλλάξει, επομένως συμβουλευτείτε την τρέχουσα τεκμηρίωση της Microsoft αντί να βασίζεστε σε παλαιότερες πληροφορίες για το PassiveTotal.

## [Intelligence X](https://intelx.io/) <sup>[[15]](#references)</sup>

Αναζητήστε τομείς, διευθύνσεις IP και email, καθώς και ευρετηριασμένα ιστορικά δεδομένα ή δεδομένα από διαρροές, σύμφωνα με τους ελέγχους πρόσβασης της υπηρεσίας.

## <span class="translation-source-anchor" id="ibm-x-force-exchange-16"></span>[Ανταλλαγή IBM X-Force](https://exchange.xforce.ibmcloud.com/) <sup>[[16]](#references)</sup>

Αναζητήστε διευθύνσεις IP και άλλους δείκτες για δεδομένα πληροφοριών απειλών και φήμης.

## [GreyNoise](https://viz.greynoise.io/) <sup>[[17]](#references)</sup>

Αναζητήστε διευθύνσεις IP ή εύρη διευθύνσεων για παρατηρήσεις σαρώσεων στο διαδίκτυο και συνήθους δραστηριότητας υπηρεσιών. Ελέγξτε τους τρέχοντες όρους δοκιμαστικής και κοινοτικής πρόσβασης.

## [Shodan](https://www.shodan.io/) <sup>[[18]](#references)</sup>

Λάβετε πληροφορίες για σαρώσεις στο διαδίκτυο και υπηρεσίες μιας διεύθυνσης IP, ενός κεντρικού υπολογιστή ή ενός ερωτήματος αναζήτησης. Η πρόσβαση στο API εξαρτάται από το πρόγραμμα του λογαριασμού.

## [Censys](https://censys.io/) <sup>[[19]](#references)</sup>

Αναζητήστε σύνολα δεδομένων για κεντρικούς υπολογιστές, πιστοποιητικά, τομείς και υπηρεσίες διαδικτύου· το μοντέλο δεδομένων και η κάλυψή του διαφέρουν από εκείνα του Shodan.

## <span class="translation-source-anchor" id="grayhatwarfare-bucket-search-20"></span>[Αναζήτηση κάδων GrayHatWarfare](https://buckets.grayhatwarfare.com/) <sup>[[20]](#references)</sup>

Αναζητήστε με λέξεις-κλειδιά στο ευρετήριο του παρόχου, το οποίο περιλαμβάνει δημόσια παρατηρημένα αντικείμενα και κάδους αποθήκευσης στο cloud.

## [DeHashed](https://www.dehashed.com/data) <sup>[[21]](#references)</sup>

Αναζητήστε ευρετηριασμένα δεδομένα παραβιάσεων για διευθύνσεις email, ονόματα χρηστών, τομείς και σχετικές εγγραφές. Χρησιμοποιήστε την υπηρεσία μόνο με εξουσιοδότηση και αποφύγετε την άσκοπη έκθεση δεδομένων παραβιάσεων.

## [psbdmp](https://psbdmp.ws/) <sup>[[22]](#references)</sup>

Αναζητήστε ευρετηριασμένο περιεχόμενο αναρτήσεων για εμφανίσεις μιας διεύθυνσης email ή άλλου όρου. Επαληθεύστε ότι η υπηρεσία εξακολουθεί να είναι διαθέσιμη προτού την ενσωματώσετε.

## [EmailRep](https://emailrep.io/key) <sup>[[23]](#references)</sup>

Ανάκτηση σημάτων φήμης και κινδύνου για μια διεύθυνση email.

## <span class="translation-source-anchor" id="ghostproject-historical-24"></span>GhostProject (ιστορική υπηρεσία) <sup>[[24]](#references)</sup>

Ιστορικά διαφημιζόταν ως υπηρεσία αναζήτησης σε διαρρεύσαντα δεδομένα email/κωδικών πρόσβασης. Αντιμετωπίστε τη χρήση της υπηρεσίας από τρίτο μέρος ως υψηλού κινδύνου και επαληθεύστε τη διαθεσιμότητα, τη νομιμότητα και την εξουσιοδότηση πριν από τη χρήση.

## <span class="translation-source-anchor" id="binaryedge-discontinued-25"></span>BinaryEdge (διακοπείσα υπηρεσία) <sup>[[25]](#references)</sup>

Προσέφερε δεδομένα σάρωσης του διαδικτύου, έκθεσης και πληροφοριών απειλών για διευθύνσεις IP και σχετικά στοιχεία. Ο ιστότοπός της πλέον ανακατευθύνει σε ανακοίνωση μετάβασης της Coalition και το API απορρίπτει αιτήματα, επομένως θεωρήστε την μη διαθέσιμη.

## <span class="translation-source-anchor" id="have-i-been-pwned-26"></span>[Έχω παραβιαστεί](https://haveibeenpwned.com/) <sup>[[26]](#references)</sup>

Ελέγξτε αν μια διεύθυνση email ή ένας επαληθευμένος τομέας εμφανίζεται σε γνωστές παραβιάσεις. Η ξεχωριστή υπηρεσία Pwned Passwords ελέγχει κατακερματισμούς κωδικών πρόσβασης βάσει προθέματος· **δεν** αποκαλύπτει κωδικούς πρόσβασης σε απλό κείμενο.

## <span class="translation-source-anchor" id="have-i-been-ransomed-33"></span>[Έχω πέσει θύμα εκβιασμού με ransomware;](https://haveibeenransom.com/) <sup>[[33]](#references)</sup>

Ελέγξτε αν μια διεύθυνση email, ένας αριθμός τηλεφώνου, ένα όνομα χρήστη ή ένας τομέας εμφανίζεται σε δεδομένα διαρροών ransomware, αρχεία καταγραφής infostealer ή παραβιάσεις δεδομένων. Για το API απαιτείται το προσωπικό token που συνοδεύει ένα πρόγραμμα επί πληρωμή, το οποίο αποστέλλεται ως `Authorization: Bearer <token>`.

## <span class="translation-source-anchor" id="breach-house-34"></span>[Οίκος Παραβιάσεων](https://breach.house/) <sup>[[34]](#references)</sup>

Αναζητήστε αναρτήσεις σχετικά με ransomware και παραβιάσεις δεδομένων, που συλλέγονται από ιστότοπους διαρροών, μαζί με την πηγή και την ημερομηνία εντοπισμού κάθε ανάρτησης. Η πρόσβαση στο API περιλαμβάνεται στο πρόγραμμα Professional· το token τοποθετείται στο `Authorization: Bearer <token>` ή στην κεφαλίδα `X-API-Key`.

### [IP2Location.io](https://www.ip2location.io/) <sup>[[27]](#references)</sup>

Ανάκτηση γεωεντοπισμού IP, κέντρου δεδομένων, ASN, διακομιστή μεσολάβησης/VPN και συναφών πεδίων εμπλουτισμού. Τα όρια χρήσης εξαρτώνται από το τρέχον πρόγραμμα.

### [IPQuery.io](https://www.ipquery.io/) <sup>[[28]](#references)</sup>
Γεωεντοπισμός IP και εμπλουτισμός προσανατολισμένος σε OSINT με επιλεγμένα σημεία δεδομένων. Ελέγξτε τους τρέχοντες όρους για εμπορική χρήση.

### [NetAPI](https://netapi.com/) <sup>[[32]](#references)</sup>
Αναζητήστε έναν τομέα (καταχωρητής, ημερομηνίες καταχώρισης και λήξης, διακομιστές ονομάτων, IP φιλοξενίας και χώρα) ή μια διεύθυνση IP (τους άλλους τομείς που φιλοξενούνται σε αυτήν) και ελέγξτε αν ένας τομέας ή μια IP περιλαμβάνεται στις δωρεάν λίστες παραβιασμένων στοιχείων: τομείς ηλεκτρονικού «ψαρέματος» και κακόβουλου λογισμικού που έχει οδηγηθεί σε sinkhole, καθώς και διευθύνσεις που επιτέθηκαν στους αισθητήρες honeypot της τις τελευταίες 48 ώρες. Οι αναζητήσεις μέσω ιστού και το API ελέγχου παραβιασμένων στοιχείων δεν απαιτούν λογαριασμό· η πρόσβαση API στις αναζητήσεις απαιτεί πρόγραμμα επί πληρωμή.


Το [DNSDumpster](https://dnsdumpster.com/) παρέχει αποτελέσματα αναγνώρισης DNS.<sup>[[29]](#references)</sup>

Το [Netcraft](https://www.netcraft.com/) παρέχει πληροφορίες για ιστότοπους, φιλοξενία και υποδομές διαδικτύου.<sup>[[30]](#references)</sup>

Το [NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/) παρέχει διαδικτυακό περιβάλλον για την ανακάλυψη υποτομέων.<sup>[[31]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Έργο Honey Pot](https://www.projecthoneypot.org/)
- [2] [BotScout API](https://botscout.com/api.htm)
- [3] [Hunter API](https://hunter.io/api-documentation)
- [4] [API του AlienVault OTX](https://otx.alienvault.com/api)
- [5] [Clearbit](https://dashboard.clearbit.com/)
- [6] [BuiltWith](https://builtwith.com/)
- [7] [FraudGuard](https://fraudguard.io/)
- [8] [FortiGuard Labs](https://www.fortiguard.com/)
- [9] [SpamCop](https://www.spamcop.net/)
- [10] [Ιστός εμπιστοσύνης](https://www.mywot.com/)
- [11] [IPinfo](https://ipinfo.io/)
- [12] [SecurityTrails](https://securitytrails.com/)
- [13] [FullContact](https://www.fullcontact.com/)
- [14] [Πληροφορίες απειλών του Microsoft Defender](https://learn.microsoft.com/en-us/defender/threat-intelligence/what-is-microsoft-defender-threat-intelligence-defender-ti)
- [15] [Intelligence X](https://intelx.io/)
- [16] [Ανταλλαγή IBM X-Force](https://exchange.xforce.ibmcloud.com/)
- [17] [GreyNoise](https://www.greynoise.io/)
- [18] [Shodan](https://www.shodan.io/)
- [19] [Censys](https://censys.com/)
- [20] [GrayHatWarfare](https://buckets.grayhatwarfare.com/)
- [21] [DeHashed](https://www.dehashed.com/)
- [22] [psbdmp](https://psbdmp.ws/)
- [23] [EmailRep](https://emailrep.io/)
- [24] [Έρευνα του Cornell — Πρωτόκολλα για τον έλεγχο παραβιασμένων διαπιστευτηρίων (περιλαμβάνει το GhostProject)](https://rist.tech.cornell.edu/papers/c3.pdf)
- [25] [BinaryEdge](https://www.binaryedge.io/)
- [26] [Έχω παραβιαστεί API](https://haveibeenpwned.com/API/v3)
- [27] [IP2Location.io](https://www.ip2location.io/)
- [28] [IPQuery](https://www.ipquery.io/)
- [29] [DNSDumpster](https://dnsdumpster.com/)
- [30] [Netcraft](https://www.netcraft.com/)
- [31] [Εύρεση υποτομέων NMMapper](https://www.nmmapper.com/sys/tools/subdomainfinder/)
- [32] [Τεκμηρίωση API NetAPI](https://netapi.com/help/api/)
- [33] [Έχει υποκλαπεί ο κωδικός μου; API](https://haveibeenransom.com/howapi)
- [34] [Τεκμηρίωση API του Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
