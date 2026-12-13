# <span class="translation-source-anchor" id="database-leaks"></span>Διαρροές βάσεων δεδομένων

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="data-breach-search-engines"></span>Μηχανές αναζήτησης για παραβιάσεις δεδομένων

Για πρόσβαση μέσω API και επιφυλάξεις ανά υπηρεσία κατά την αναζήτηση δεδομένων παραβιάσεων ή φήμης, δείτε τον [Κατάλογο API Αναγνώρισης και Πληροφοριών Απειλών](reconnaissance-and-threat-intelligence-apis.md).

- [GreyNoise Visualizer](https://viz.greynoise.io/) - Αναζητήστε IP και CIDR και εξετάστε τη δραστηριότητα σαρωτών με βάση ετικέτες, CVE και μεταδεδομένα.<sup>[[1]](#references)</sup>
- [DeHashed](https://www.dehashed.com/) - Αναζητήστε εκτεθειμένα δεδομένα με ονόματα χρηστών, διευθύνσεις email, διευθύνσεις IP και άλλα κριτήρια· διατίθενται επίσης παρακολούθηση και API.<sup>[[2]](#references)</sup>
- [Have I Been Pwned?](https://haveibeenpwned.com/) - Ελέγξτε αν μια διεύθυνση email εμφανίζεται σε γνωστές παραβιάσεις δεδομένων ή σε αρχεία paste· διατίθενται επίσης ειδοποιήσεις και API.<sup>[[3]](#references)</sup>
- [ScamSearch](https://scamsearch.io/) - Αναζητήστε αναφορές απατεώνων με βάση την εικόνα προφίλ, το email, το όνομα χρήστη, τον αριθμό τηλεφώνου, τη διεύθυνση κρυπτονομίσματος ή τον ιστότοπο.<sup>[[4]](#references)</sup>
- [Intelligence X](https://intelx.io/) - Αναζητήστε κριτήρια όπως διευθύνσεις email, τομείς, URL, IP και CIDR σε ευρετηριασμένες πηγές.<sup>[[5]](#references)</sup>
- [SpyCloud](https://spycloud.com/check-your-exposure/) - Ελέγξτε αν ένα εταιρικό email ή ένας τομέας έχει εκτεθειμένα διαπιστευτήρια, ταυτότητες μολυσμένες από infostealer και κλεμμένα cookie περιόδων σύνδεσης.<sup>[[6]](#references)</sup>
- [WeLeakInfo](https://weleakinfo.io/) - Αναζητήστε βάσεις δεδομένων που έχουν διαρρεύσει χρησιμοποιώντας τομείς, ονόματα, email, αναγνωριστικά, τηλέφωνα, IP, URL ή κατακερματισμούς.<sup>[[7]](#references)</sup>
- [BreachDirectory](https://breachdirectory.org/) - Ελέγξτε αν το email ή το όνομα χρήστη σας έχει παραβιαστεί.
- [LeakCheck](https://leakcheck.io/) - Αναζητήστε εκτεθειμένα δεδομένα email, ονόματος χρήστη, τηλεφώνου, κατακερματισμού ή τομέα και παρακολουθήστε νέες καταχωρίσεις.<sup>[[8]](#references)</sup>
- [Findemail.io](https://findemail.io/) - Βρείτε διευθύνσεις email για μια συγκεκριμένη εταιρεία.
- [Library of Leaks](https://search.libraryofleaks.org/) - Αναζητήστε δημόσια έγγραφα, εταιρείες και άτομα, συμπεριλαμβανομένων συνόλων δεδομένων από διαρροές.<sup>[[9]](#references)</sup>
- [LeakRadar](https://leakradar.io/) - Αναζητήστε διαπιστευτήρια που έχουν διαρρεύσει με βάση email, τομέα ή ακατέργαστη συμβολοσειρά και παρακολουθήστε νέες εκθέσεις.<sup>[[10]](#references)</sup>
- [InfoStealers](https://infostealers.info/en/info) - Αναζητήστε αρχεία καταγραφής infostealer από μολυσμένες συσκευές και παρακολουθήστε νέα δεδομένα.<sup>[[11]](#references)</sup>
- [Leak-Lookup](https://leak-lookup.com/) - Αναζητήστε σε παραβιάσεις δεδομένων και παρακολουθήστε την έκθεση διαπιστευτηρίων.<sup>[[12]](#references)</sup>
- [Scylla.so](https://scylla.so/) - Μηχανή αναζήτησης παραβιάσεων βάσεων δεδομένων, με περιεχόμενο από την κοινότητα.
- [Leaked.domains](https://leaked.domains/) - Αναζητήστε διαπιστευτήρια που έχουν διαρρεύσει και σχετικά αρχεία με βάση τον τομέα, το email, το όνομα χρήστη, τον κωδικό πρόσβασης, την IP και άλλα κριτήρια.<sup>[[13]](#references)</sup>
- [WhiteIntel](https://whiteintel.io/) - Παρακολουθήστε δραστηριότητα στον σκοτεινό ιστό, διαρροές διαπιστευτηρίων, δεδομένα infostealer και αναφορές σε επωνυμίες.<sup>[[14]](#references)</sup>
- [PSBDMP](https://psbdmp.ws/) - Πλατφόρμα αναζήτησης και παρακολούθησης αρχείων dump του Pastebin.
- [Have I Been Ransomed?](https://haveibeenransom.com/) - Ελέγξτε αν μια διεύθυνση email, ένας αριθμός τηλεφώνου, ένα όνομα χρήστη ή ένας τομέας εμφανίζεται σε δεδομένα διαρροών ransomware, αρχεία καταγραφής stealer ή παραβιάσεις δεδομένων· διατίθεται επίσης API.<sup>[[16]](#references)</sup>
- [Breach House](https://breach.house/) - Αναζητήστε αναρτήσεις για ransomware και παραβιάσεις δεδομένων που συλλέχθηκαν από ιστότοπους διαρροών, μαζί με την πηγή και την ημερομηνία εντοπισμού κάθε ανάρτησης· διατίθεται επίσης API.<sup>[[17]](#references)</sup>

## <span class="translation-source-anchor" id="tools-to-enumerate-data-leaks"></span>Εργαλεία για την καταγραφή διαρροών δεδομένων

- [Leaker](https://github.com/vflame6/leaker) - CLI παθητικού εντοπισμού διαρροών που αναζητά σε πολλαπλές διαδικτυακές πηγές με βάση email, όνομα χρήστη, τομέα, λέξη-κλειδί ή αριθμό τηλεφώνου.<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Χρήση του GreyNoise Visualizer](https://docs.greynoise.io/docs/using-the-greynoise-visualizer)
- [2] [DeHashed](https://www.dehashed.com/)
- [3] [Έχω παραβιαστεί](https://haveibeenpwned.com/)
- [4] [Παγκόσμια βάση δεδομένων απατεώνων - ScamSearch](https://scamsearch.io/)
- [5] [Intelligence X](https://intelx.io/)
- [6] [Ελέγξτε την έκθεσή σας - SpyCloud](https://spycloud.com/check-your-exposure/)
- [7] [WeLeakInfo](https://weleakinfo.io/)
- [8] [Μηχανή αναζήτησης παραβιάσεων δεδομένων - LeakCheck](https://leakcheck.io/)
- [9] [Βιβλιοθήκη διαρροών](https://search.libraryofleaks.org/)
- [10] [LeakRadar](https://leakradar.io/)
- [11] [OSINT InfoStealers.Info](https://infostealers.info/en/info)
- [12] [Leak-Lookup - Μηχανή αναζήτησης παραβιάσεων δεδομένων](https://leak-lookup.com/)
- [13] [Leaked.Domains - Καθολική αναζήτηση](https://leaked.domains/)
- [14] [WhiteIntel - Πλατφόρμα πληροφοριών και παρακολούθησης του dark web](https://whiteintel.io/)
- [15] [vflame6/leaker](https://github.com/vflame6/leaker)
- [16] [Έχω πέσει θύμα ransomware;](https://haveibeenransom.com/howapi)
- [17] [Τεκμηρίωση API του Breach House](https://breach.house/docs)

{{#include ../../banners/hacktricks-training.md}}
