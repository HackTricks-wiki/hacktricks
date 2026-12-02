# <span class="translation-source-anchor" id="shadow-credentials"></span>Διαπιστευτήρια σκιάς

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Εισαγωγή <a href="#3f17" id="3f17"></a>

**Δείτε την αρχική ανάρτηση για [όλες τις πληροφορίες σχετικά με αυτήν την τεχνική](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Συνοπτικά, ο έλεγχος του **`msDS-KeyCredentialLink`** ενός χρήστη ή υπολογιστή μπορεί να επιτρέψει σε έναν εισβολέα να προσθέσει ένα διαπιστευτήριο κλειδιού, να πιστοποιηθεί ως το συγκεκριμένο αντικείμενο με PKINIT και —όταν ο KDC και ο λογαριασμός υποστηρίζουν τις απαραίτητες ροές— να χρησιμοποιήσει το εισιτήριο που προκύπτει με `S4U2Self`/user-to-user για να ανακτήσει το NT hash του αντικειμένου.<sup>[[1]](#references)</sup>

Στην ανάρτηση περιγράφεται μια μέθοδος για τη ρύθμιση **διαπιστευτηρίων πιστοποίησης με δημόσιο-ιδιωτικό κλειδί**, ώστε να αποκτηθεί ένα μοναδικό **εισιτήριο υπηρεσίας** που περιλαμβάνει το NTLM hash του στόχου. Αυτή η διαδικασία περιλαμβάνει το κρυπτογραφημένο NTLM_SUPPLEMENTAL_CREDENTIAL μέσα στο Privilege Attribute Certificate (PAC), το οποίο μπορεί να αποκρυπτογραφηθεί.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="προϋποθέσεις"></span><span class="translation-source-anchor" id="requirements"></span>Απαιτήσεις

Για να εφαρμοστεί αυτή η τεχνική, πρέπει να πληρούνται ορισμένες προϋποθέσεις:<sup>[[1]](#references)</sup>

- Απαιτείται τουλάχιστον ένας Domain Controller με Windows Server 2016.
- Στον Domain Controller πρέπει να είναι εγκατεστημένο ένα ψηφιακό πιστοποιητικό ελέγχου ταυτότητας διακομιστή.
- Το σχήμα του καταλόγου πρέπει να περιλαμβάνει το `msDS-KeyCredentialLink`· οι πρακτικές απαιτήσεις πλατφόρμας που περιγράφονται στην έρευνα είναι ένας DC με Windows Server 2016 ή νεότερη έκδοση και ένα πιστοποιητικό με δυνατότητα PKINIT στον KDC. Επαληθεύστε το σχήμα και τον συνδυασμό DC του τομέα αντί να υποθέσετε ότι η ετικέτα λειτουργικού επιπέδου του τομέα καθορίζει από μόνη της αν είναι εφικτή η εκμετάλλευση.
- Απαιτείται λογαριασμός με εκχωρημένα δικαιώματα τροποποίησης του χαρακτηριστικού msDS-KeyCredentialLink του αντικειμένου-στόχου.

## <span class="translation-source-anchor" id="abuse"></span>Κατάχρηση

Η κατάχρηση του Key Trust για αντικείμενα υπολογιστών περιλαμβάνει βήματα πέρα από την απόκτηση ενός Ticket Granting Ticket (TGT) και του NTLM hash. Οι επιλογές περιλαμβάνουν:<sup>[[1]](#references)</sup>

1. Δημιουργία ενός **RC4 silver ticket** για δράση ως προνομιούχοι χρήστες στον προοριζόμενο κεντρικό υπολογιστή.
2. Χρήση του TGT με **S4U2Self** για την πλαστοπροσωπία **προνομιούχων χρηστών**, κάτι που απαιτεί τροποποιήσεις στο εισιτήριο υπηρεσίας, ώστε να προστεθεί μια κλάση υπηρεσίας στο όνομα της υπηρεσίας.

Ένα σημαντικό πλεονέκτημα της κατάχρησης του Key Trust είναι ότι περιορίζεται στο ιδιωτικό κλειδί που έχει δημιουργήσει ο εισβολέας, αποφεύγοντας την ανάθεση σε δυνητικά ευάλωτους λογαριασμούς και χωρίς να απαιτείται η δημιουργία λογαριασμού υπολογιστή, ο οποίος θα μπορούσε να είναι δύσκολο να αφαιρεθεί.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Εργαλεία

### [**Whisker**](https://github.com/eladshamir/Whisker)

Το Whisker χρησιμοποιεί το DSInternals για να χειρίζεται το `msDS-KeyCredentialLink` από C#. Το Whisker και το αντίστοιχο εργαλείο του σε Python, **pyWhisker**, υποστηρίζουν την προσθήκη, την εμφάνιση, την αφαίρεση και την εκκαθάριση διαπιστευτηρίων κλειδιού.<sup>[[2]](#references)[[4]](#references)</sup>

Οι λειτουργίες του **Whisker** περιλαμβάνουν:

- **Add**: Δημιουργεί ένα ζεύγος κλειδιών και προσθέτει ένα διαπιστευτήριο κλειδιού.
- **List**: Εμφανίζει όλες τις εγγραφές διαπιστευτηρίων κλειδιού.
- **Remove**: Διαγράφει ένα καθορισμένο διαπιστευτήριο κλειδιού.
- **Clear**: Διαγράφει όλα τα διαπιστευτήρια κλειδιού, ενδέχεται να διαταράξει τη νόμιμη χρήση του WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

Το pyWhisker φέρνει τη ροή εργασίας σε **συστήματα τύπου UNIX** με τα Impacket και PyDSInternals, συμπεριλαμβανομένων των λειτουργιών καταχώρισης/προσθήκης/αφαίρεσης και εισαγωγής/εξαγωγής JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

Το ShadowSpray απαριθμεί αντικείμενα τομέα στα οποία ο χειριστής έχει δικαιώματα όπως `GenericWrite`/`GenericAll`, επιχειρεί να προσθέσει διαπιστευτήρια κλειδιού σε μεγάλη κλίμακα και περιλαμβάνει λειτουργίες εκκαθάρισης/αναδρομής. Η μαζική χρήση είναι διαταρακτική και conspicuous· χρησιμοποιείτε ρητούς στόχους και διατηρείτε κάθε DeviceID που προστέθηκε για ακριβή αφαίρεση.<sup>[[3]](#references)</sup>

Το ADWS μπορεί να μεταφέρει την εγγραφή διαπιστευτηρίων κλειδιού όταν φιλτράρεται το άμεσο LDAP. Δείτε τη [ροή εργασίας SOAPy ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Shadow Credentials: Κατάχρηση της αντιστοίχισης λογαριασμών Key Trust για κατάληψη λογαριασμού](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Εργαλείο για κατάληψη λογαριασμών AD μέσω χειρισμού του msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Εργαλείο για μαζική χρήση Shadow Credentials σε έναν τομέα](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Έκδοση σε Python του εργαλείου Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Μετά την εκμετάλλευση](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
