# Shadow Credentials

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="intro"></span>Εισαγωγή <a href="#3f17" id="3f17"></a>

**Δείτε την αρχική δημοσίευση για [όλες τις πληροφορίες σχετικά με αυτή την τεχνική](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).**<sup>[[1]](#references)</sup>

Συνοπτικά, ο έλεγχος του **`msDS-KeyCredentialLink`** ενός χρήστη ή υπολογιστή μπορεί να επιτρέψει σε έναν επιτιθέμενο να προσθέσει ένα key credential, να πραγματοποιήσει αυθεντικοποίηση ως αυτό το αντικείμενο με PKINIT και —όταν το KDC και ο λογαριασμός υποστηρίζουν τις απαραίτητες διαδικασίες— να χρησιμοποιήσει το ticket που προκύπτει με `S4U2Self`/user-to-user για να ανακτήσει το NT hash του αντικειμένου.<sup>[[1]](#references)</sup>

Η δημοσίευση περιγράφει μια μέθοδο ρύθμισης **διαπιστευτηρίων αυθεντικοποίησης με ζεύγος δημόσιου-ιδιωτικού κλειδιού** για την απόκτηση ενός μοναδικού **Service Ticket** που περιλαμβάνει το NTLM hash του στόχου. Η διαδικασία αυτή περιλαμβάνει το κρυπτογραφημένο NTLM_SUPPLEMENTAL_CREDENTIAL μέσα στο Privilege Attribute Certificate (PAC), το οποίο μπορεί να αποκρυπτογραφηθεί.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="requirements"></span>Προϋποθέσεις

Για την εφαρμογή αυτής της τεχνικής, πρέπει να πληρούνται ορισμένες προϋποθέσεις:<sup>[[1]](#references)</sup>

- Απαιτείται τουλάχιστον ένας Domain Controller με Windows Server 2016.
- Ο Domain Controller πρέπει να έχει εγκατεστημένο ψηφιακό πιστοποιητικό αυθεντικοποίησης διακομιστή.
- Το schema του καταλόγου πρέπει να περιέχει το `msDS-KeyCredentialLink`· ένας DC με Windows Server 2016 ή νεότερη έκδοση και ένα πιστοποιητικό με δυνατότητα PKINIT στο KDC είναι οι πρακτικές απαιτήσεις πλατφόρμας που περιγράφονται στην έρευνα. Ελέγξτε το schema του domain και τον συνδυασμό των DC του, αντί να υποθέσετε ότι η ένδειξη του domain functional level από μόνη της καθορίζει αν η τεχνική μπορεί να αξιοποιηθεί.
- Απαιτείται λογαριασμός με εκχωρημένα δικαιώματα τροποποίησης του attribute msDS-KeyCredentialLink του αντικειμένου-στόχου.

## <span class="translation-source-anchor" id="abuse"></span>Κατάχρηση

Η κατάχρηση του Key Trust για αντικείμενα υπολογιστών περιλαμβάνει βήματα πέρα από την απόκτηση ενός Ticket Granting Ticket (TGT) και του NTLM hash. Οι επιλογές περιλαμβάνουν:<sup>[[1]](#references)</sup>

1. Τη δημιουργία ενός **RC4 silver ticket** για ενέργειες ως προνομιούχοι χρήστες στον επιδιωκόμενο host.
2. Τη χρήση του TGT με **S4U2Self** για πλαστοπροσωπία **προνομιούχων χρηστών**, η οποία απαιτεί τροποποιήσεις στο Service Ticket ώστε να προστεθεί μια service class στο service name.

Ένα σημαντικό πλεονέκτημα της κατάχρησης του Key Trust είναι ότι περιορίζεται στο ιδιωτικό κλειδί που δημιούργησε ο επιτιθέμενος, αποφεύγοντας την ανάθεση δικαιωμάτων σε δυνητικά ευάλωτους λογαριασμούς και χωρίς να απαιτείται η δημιουργία λογαριασμού υπολογιστή, του οποίου η αφαίρεση θα μπορούσε να είναι δύσκολη.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="tools"></span>Εργαλεία

### [**Whisker**](https://github.com/eladshamir/Whisker)

Το Whisker χρησιμοποιεί το DSInternals για να διαχειρίζεται το `msDS-KeyCredentialLink` μέσω C#. Το Whisker και το αντίστοιχό του σε Python, **pyWhisker**, υποστηρίζουν την προσθήκη, την προβολή λίστας, την αφαίρεση και την εκκαθάριση key credentials.<sup>[[2]](#references)[[4]](#references)</sup>

Οι λειτουργίες του **Whisker** περιλαμβάνουν:

- **Προσθήκη**: Δημιουργεί ένα ζεύγος κλειδιών και προσθέτει ένα key credential.
- **Προβολή λίστας**: Εμφανίζει όλες τις καταχωρίσεις key credentials.
- **Αφαίρεση**: Διαγράφει ένα συγκεκριμένο key credential.
- **Εκκαθάριση**: Διαγράφει όλα τα key credentials, ενδεχομένως διαταράσσοντας τη νόμιμη χρήση του WHfB.

```shell
Whisker.exe add /target:computername$ /domain:constoso.local /dc:dc1.contoso.local /path:C:\path\to\file.pfx /password:P@ssword1
```

### [pyWhisker](https://github.com/ShutdownRepo/pywhisker)

Το pyWhisker μεταφέρει τη ροή εργασίας σε **συστήματα τύπου UNIX** με τα Impacket και PyDSInternals, συμπεριλαμβανομένων των λειτουργιών list/add/remove και εισαγωγής/εξαγωγής JSON.<sup>[[4]](#references)</sup>

```shell
python3 pywhisker.py -d "domain.local" -u "user1" -p "complexpassword" --target "user2" --action "list"
```

### [ShadowSpray](https://github.com/Dec0ne/ShadowSpray/)

Το ShadowSpray απαριθμεί αντικείμενα του domain στα οποία ο χειριστής έχει δικαιώματα όπως `GenericWrite`/`GenericAll`, επιχειρεί να προσθέσει key credentials σε μεγάλο αριθμό αντικειμένων και περιλαμβάνει λειτουργίες εκκαθάρισης και αναδρομικής εκτέλεσης. Η μαζική εφαρμογή είναι παρεμβατική και εύκολα αντιληπτή· χρησιμοποιήστε ρητά καθορισμένους στόχους και διατηρήστε το DeviceID κάθε καταχώρισης που προστίθεται, ώστε να μπορείτε να την αφαιρέσετε με ακρίβεια.<sup>[[3]](#references)</sup>

Το ADWS μπορεί να μεταφέρει την εγγραφή key credentials όταν η άμεση πρόσβαση μέσω LDAP φιλτράρεται. Δείτε τη [ροή εργασίας SOAPy μέσω ADWS](../adws-enumeration.md#shadow-credentials-over-adws).<sup>[[5]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Shadow Credentials: Κατάχρηση της αντιστοίχισης λογαριασμών Key Trust για κατάληψη λογαριασμού](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab)
- [2] [Whisker - Εργαλείο για την κατάληψη λογαριασμών AD μέσω χειραγώγησης του msDS-KeyCredentialLink](https://github.com/eladshamir/Whisker)
- [3] [ShadowSpray - Εργαλείο για τη μαζική εφαρμογή Shadow Credentials σε ένα domain](https://github.com/Dec0ne/ShadowSpray/)
- [4] [pywhisker - Έκδοση Python του εργαλείου Shadow Credentials](https://github.com/ShutdownRepo/pywhisker)
- [5] [SOAPy Wiki – Ενέργειες μετά την εκμετάλλευση](https://github.com/logangoins/SOAPy/wiki/Post%E2%80%90Exploitation)
{{#include ../../../banners/hacktricks-training.md}}
