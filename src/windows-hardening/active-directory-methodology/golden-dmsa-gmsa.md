# <span class="translation-source-anchor" id="golden-gmsadmsa-attack-offline-derivation-of-managed-service-account-passwords"></span>Επίθεση Golden gMSA/dMSA (Παράγωγη κωδικών πρόσβασης Managed Service Account εκτός σύνδεσης)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Επισκόπηση

Οι Windows Managed Service Accounts είναι principals τομέα που προορίζονται για την εκτέλεση υπηρεσιών χωρίς να χρειάζεται ένας διαχειριστής να διαχειρίζεται έναν κωδικό πρόσβασης μεγάλης διάρκειας:

1. **gMSA** (group Managed Service Account) μπορεί να χρησιμοποιηθεί από τους υπολογιστές που έχουν εξουσιοδοτηθεί μέσω του `msDS-GroupMSAMembership` / `PrincipalsAllowedToRetrieveManagedPassword`.
2. Το **dMSA** (delegated Managed Service Account) εισήχθη στα **Windows Server 2025**. Συνδέει την κανονική αυθεντικοποίηση με εξουσιοδοτημένες ταυτότητες μηχανημάτων και μπορεί να αντικαταστήσει έναν παλαιού τύπου λογαριασμό υπηρεσίας μέσω μιας ροής εργασίας μετεγκατάστασης.

Μην συγχέετε το **Golden dMSA** με το **BadSuccessor**. Το Golden dMSA απαιτεί παραβίαση του υλικού του κλειδιού ρίζας KDS και παράγει κλειδιά managed account· το [BadSuccessor](badsuccessor-dmsa-migration-abuse.md), αντίθετα, καταχράται τον έλεγχο ενός αντικειμένου dMSA και των χαρακτηριστικών μετεγκατάστασής του.

Ένας DC δεν αποθηκεύει έναν ανεξάρτητα παραγόμενο κωδικό πρόσβασης απλού κειμένου για κάθε gMSA. Παράγει τον κωδικό πρόσβασης του λογαριασμού από ένα **κλειδί ρίζας KDS**, ένα κλειδί του Group Key Distribution Protocol (GKDI) που ευρετηριάζεται χρονικά και το SID του λογαριασμού. Τα αντικείμενα κλειδιών ρίζας είναι αντικείμενα `msKds-ProvRootKey` κάτω από το `CN=Master Root Keys,CN=Group Key Distribution Service,CN=Services,CN=Configuration,...`· η ευαίσθητη τιμή είναι το `msKds-RootKeyData`. Το `msDS-ManagedPasswordId` **δεν είναι GUID**: είναι ένα δυαδικό αναγνωριστικό κλειδιού που περιέχει το GUID του κλειδιού ρίζας KDS, τους δείκτες GKDI `L0`/`L1`/`L2` και μεταδεδομένα τομέα/δάσους. Ο DC εφαρμόζει το KDF με την ετικέτα `GMSA PASSWORD` και το δυαδικό SID ως πλαίσιο (context) και, στη συνέχεια, εκθέτει ένα `MSDS-MANAGEDPASSWORD_BLOB` μόνο σε principals που είναι εξουσιοδοτημένα να ανακτούν τον κωδικό πρόσβασης ενός gMSA.<sup>[[2]](#references)</sup>

Ένα dMSA διαφέρει συνήθως ως προς τη λειτουργία: το μυστικό του προορίζεται να παραμένει στον DC και ο KDC εκδίδει διαπιστευτήρια σε ένα εξουσιοδοτημένο μηχάνημα. Ωστόσο, τα dMSA επαναχρησιμοποιούν τον υποκείμενο μηχανισμό παραγωγής κωδικών πρόσβασης KDS/GKDI. Το Golden dMSA ανακατασκευάζει απευθείας αυτό το μυστικό και, επομένως, παρακάμπτει την προβλεπόμενη ροή που είναι δεσμευμένη στο μηχάνημα και το Credential Guard στον host της υπηρεσίας.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="golden-gmsa--golden-dmsa-attack"></span>Επίθεση Golden gMSA / Golden dMSA

Μετά την εξαγωγή ενός κλειδιού ρίζας KDS, ένας εισβολέας μπορεί να παράγει κωδικούς πρόσβασης για λογαριασμούς που συνδέονται με αυτό το κλειδί, χωρίς να διαβάσει το `msDS-ManagedPassword`. Αυτό παρακάμπτει τη λίστα ελέγχου πρόσβασης (ACL) ανάκτησης κωδικού πρόσβασης ανά λογαριασμό και επιβιώνει από τις συνήθεις περιστροφές κωδικών πρόσβασης managed account όσο το παραβιασμένο κλειδί ρίζας εξακολουθεί να χρησιμοποιείται. Για τα gMSA, το αναγνώσιμο `msDS-ManagedPasswordId` παρέχει συνήθως το ακριβές αναγνωριστικό κλειδιού. Για dMSA με περιορισμό ACL, το Golden dMSA μειώνει τα ελλείποντα αναγνωριστικά σε μόλις **1.024 υποψηφίους**.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="prerequisites"></span>Προαπαιτούμενα

* Το σχετικό αντικείμενο κλειδιού ρίζας KDS, το οποίο συνήθως αποκτάται με δικαιώματα Enterprise Admin / Domain Admin στη ρίζα του δάσους, με `SYSTEM` σε εγγράψιμο DC ή από εκτεθειμένη βάση δεδομένων ή αντίγραφο ασφαλείας εγγράψιμου DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>
* Το SID του λογαριασμού-στόχου, ο τομέας DNS, το όνομα του δάσους και το `sAMAccountName`.<sup>[[1]](#references)[[2]](#references)</sup>
* Για άμεσο υπολογισμό gMSA, το `msDS-ManagedPasswordId` κωδικοποιημένο σε base64· για το Golden dMSA, μπορεί αντί αυτού να γίνει εικασία.<sup>[[1]](#references)[[2]](#references)</sup>
* Ένας host Windows x64 με .NET Framework 4.7.2 για το [`GoldenDMSA`](https://github.com/Semperis/GoldenDMSA).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="phase-1---extract-the-kds-root-key"></span>Φάση 1 - Εξαγωγή του κλειδιού ρίζας KDS

Τα `GoldenDMSA` και [`GoldenGMSA`](https://github.com/Semperis/GoldenGMSA) εξάγουν τα πεδία του αντικειμένου κλειδιού ρίζας ως blob base64. Χωρίς όρισμα τομέα, τα εργαλεία ερωτούν τη ρίζα του δάσους και απαιτούν κατάλληλη προνομιακή πρόσβαση στον κατάλογο.<sup>[[1]](#references)[[2]](#references)</sup> Με το όρισμα τομέα/δάσους, το `SYSTEM` σε εγγράψιμο DC μπορεί να ερωτήσει το τοπικό αντίγραφο του περιβάλλοντος ονομάτων Configuration αυτού του DC.<sup>[[1]](#references)[[2]](#references)[[6]](#references)</sup>

```cmd
:: GoldenDMSA: Enterprise Admin, or SYSTEM on a writable DC with --domain
GoldendMSA.exe kds
GoldendMSA.exe kds -g KDS_ROOT_KEY_GUID
GoldendMSA.exe kds --domain child.example.local

:: GoldenGMSA equivalents
GoldenGMSA.exe kdsinfo
GoldenGMSA.exe kdsinfo --guid KDS_ROOT_KEY_GUID
```

Καταγράψτε τόσο το GUID του κλειδιού ρίζας όσο και το blob του κλειδιού ρίζας σε base64. Η εξαγωγή της ομάδας μητρώου `SECURITY`/`SYSTEM` δεν αποτελεί από μόνη της το κλειδί ρίζας KDS: το έγκυρο υλικό βρίσκεται στο διαμέρισμα Configuration του AD.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="phase-2---enumerate-gmsa--dmsa-objects"></span>Φάση 2 - Απαρίθμηση αντικειμένων gMSA / dMSA

Για τα gMSA, λάβετε τα `sAMAccountName`, `objectSid` και το δυαδικό `msDS-ManagedPasswordId`. Το τελευταίο είναι συνήθως αναγνώσιμο ακόμη κι όταν ο καλών δεν επιτρέπεται να ανακτήσει το `msDS-ManagedPassword`.<sup>[[2]](#references)</sup>

```powershell
Get-ADServiceAccount -Filter * -Properties objectSid,msDS-ManagedPasswordId |
    Select-Object sAMAccountName,objectSid,msDS-ManagedPasswordId

GoldenGMSA.exe gmsainfo --domain example.local
```

Το προεπιλεγμένο ACL ενός dMSA μπορεί να εμποδίσει την απαρίθμηση LDAP από χρήστες με χαμηλά προνόμια. Το `GoldenDMSA info` μπορεί είτε να υποβάλει ερώτημα στο LDAP είτε να απαριθμήσει υποψήφια RID και να επιλύσει SID μέσω του `LsaLookupSids` στο `\PIPE\lsarpc`, και στη συνέχεια να διακρίνει τα dMSA από τους λογαριασμούς υπολογιστών και τα gMSA.<sup>[[1]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe info -d example.local -m ldap
GoldendMSA.exe info -d example.local -m brute -u alice -p PASSWORD -o EXAMPLE -r 5000
```

### <span class="translation-source-anchor" id="phase-3---reconstruct-or-guess-msds-managedpasswordid"></span>Φάση 3 - Ανακατασκευάστε ή μαντέψτε το `msDS-ManagedPasswordId`

Το αναγνωριστικό κλειδιού περιλαμβάνει τα `L0Index`, `L1Index` και `L2Index`, όχι μια χρονοσφραγίδα δημιουργίας λογαριασμού ακολουθούμενη από τυχαία bits. Η Semperis διαπίστωσε ότι η διαδρομή δημιουργίας κωδικού πρόσβασης δεν χρησιμοποιεί το υποψήφιο `L0Index`, ενώ τα `L1Index` και `L2Index` περιορίζονται το καθένα στις τιμές `0..31`. Κατά συνέπεια, ένας επιτιθέμενος που γνωρίζει το GUID του root key, τον τομέα, το forest και το SID μπορεί να κατασκευάσει και τα `32 * 32 = 1,024` υποψήφια αναγνωριστικά.<sup>[[1]](#references)</sup>

```cmd
:: Write 1,024 base64 ManagedPasswordId candidates to KDS_ROOT_KEY_GUID.txt
GoldendMSA.exe wordlist -s DMSA_SID -d example.local -f example.local -k KDS_ROOT_KEY_GUID

:: Derive and validate candidates; -t caches the successful TGT
GoldendMSA.exe bruteforce -s DMSA_SID -i KDS_ROOT_KEY_GUID -k KDS_ROOT_KEY_BASE64 -d example.local -u svc_dmsa$ -t
```

Οι παραγωγές κλειδιών γίνονται offline, αλλά ο εντοπισμός του ενεργού υποψηφίου συνήθως απαιτεί προσπάθειες αυθεντικοποίησης. Αυτό μπορεί να προκαλέσει μια σειρά αποτυχημένων προσπαθειών προαυθεντικοποίησης Kerberos ή επικύρωσης NTLM πριν βρεθεί το έγκυρο κλειδί. Για κλειδιά Kerberos AES, το salt λογαριασμού managed που χρησιμοποιεί το εργαλείο είναι `UPPERCASE.DNS.DOMAIN` + `host` + το UPN του λογαριασμού με πεζά γράμματα, χωρίς το τελικό `$` (για παράδειγμα, `EXAMPLE.LOCALhostsvc_dmsa.example.local`).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="phase-4---compute-and-use-the-password"></span>Φάση 4 - Υπολογισμός και χρήση του κωδικού πρόσβασης

Αν είναι γνωστό το ακριβές αναγνωριστικό, υπολογίστε το buffer κωδικού πρόσβασης των 256 byte και μετατρέψτε το σε υλικό NTLM/AES. Η τιμή base64 που εμφανίζουν αυτά τα εργαλεία είναι το κωδικοποιημένο buffer κωδικού πρόσβασης, **όχι** το ίδιο το `MSDS-MANAGEDPASSWORD_BLOB` του LDAP.<sup>[[2]](#references)[[3]](#references)</sup>

```cmd
GoldendMSA.exe compute -s ACCOUNT_SID -k KDS_ROOT_KEY_BASE64 -d example.local -m MANAGED_PASSWORD_ID_BASE64
GoldendMSA.exe convert -d example.local -u svc_account$ -p BASE64_PASSWORD

GoldenGMSA.exe compute --sid ACCOUNT_SID --kdskey KDS_ROOT_KEY_BASE64 --pwdid MANAGED_PASSWORD_ID_BASE64
```

Το αποτέλεσμα NTLM μπορεί να χρησιμοποιηθεί όπου γίνεται αποδεκτό το NTLM· το κλειδί AES μπορεί να χρησιμοποιηθεί για overpass-the-hash / αιτήματα TGT όπου ο διαχειριζόμενος λογαριασμός υποστηρίζει μόνο AES. Αυτό παρέχει τα προνόμια, τα SPN, τη διαμόρφωση ανάθεσης και την πρόσβαση στους πόρους του παραβιασμένου διαχειριζόμενου λογαριασμού υπηρεσίας, χωρίς να προστίθεται το μηχάνημα του επιτιθέμενου στο `PrincipalsAllowedToRetrieveManagedPassword`.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="offline-derivation-from-a-dc-database-backup"></span>Offline παραγωγή κλειδιών από αντίγραφο ασφαλείας βάσης δεδομένων DC

Για την απόκτηση της βάσης δεδομένων, δείτε [κλοπή διαπιστευτηρίων Windows](../stealing-credentials/).

Αν έχετε ήδη ένα αντίγραφο του `ntds.dit` από έναν **εγγράψιμο** DC, το DSInternals `Get-ADDBServiceAccount` διαβάζει τα αντικείμενα gMSA/dMSA και τα κλειδιά ρίζας KDS από αυτό το αντίγραφο και παράγει το NT hash και τα κλειδιά Kerberos των διαχειριζόμενων λογαριασμών, χωρίς ερωτήματα LDAP ή τον διαδικτυακό βρόχο επικύρωσης υποψηφίων dMSA.<sup>[[6]](#references)[[7]](#references)</sup> Δεν χρειάζεται hive `SYSTEM` ή BootKey, επειδή αυτά τα δεδομένα εισόδου δεν είναι κρυπτογραφημένα στη βάση δεδομένων.<sup>[[7]](#references)</sup>

```powershell
Import-Module DSInternals
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit'
Get-ADDBServiceAccount -DatabasePath 'C:\ADBackup\ntds.dit' -EffectiveTime (Get-Date).AddMonths(1)
```

`-EffectiveTime` επιλέγει τον κύκλο κλειδιού που θα παραχθεί, επομένως ακόμη και ένα παλαιότερο αντίγραφο ασφαλείας μπορεί να αποδώσει ένα τρέχον ή μελλοντικό κλειδί **αν** περιέχει τον λογαριασμό και το κλειδί ρίζας KDS που εξακολουθούν να χρησιμοποιούνται.<sup>[[6]](#references)[[7]](#references)</sup> Αυτό δεν αποτελεί διαδρομή μέσω αντιγράφου ασφαλείας RODC: το `msKds-RootKeyData` ανήκει στο σύνολο φιλτραρισμένων χαρακτηριστικών του RODC και το cmdlet δεν υποστηρίζει βάσεις δεδομένων RODC.<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="cross-domain-configuration-partition-abuse"></span>Κατάχρηση του διαμερίσματος Configuration μεταξύ τομέων

Τα αντικείμενα κλειδιών ρίζας KDS βρίσκονται στο περιβάλλον ονοματοδοσίας Configuration του δάσους.<sup>[[5]](#references)</sup> Το υλικό των κλειδιών τους φτάνει σε εγγράψιμους DC σε θυγατρικούς τομείς, αλλά το `msKds-RootKeyData` φιλτράρεται από τους RODC.<sup>[[5]](#references)[[6]](#references)</sup> Κατά συνέπεια, το `SYSTEM` σε έναν εγγράψιμο DC θυγατρικού τομέα μπορεί να διαβάσει το υλικό KDS του ριζικού τομέα του δάσους από το τοπικό αντίγραφο, παρόλο που οι Διαχειριστές Τομέα θυγατρικού τομέα δεν μπορούν να διαβάσουν απευθείας το αντικείμενο από έναν DC του ριζικού τομέα του δάσους.<sup>[[5]](#references)</sup> Αν ο εισβολέας μπορεί επίσης να διαβάσει το `msDS-ManagedPasswordId` ενός gMSA γονικού τομέα, το GoldenGMSA μπορεί να υπολογίσει τον κωδικό πρόσβασης αυτού του γονικού λογαριασμού· το φιλτράρισμα SID δεν αποτρέπει αυτήν την κρυπτογραφική επίθεση.<sup>[[5]](#references)</sup>

```cmd
:: Run as SYSTEM on a writable child.example.local DC
GoldenGMSA.exe kdsinfo --forest child.example.local

:: Query target metadata in the parent, then combine both inputs
GoldenGMSA.exe gmsainfo --domain example.local
GoldenGMSA.exe compute --sid PARENT_GMSA_SID --domain example.local --forest child.example.local
```

## <span class="translation-source-anchor" id="detection-containment-and-recovery"></span>Ανίχνευση, Περιορισμός και Ανάκαμψη

* Διαμορφώστε ένα SACL στο κοντέινερ **Master Root Keys**, το οποίο κληρονομείται από τα αντικείμενα `msKds-ProvRootKey`, για επιτυχείς αναγνώσεις του `msKds-RootKeyData`. Με ενεργοποιημένο τον έλεγχο πρόσβασης στις υπηρεσίες καταλόγου, μια online εξαγωγή παράγει το συμβάν ασφαλείας **4662**· διερευνήστε υποκείμενα που δεν είναι αναμενόμενοι DC ή χειριστές Tier-0. Ελέγξτε επίσης τις αλλαγές σε αυτά τα SACL και στα ACL των αντικειμένων root-key.<sup>[[1]](#references)[[2]](#references)[[4]](#references)</sup>
* Μια επίθεση από child σε parent διαβάζει το αντικείμενο KDS από το τοπικό αντίγραφο του παραβιασμένου child DC, επομένως ο τομέας forest-root ενδέχεται να μην παρατηρήσει αυτήν την ανάγνωση. Στον parent domain, ελέγξτε τις επιτυχείς αναγνώσεις του `msDS-ManagedPasswordId` (GUID σχήματος `0e78295a-c6d3-0a40-b491-d62251ffa0a6`) σε αντικείμενα `msDS-GroupManagedServiceAccount` και διερευνήστε αναγνώσεις από principals άλλου domain.<sup>[[5]](#references)</sup>
* Συσχετίστε την πρόσβαση σε αντικείμενα KDS με ασυνήθιστες συνδέσεις από managed accounts και με εξάρσεις αποτυχημένων προσπαθειών Kerberos/NTLM για λογαριασμούς υπηρεσιών με κατάληξη `$`. Οι offline υπολογισμοί μετά από προηγούμενη κλοπή βάσης δεδομένων/αντιγράφου ασφαλείας δεν είναι ορατοί σε έναν live DC.<sup>[[1]](#references)[[3]](#references)</sup>
* Η συνήθης αλλαγή κωδικού πρόσβασης δεν αρκεί μετά την έκθεση του root key. Η τρέχουσα διαδικασία ανάκαμψης της Microsoft δημιουργεί ένα νέο KDS root key, επανεκκινεί το KDS σε όλους τους σχετικούς DC και μεταφέρει τους επηρεαζόμενους λογαριασμούς σε αυτό το κλειδί. Αν το εύρος/χρονικό διάστημα της έκθεσης είναι άγνωστο και η αναμονή για μια ασφαλή σταδιακή μετάβαση είναι απαράδεκτη, αντικαταστήστε κάθε gMSA που χρησιμοποίησε το παραβιασμένο κλειδί· αν το εύρος είναι γνωστό, η Microsoft τεκμηριώνει μια ροή εργασιών authoritative restore για την επιβολή ασφαλούς σταδιακής μετάβασης. Επαληθεύστε το νέο GUID του κλειδιού στο `msDS-ManagedPasswordId` πριν διαγράψετε το παλιό κλειδί.<sup>[[4]](#references)</sup>
* Αντιμετωπίστε την πρόσβαση στη βάση δεδομένων DC και στα αντίγραφα ασφαλείας, την αναπαραγωγή του διαμερίσματος Configuration και τη διαχείριση του KDS root key ως Tier-0. Η μείωση του `ManagedPasswordIntervalInDays` περιορίζει ορισμένα παράθυρα ανάκαμψης, αλλά δεν ανακαλεί ένα root key που έχει ήδη παραβιαστεί.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="tooling"></span>Εργαλεία

* [`DSInternals`](https://github.com/MichaelGrafnetter/DSInternals) - παραγωγή κλειδιού managed account offline από αντίγραφο ασφαλείας βάσης δεδομένων εγγράψιμου DC.<sup>[[7]](#references)</sup>
* [`Semperis/GoldenDMSA`](https://github.com/Semperis/GoldenDMSA) - απαρίθμηση dMSA/gMSA, δημιουργία αναγνωριστικών, επικύρωση 1.024 υποψηφίων, υπολογισμός κωδικών πρόσβασης και μετατροπή NTLM/AES.<sup>[[3]](#references)</sup>
* [`Semperis/GoldenGMSA`](https://github.com/Semperis/GoldenGMSA/) - απαρίθμηση gMSA/KDS και online, offline και μεταξύ domains υπολογισμός κωδικών πρόσβασης.<sup>[[2]](#references)</sup>
* [`Rubeus`](https://github.com/GhostPack/Rubeus) και [`Impacket`](https://github.com/fortra/impacket) - χρησιμοποιήστε ή επικυρώστε τα παραγόμενα κλειδιά NTLM/AES σε εξουσιοδοτημένες δοκιμές.



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Golden dMSA - παράκαμψη ελέγχου ταυτότητας για Managed Service Accounts με ανάθεση](https://www.semperis.com/blog/golden-dmsa-what-is-dmsa-authentication-bypass/)
- [2] [Επιθέσεις Active Directory με gMSA](https://www.semperis.com/blog/golden-gmsa-attack/)
- [3] [Αποθετήριο GitHub Semperis/GoldenDMSA](https://github.com/Semperis/GoldenDMSA)
- [4] [Microsoft - Πώς να ανακάμψετε από επίθεση Golden gMSA](https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/recover-from-golden-gmsa-attack)
- [5] [Φίλτρο SID ως όριο ασφαλείας μεταξύ domains; Μέρος 5 - Επίθεση εμπιστοσύνης Golden gMSA](https://itm8.com/articles/sid-filter-as-security-boundary-between-domains-part-5)
- [6] [SpecterOps - Εξαγωγή και της τελευταίας σταγόνας από αρχεία ntds.dit](https://specterops.io/blog/2025/08/14/juicing-ntds-dit-files-last-drop-dsinternals-powershell-active-directory-offline-attacks/)
- [7] [DSInternals - Τεκμηρίωση Get-ADDBServiceAccount](https://github.com/MichaelGrafnetter/DSInternals/blob/master/Documentation/PowerShell/Get-ADDBServiceAccount.md)
{{#include ../../banners/hacktricks-training.md}}
