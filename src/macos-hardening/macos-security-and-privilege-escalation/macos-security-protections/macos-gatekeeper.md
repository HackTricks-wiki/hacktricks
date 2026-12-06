# <span class="translation-source-anchor" id="macos-gatekeeper--quarantine--xprotect"></span>macOS Gatekeeper / Καραντίνα / XProtect

{{#include ../../../banners/hacktricks-training.md}}


## Gatekeeper

Το **Gatekeeper** είναι μια λειτουργία ασφαλείας που αναπτύχθηκε για τα λειτουργικά συστήματα Mac και έχει σχεδιαστεί ώστε οι χρήστες να **εκτελούν μόνο αξιόπιστο λογισμικό** στα συστήματά τους. Λειτουργεί **επικυρώνοντας το λογισμικό** που κατεβάζει ο χρήστης και επιχειρεί να ανοίξει από **πηγές εκτός του App Store**, όπως μια εφαρμογή, ένα πρόσθετο ή ένα πακέτο εγκατάστασης.

Ο βασικός μηχανισμός του Gatekeeper έγκειται στη διαδικασία **επαλήθευσης** . Ελέγχει αν το λογισμικό που έχει ληφθεί είναι **υπογεγραμμένο από αναγνωρισμένο προγραμματιστή**, διασφαλίζοντας τη γνησιότητά του. Επιπλέον, εξακριβώνει αν το λογισμικό έχει **λάβει συμβολαιογραφική επικύρωση από την Apple**, επιβεβαιώνοντας ότι δεν περιέχει γνωστό κακόβουλο περιεχόμενο και ότι δεν έχει αλλοιωθεί μετά την επικύρωση.

Επιπλέον, το Gatekeeper ενισχύει τον έλεγχο του χρήστη και την ασφάλεια, **ζητώντας από τους χρήστες να εγκρίνουν το άνοιγμα** του λογισμικού που κατέβασαν την πρώτη φορά. Αυτή η δικλείδα ασφαλείας βοηθά στην αποτροπή της ακούσιας εκτέλεσης δυνητικά επιβλαβούς εκτελέσιμου κώδικα από τους χρήστες, τον οποίο μπορεί να έχουν εκλάβει ως ακίνδυνο αρχείο δεδομένων.

### <span class="translation-source-anchor" id="application-signatures"></span>Υπογραφές εφαρμογών

Οι υπογραφές εφαρμογών, γνωστές και ως υπογραφές κώδικα, αποτελούν κρίσιμο στοιχείο της υποδομής ασφαλείας της Apple. Χρησιμοποιούνται για την **επαλήθευση της ταυτότητας του δημιουργού του λογισμικού** (του προγραμματιστή) και για να διασφαλίζεται ότι ο κώδικας δεν έχει αλλοιωθεί από την τελευταία υπογραφή του.

Δείτε πώς λειτουργεί:

1. **Υπογραφή της εφαρμογής:** Όταν ένας προγραμματιστής είναι έτοιμος να διανείμει την εφαρμογή του, **υπογράφει την εφαρμογή χρησιμοποιώντας ένα ιδιωτικό κλειδί**. Αυτό το ιδιωτικό κλειδί συνδέεται με ένα **πιστοποιητικό που εκδίδει η Apple για τον προγραμματιστή** όταν εγγράφεται στο Πρόγραμμα Προγραμματιστών Apple. Η διαδικασία υπογραφής περιλαμβάνει τη δημιουργία ενός κρυπτογραφικού κατακερματισμού για όλα τα μέρη της εφαρμογής και την κρυπτογράφηση αυτού του κατακερματισμού με το ιδιωτικό κλειδί του προγραμματιστή.
2. **Διανομή της εφαρμογής:** Στη συνέχεια, η υπογεγραμμένη εφαρμογή διανέμεται στους χρήστες μαζί με το πιστοποιητικό του προγραμματιστή, το οποίο περιέχει το αντίστοιχο δημόσιο κλειδί.
3. **Επαλήθευση της εφαρμογής:** Όταν ένας χρήστης κατεβάζει την εφαρμογή και επιχειρεί να την εκτελέσει, το λειτουργικό σύστημα του Mac χρησιμοποιεί το δημόσιο κλειδί από το πιστοποιητικό του προγραμματιστή για να αποκρυπτογραφήσει τον κατακερματισμό. Στη συνέχεια, υπολογίζει ξανά τον κατακερματισμό με βάση την τρέχουσα κατάσταση της εφαρμογής και τον συγκρίνει με τον αποκρυπτογραφημένο κατακερματισμό. Αν οι δύο κατακερματισμοί ταιριάζουν, αυτό σημαίνει ότι **η εφαρμογή δεν έχει τροποποιηθεί** από τότε που την υπέγραψε ο προγραμματιστής και το σύστημα επιτρέπει την εκτέλεσή της.

Οι υπογραφές εφαρμογών αποτελούν ουσιαστικό μέρος της τεχνολογίας Gatekeeper της Apple. Όταν ένας χρήστης επιχειρεί να **ανοίξει μια εφαρμογή που κατέβασε από το διαδίκτυο**, το Gatekeeper επαληθεύει την υπογραφή της εφαρμογής. Αν έχει υπογραφεί με πιστοποιητικό που έχει εκδώσει η Apple για αναγνωρισμένο προγραμματιστή και ο κώδικας δεν έχει αλλοιωθεί, το Gatekeeper επιτρέπει την εκτέλεση της εφαρμογής. Διαφορετικά, αποκλείει την εφαρμογή και ειδοποιεί τον χρήστη.

Από το macOS Catalina και έπειτα, το **Gatekeeper ελέγχει επίσης αν η εφαρμογή έχει λάβει συμβολαιογραφική επικύρωση** από την Apple, προσθέτοντας ένα επιπλέον επίπεδο ασφάλειας. Η διαδικασία συμβολαιογραφικής επικύρωσης ελέγχει την εφαρμογή για γνωστά προβλήματα ασφαλείας και κακόβουλο κώδικα. Αν οι έλεγχοι ολοκληρωθούν επιτυχώς, η Apple προσθέτει στην εφαρμογή ένα δελτίο που μπορεί να επαληθεύσει το Gatekeeper.

#### <span class="translation-source-anchor" id="check-signatures"></span>Έλεγχος υπογραφών

Κατά τον έλεγχο κάποιου **δείγματος κακόβουλου λογισμικού** , θα πρέπει πάντα να **ελέγχετε την υπογραφή** του δυαδικού αρχείου, καθώς ο **προγραμματιστής** που το υπέγραψε μπορεί να **σχετίζεται ήδη** με **κακόβουλο λογισμικό.**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo
```

### <span class="translation-source-anchor" id="notarization"></span>Συμβολαιογραφική επικύρωση

Η διαδικασία συμβολαιογραφικής επικύρωσης της Apple λειτουργεί ως πρόσθετη δικλίδα ασφαλείας για την προστασία των χρηστών από δυνητικά επιβλαβές λογισμικό. Περιλαμβάνει την **υποβολή της εφαρμογής από τον προγραμματιστή για έλεγχο** από την **Υπηρεσία Συμβολαιογραφικής Επικύρωσης της Apple**, η οποία δεν πρέπει να συγχέεται με την Επισκόπηση εφαρμογών. Αυτή η υπηρεσία είναι ένα **αυτοματοποιημένο σύστημα** που εξετάζει το υποβληθέν λογισμικό για την παρουσία **κακόβουλου περιεχομένου** και τυχόν προβλημάτων με την υπογραφή κώδικα.

Αν το λογισμικό **περάσει** αυτόν τον έλεγχο χωρίς να εντοπιστούν ανησυχητικά ζητήματα, η Υπηρεσία Συμβολαιογραφικής Επικύρωσης δημιουργεί ένα δελτίο συμβολαιογραφικής επικύρωσης. Στη συνέχεια, ο προγραμματιστής πρέπει να **επισυνάψει αυτό το δελτίο στο λογισμικό του**, μια διαδικασία γνωστή ως «συρραφή». Επιπλέον, το δελτίο συμβολαιογραφικής επικύρωσης δημοσιεύεται και στο διαδίκτυο, όπου μπορεί να έχει πρόσβαση το Gatekeeper, η τεχνολογία ασφαλείας της Apple.

Κατά την πρώτη εγκατάσταση ή εκτέλεση του λογισμικού από τον χρήστη, η ύπαρξη του δελτίου συμβολαιογραφικής επικύρωσης —είτε είναι συρραμμένο στο εκτελέσιμο αρχείο είτε βρίσκεται στο διαδίκτυο— **ενημερώνει το Gatekeeper ότι το λογισμικό έχει επικυρωθεί συμβολαιογραφικά από την Apple**. Ως αποτέλεσμα, το Gatekeeper εμφανίζει ένα επεξηγηματικό μήνυμα στο παράθυρο διαλόγου της πρώτης εκκίνησης, το οποίο επισημαίνει ότι η Apple έχει ελέγξει το λογισμικό για κακόβουλο περιεχόμενο. Έτσι, αυτή η διαδικασία ενισχύει την εμπιστοσύνη των χρηστών στην ασφάλεια του λογισμικού που εγκαθιστούν ή εκτελούν στα συστήματά τους.

### <span class="translation-source-anchor" id="spctl--syspolicyd"></span>spctl και syspolicyd

> [!CAUTION]
> Σημειώστε ότι από την έκδοση Sequoia, το **`spctl`** δεν επιτρέπει πλέον την τροποποίηση των ρυθμίσεων του Gatekeeper.

Το **`spctl`** είναι το εργαλείο CLI για την απαρίθμηση και την αλληλεπίδραση με το Gatekeeper (με τον δαίμονα `syspolicyd` μέσω μηνυμάτων XPC). Για παράδειγμα, μπορείτε να δείτε την **κατάσταση** του GateKeeper με:

```bash
# Check the status
spctl --status
```

> [!CAUTION]
> Σημειώστε ότι οι έλεγχοι υπογραφής του GateKeeper εκτελούνται μόνο σε **αρχεία με το χαρακτηριστικό Quarantine**, όχι σε κάθε αρχείο.

Το GateKeeper ελέγχει αν, σύμφωνα με τις **προτιμήσεις και την υπογραφή** , μπορεί να εκτελεστεί ένα δυαδικό αρχείο:

<figure><img src="../../../images/image (1150).png" alt=""><figcaption></figcaption></figure>

Το **`syspolicyd`** είναι ο κύριος δαίμονας που είναι υπεύθυνος για την επιβολή των κανόνων του Gatekeeper. Διατηρεί μια βάση δεδομένων στη θέση `/var/db/SystemPolicy` και μπορείτε να βρείτε τον κώδικα υποστήριξης της [βάσης δεδομένων εδώ](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/policydb.cpp) και το [πρότυπο SQL εδώ](https://opensource.apple.com/source/Security/Security-58286.240.4/OSX/libsecurity_codesigning/lib/syspolicy.sql). Σημειώστε ότι η βάση δεδομένων δεν υπόκειται στους περιορισμούς του SIP και είναι εγγράψιμη από τον χρήστη root, ενώ η βάση δεδομένων `/var/db/.SystemPolicy-default` χρησιμοποιείται ως αρχικό αντίγραφο ασφαλείας σε περίπτωση που η άλλη καταστραφεί.

Επιπλέον, τα πακέτα **`/var/db/gke.bundle`** και **`/var/db/gkopaque.bundle`** περιέχουν αρχεία με κανόνες που εισάγονται στη βάση δεδομένων. Μπορείτε να ελέγξετε αυτήν τη βάση δεδομένων ως root με:

```bash
# Open database
sqlite3 /var/db/SystemPolicy

# Get allowed rules
SELECT requirement,allow,disabled,label from authority where label != 'GKE' and disabled=0;
requirement|allow|disabled|label
anchor apple generic and certificate 1[subject.CN] = "Apple Software Update Certification Authority"|1|0|Apple Installer
anchor apple|1|0|Apple System
anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.9] exists|1|0|Mac App Store
anchor apple generic and certificate 1[field.1.2.840.113635.100.6.2.6] exists and (certificate leaf[field.1.2.840.113635.100.6.1.14] or certificate leaf[field.1.2.840.113635.100.6.1.13]) and notarized|1|0|Notarized Developer ID
[...]
```

Το **`syspolicyd`** παρέχει επίσης έναν διακομιστή XPC με διάφορες λειτουργίες, όπως `assess`, `update`, `record` και `cancel`, στις οποίες υπάρχει επίσης πρόσβαση μέσω των API **`Security.framework`'s `SecAssessment*`** , και το **`spctl`** επικοινωνεί πράγματι με το **`syspolicyd`** μέσω XPC.

Παρατηρήστε ότι ο πρώτος κανόνας τελείωνε σε «**App Store**» και ο δεύτερος σε «**Developer ID**», καθώς και ότι στην προηγούμενη εικόνα ήταν **ενεργοποιημένη η δυνατότητα εκτέλεσης εφαρμογών από το App Store και από αναγνωρισμένους προγραμματιστές**.\
Αν **τροποποιήσετε** αυτήν τη ρύθμιση σε App Store, οι κανόνες «**Notarized Developer ID» θα εξαφανιστούν**.

Υπάρχουν επίσης χιλιάδες κανόνες **τύπου GKE** :

```bash
SELECT requirement,allow,disabled,label from authority where label = 'GKE' limit 5;
cdhash H"b40281d347dc574ae0850682f0fd1173aa2d0a39"|1|0|GKE
cdhash H"5fd63f5342ac0c7c0774ebcbecaf8787367c480f"|1|0|GKE
cdhash H"4317047eefac8125ce4d44cab0eb7b1dff29d19a"|1|0|GKE
cdhash H"0a71962e7a32f0c2b41ddb1fb8403f3420e1d861"|1|0|GKE
cdhash H"8d0d90ff23c3071211646c4c9c607cdb601cb18f"|1|0|GKE
```

Πρόκειται για κατακερματισμούς που προέρχονται από:

- `/var/db/SystemPolicyConfiguration/gke.bundle/Contents/Resources/gke.auth`
- `/var/db/gke.bundle/Contents/Resources/gk.db`
- `/var/db/gkopaque.bundle/Contents/Resources/gkopaque.db`

Ή μπορείτε να παραθέσετε τις προηγούμενες πληροφορίες με:

```bash
sudo spctl --list
```

Οι επιλογές **`--master-disable`** και **`--global-disable`** του **`spctl`** θα **απενεργοποιήσουν** πλήρως αυτούς τους ελέγχους υπογραφής:

```bash
# Disable GateKeeper
spctl --global-disable
spctl --master-disable

# Enable it
spctl --global-enable
spctl --master-enable
```

Όταν ενεργοποιηθεί πλήρως, θα εμφανιστεί μια νέα επιλογή:

<figure><img src="../../../images/image (1151).png" alt=""><figcaption></figcaption></figure>

Μπορείτε να **ελέγξετε αν το GateKeeper θα επιτρέψει μια εφαρμογή** με:

```bash
spctl --assess -v /Applications/App.app
```

Στο macOS 14 και νεότερες εκδόσεις, το **`syspolicy_check`** είναι ένα χρήσιμο εργαλείο ελέγχου υψηλότερου επιπέδου πριν από τη διανομή ενός πακέτου εφαρμογής. Παρέχει πιο αξιοποιήσιμες διαγνωστικές πληροφορίες για την αξιόπιστη εκτέλεση από ένα απλό αποτέλεσμα του `spctl`, αν και η Apple εξακολουθεί να συνιστά να δοκιμάζετε την πραγματική διαδικασία λήψης, εξαγωγής και πρώτης εκκίνησης, καθώς έτσι ελέγχεται επίσης η μεταβίβαση της κατάστασης καραντίνας.<sup>[[14]](#references)</sup>

```bash
# Check the complete app bundle before distribution
syspolicy_check distribution /path/to/App.app

# Keep the lower-level assessment when comparing policy outcomes
spctl --assess --type execute -vv /path/to/App.app
```

Μπορείτε να προσθέσετε νέους κανόνες στο GateKeeper, ώστε να επιτρέπεται η εκτέλεση συγκεκριμένων εφαρμογών, με:

```bash
# Check if allowed - nop
spctl --assess -v /Applications/App.app
/Applications/App.app: rejected
source=no usable signature

# Add a label and allow this label in GateKeeper
sudo spctl --add --label "whitelist" /Applications/App.app
sudo spctl --enable --label "whitelist"

# Check again - yep
spctl --assess -v /Applications/App.app
/Applications/App.app: accepted
```

Όσον αφορά τις **επεκτάσεις πυρήνα**, ο φάκελος `/var/db/SystemPolicyConfiguration` περιέχει αρχεία με λίστες των kext που επιτρέπεται να φορτωθούν. Επιπλέον, το `spctl` διαθέτει το δικαίωμα `com.apple.private.iokit.nvram-csr`, επειδή μπορεί να προσθέτει νέες προεγκεκριμένες επεκτάσεις πυρήνα, οι οποίες πρέπει επίσης να αποθηκεύονται στη NVRAM, σε ένα κλειδί `kext-allowed-teams`.

#### <span class="translation-source-anchor" id="managing-gatekeeper-on-macos-15-sequoia-and-later"></span>Διαχείριση του Gatekeeper στο macOS 15 (Sequoia) και νεότερες εκδόσεις

- Η μακροχρόνια παράκαμψη του Finder **Ctrl+Άνοιγμα / δεξί κλικ → Άνοιγμα** έχει καταργηθεί· οι χρήστες πρέπει να επιτρέπουν ρητά μια αποκλεισμένη εφαρμογή από τις **Ρυθμίσεις συστήματος → Απόρρητο και ασφάλεια → Άνοιγμα ούτως ή άλλως** , αφού εμφανιστεί για πρώτη φορά το παράθυρο αποκλεισμού.<sup>[[4]](#references)</sup>
- Οι εντολές `spctl --master-disable/--global-disable` δεν γίνονται πλέον δεκτές ως μη επιτηρούμενες αλλαγές πολιτικής. Οι λειτουργίες που τροποποιούν τη βάση δεδομένων κανόνων ή την κατάσταση συνολικής αξιολόγησης έχουν καταργηθεί· επομένως, χρησιμοποιείτε το `spctl` για αξιολόγηση και ρυθμίστε την επιβολή μέσω του περιβάλλοντος χρήστη ή του MDM.

Από το macOS 15 Sequoia και μετά, οι τελικοί χρήστες δεν μπορούν πλέον να αλλάζουν την πολιτική του Gatekeeper μέσω του `spctl`. Η διαχείριση γίνεται μέσω των Ρυθμίσεων συστήματος ή με ανάπτυξη ενός προφίλ διαμόρφωσης MDM που περιλαμβάνει το ωφέλιμο φορτίο `com.apple.systempolicy.control`. Παράδειγμα αποσπάσματος προφίλ για να επιτρέπονται το App Store και οι αναγνωρισμένοι προγραμματιστές (αλλά όχι «Οπουδήποτε»):

<details>
<summary>Προφίλ MDM για να επιτρέπονται το App Store και οι αναγνωρισμένοι προγραμματιστές</summary>

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadType</key>
      <string>com.apple.systempolicy.control</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
      <key>PayloadIdentifier</key>
      <string>com.example.gatekeeper</string>
      <key>EnableAssessment</key>
      <true/>
      <key>AllowIdentifiedDevelopers</key>
      <true/>
    </dict>
  </array>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadIdentifier</key>
  <string>com.example.profile.gatekeeper</string>
  <key>PayloadUUID</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
  <key>PayloadDisplayName</key>
  <string>Gatekeeper</string>
</dict>
</plist>
```

</details>

### <span class="translation-source-anchor" id="quarantine-files"></span>Αρχεία σε καραντίνα

Κατά τη **λήψη** μιας εφαρμογής ή ενός αρχείου, συγκεκριμένες **εφαρμογές** του macOS, όπως τα προγράμματα περιήγησης ιστού ή τα προγράμματα-πελάτες ηλεκτρονικού ταχυδρομείου, **προσθέτουν ένα εκτεταμένο χαρακτηριστικό αρχείου**, κοινώς γνωστό ως «**σημαία καραντίνας**», στο αρχείο που λήφθηκε. Αυτό το χαρακτηριστικό λειτουργεί ως μέτρο ασφαλείας για να **επισημαίνει το αρχείο** ως προερχόμενο από μη έμπιστη πηγή (το διαδίκτυο) και ως ενδεχομένως επικίνδυνο. Ωστόσο, δεν επισυνάπτουν όλες οι εφαρμογές αυτό το χαρακτηριστικό· για παράδειγμα, τα συνήθη προγράμματα-πελάτες BitTorrent συνήθως παρακάμπτουν αυτή τη διαδικασία.

**Η παρουσία μιας σημαίας καραντίνας ειδοποιεί τη λειτουργία ασφαλείας Gatekeeper του macOS όταν ένας χρήστης επιχειρεί να εκτελέσει το αρχείο**.

Στην περίπτωση που **δεν υπάρχει η σημαία καραντίνας** (όπως συμβαίνει με αρχεία που λαμβάνονται μέσω ορισμένων προγραμμάτων-πελατών BitTorrent), οι **έλεγχοι του Gatekeeper ενδέχεται να μην πραγματοποιηθούν**. Επομένως, οι χρήστες θα πρέπει να είναι προσεκτικοί όταν ανοίγουν αρχεία που έχουν ληφθεί από λιγότερο ασφαλείς ή άγνωστες πηγές.

> [!NOTE] > **Ο έλεγχος** της **εγκυρότητας** των υπογραφών κώδικα είναι μια **δαπανηρή σε πόρους** διαδικασία, η οποία περιλαμβάνει τη δημιουργία κρυπτογραφικών **τιμών κατακερματισμού** του κώδικα και όλων των πόρων που περιλαμβάνει. Επιπλέον, ο έλεγχος της εγκυρότητας του πιστοποιητικού προϋποθέτει έναν **διαδικτυακό έλεγχο** στους διακομιστές της Apple, ώστε να διαπιστωθεί αν έχει ανακληθεί μετά την έκδοσή του. Για αυτούς τους λόγους, δεν είναι **πρακτικό να εκτελείται πλήρης έλεγχος υπογραφής κώδικα και συμβολαιογραφικής επικύρωσης κάθε φορά που εκκινείται μια εφαρμογή**.
>
> Επομένως, αυτοί οι έλεγχοι **εκτελούνται μόνο κατά την εκτέλεση εφαρμογών με το χαρακτηριστικό καραντίνας.**

> [!WARNING]
> Αυτό το χαρακτηριστικό πρέπει να **ορίζεται από την εφαρμογή που δημιουργεί ή κατεβάζει** το αρχείο.
>
> Ωστόσο, στα αρχεία που δημιουργούν οι εφαρμογές σε περιβάλλον sandbox ορίζεται αυτό το χαρακτηριστικό. Και οι εφαρμογές χωρίς sandbox μπορούν να το ορίσουν οι ίδιες ή να καθορίσουν το κλειδί [**LSFileQuarantineEnabled**](https://developer.apple.com/documentation/bundleresources/information_property_list/lsfilequarantineenabled?language=objc) στο **Info.plist** , ώστε το σύστημα να ορίζει το εκτεταμένο χαρακτηριστικό `com.apple.quarantine` στα αρχεία που δημιουργούνται,

Επιπλέον, όλα τα αρχεία που δημιουργούνται από μια διεργασία η οποία καλεί τη **`qtn_proc_apply_to_self`** τίθενται σε καραντίνα. Εναλλακτικά, το API **`qtn_file_apply_to_path`** προσθέτει το χαρακτηριστικό καραντίνας σε μια καθορισμένη διαδρομή αρχείου.

Μπορείτε να **ελέγξετε την κατάστασή του και να το ενεργοποιήσετε ή να το απενεργοποιήσετε** (απαιτούνται δικαιώματα root) με:

```bash
spctl --status
assessments enabled

spctl --enable
spctl --disable
#You can also allow nee identifies to execute code using the binary "spctl"
```

Μπορείτε επίσης να **διαπιστώσετε αν ένα αρχείο έχει το εκτεταμένο χαρακτηριστικό καραντίνας** με:

```bash
xattr file.png
com.apple.macl
com.apple.quarantine
```

Ελέγξτε την **τιμή** των **εκτεταμένων** **χαρακτηριστικών** και εντοπίστε την εφαρμογή που έγραψε το χαρακτηριστικό καραντίνας με:

```bash
xattr -l portada.png
com.apple.macl:
00000000  03 00 53 DA 55 1B AE 4C 4E 88 9D CA B7 5C 50 F3  |..S.U..LN.....P.|
00000010  16 94 03 00 27 63 64 97 98 FB 4F 02 84 F3 D0 DB  |....'cd...O.....|
00000020  89 53 C3 FC 03 00 27 63 64 97 98 FB 4F 02 84 F3  |.S....'cd...O...|
00000030  D0 DB 89 53 C3 FC 00 00 00 00 00 00 00 00 00 00  |...S............|
00000040  00 00 00 00 00 00 00 00                          |........|
00000048
com.apple.quarantine: 00C1;607842eb;Brave;F643CD5F-6071-46AB-83AB-390BA944DEC5
# 00c1 -- The user has been allowed to execute this file (QTN_FLAG_USER_APPROVED = 0x0040)
# 607842eb -- Timestamp
# Brave -- App
# F643CD5F-6071-46AB-83AB-390BA944DEC5 -- UID assigned to the file downloaded
```

Στην πραγματικότητα, μια διεργασία «θα μπορούσε να ορίσει σημαίες καραντίνας στα αρχεία που δημιουργεί» (δοκίμασα ήδη να εφαρμόσω τη σημαία USER_APPROVED σε ένα αρχείο που δημιουργήθηκε, αλλά δεν εφαρμόστηκε):

<details>

<summary>Πηγαίος κώδικας: εφαρμογή σημαιών καραντίνας</summary>

```c
#include <stdio.h>
#include <stdlib.h>

enum qtn_flags {
    QTN_FLAG_DOWNLOAD = 0x0001,
    QTN_FLAG_SANDBOX = 0x0002,
    QTN_FLAG_HARD = 0x0004,
    QTN_FLAG_USER_APPROVED = 0x0040,
};

#define qtn_proc_alloc _qtn_proc_alloc
#define qtn_proc_apply_to_self _qtn_proc_apply_to_self
#define qtn_proc_free _qtn_proc_free
#define qtn_proc_init _qtn_proc_init
#define qtn_proc_init_with_self _qtn_proc_init_with_self
#define qtn_proc_set_flags _qtn_proc_set_flags
#define qtn_file_alloc _qtn_file_alloc
#define qtn_file_init_with_path _qtn_file_init_with_path
#define qtn_file_free _qtn_file_free
#define qtn_file_apply_to_path _qtn_file_apply_to_path
#define qtn_file_set_flags _qtn_file_set_flags
#define qtn_file_get_flags _qtn_file_get_flags
#define qtn_proc_set_identifier _qtn_proc_set_identifier

typedef struct _qtn_proc *qtn_proc_t;
typedef struct _qtn_file *qtn_file_t;

int qtn_proc_apply_to_self(qtn_proc_t);
void qtn_proc_init(qtn_proc_t);
int qtn_proc_init_with_self(qtn_proc_t);
int qtn_proc_set_flags(qtn_proc_t, uint32_t flags);
qtn_proc_t qtn_proc_alloc();
void qtn_proc_free(qtn_proc_t);
qtn_file_t qtn_file_alloc(void);
void qtn_file_free(qtn_file_t qf);
int qtn_file_set_flags(qtn_file_t qf, uint32_t flags);
uint32_t qtn_file_get_flags(qtn_file_t qf);
int qtn_file_apply_to_path(qtn_file_t qf, const char *path);
int qtn_file_init_with_path(qtn_file_t qf, const char *path);
int qtn_proc_set_identifier(qtn_proc_t qp, const char* bundleid);

int main() {

  qtn_proc_t qp = qtn_proc_alloc();
  qtn_proc_set_identifier(qp, "xyz.hacktricks.qa");
  qtn_proc_set_flags(qp, QTN_FLAG_DOWNLOAD | QTN_FLAG_USER_APPROVED);
  qtn_proc_apply_to_self(qp);
  qtn_proc_free(qp);

  FILE *fp;
  fp = fopen("thisisquarantined.txt", "w+");
  fprintf(fp, "Hello Quarantine\n");
  fclose(fp);

  return 0;

}
```

</details>

Και **αφαιρέστε** αυτό το χαρακτηριστικό με:

```bash
xattr -d com.apple.quarantine portada.png
#You can also remove this attribute from every file with
find . -iname '*' -print0 | xargs -0 xattr -d com.apple.quarantine
```

Και εντοπίστε όλα τα αρχεία σε καραντίνα με:

```bash
find / -exec ls -ld {} \; 2>/dev/null | grep -E "[x\-]@ " | awk '{printf $9; printf "\n"}' | xargs -I {} xattr -lv {} | grep "com.apple.quarantine"
```

Οι πληροφορίες καραντίνας αποθηκεύονται επίσης σε μια κεντρική βάση δεδομένων, την οποία διαχειρίζεται το LaunchServices στο **`~/Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2`** , και η οποία επιτρέπει στο γραφικό περιβάλλον να λαμβάνει δεδομένα σχετικά με την προέλευση των αρχείων. Επιπλέον, οι εφαρμογές που ενδέχεται να ενδιαφέρονται να αποκρύψουν την προέλευση των αρχείων τους μπορούν να παρακάμψουν αυτές τις πληροφορίες. Επιπλέον, αυτό μπορεί να γίνει μέσω των API του LaunchServices.

#### **libquarantine.dylib**

Αυτή η βιβλιοθήκη εξάγει διάφορες συναρτήσεις που επιτρέπουν τον χειρισμό των πεδίων του εκτεταμένου χαρακτηριστικού.

Τα API `qtn_file_*` αφορούν τις πολιτικές καραντίνας αρχείων, ενώ τα API `qtn_proc_*` εφαρμόζονται σε διεργασίες (αρχεία που δημιουργούνται από τη διεργασία). Οι μη εξαγόμενες συναρτήσεις `__qtn_syscall_quarantine*` είναι εκείνες που εφαρμόζουν τις πολιτικές και καλούν το `mac_syscall` με πρώτο όρισμα το "Quarantine", το οποίο στέλνει τα αιτήματα στο `Quarantine.kext`.

#### **Quarantine.kext**

Η επέκταση πυρήνα είναι διαθέσιμη μόνο μέσω της **κρυφής μνήμης πυρήνα στο σύστημα**· ωστόσο, _μπορείτε_ να κατεβάσετε το **Kernel Debug Kit από** [**https://developer.apple.com/**](https://developer.apple.com/), το οποίο περιέχει μια έκδοση της επέκτασης με αντιστοιχισμένα σύμβολα.

Αυτό το Kext χρησιμοποιεί το MACF για να παρεμβάλλεται σε διάφορες κλήσεις, ώστε να καταγράφει όλα τα συμβάντα του κύκλου ζωής των αρχείων: δημιουργία, άνοιγμα, μετονομασία, δημιουργία σκληρών συνδέσμων... ακόμη και το `setxattr`, ώστε να αποτρέψει τον ορισμό του εκτεταμένου χαρακτηριστικού `com.apple.quarantine`.

Χρησιμοποιεί επίσης μερικά MIB:

- `security.mac.qtn.sandbox_enforce`: Επιβολή της καραντίνας παράλληλα με το Sandbox
- `security.mac.qtn.user_approved_exec`: Οι διεργασίες σε καραντίνα μπορούν να εκτελούν μόνο εγκεκριμένα αρχεία

#### <span class="translation-source-anchor" id="provenance-xattr-ventura-and-later"></span>Χαρακτηριστικό xattr προέλευσης (Ventura και νεότερες εκδόσεις)

Το macOS 13 Ventura εισήγαγε έναν ξεχωριστό μηχανισμό προέλευσης, ο οποίος συμπληρώνεται την πρώτη φορά που επιτρέπεται να εκτελεστεί μια εφαρμογή σε καραντίνα.<sup>[[2]](#references)</sup> Δημιουργούνται δύο τεχνουργήματα:

- Το xattr `com.apple.provenance` στον κατάλογο του πακέτου `.app` (δυαδική τιμή σταθερού μεγέθους που περιέχει ένα πρωτεύον κλειδί και σημαίες).
- Μια γραμμή στον πίνακα `provenance_tracking` της βάσης δεδομένων ExecPolicy, στη θέση `/var/db/SystemPolicyConfiguration/ExecPolicy/`, που αποθηκεύει το cdhash και τα μεταδεδομένα της εφαρμογής.

Πρακτική χρήση:

```bash
# Inspect provenance xattr (if present)
xattr -p com.apple.provenance /Applications/Some.app | hexdump -C

# Observe Gatekeeper/provenance events in real time
log stream --style syslog --predicate 'process == "syspolicyd"'

# Retrieve historical Gatekeeper decisions for a specific bundle
log show --last 2d --style syslog --predicate 'process == "syspolicyd" && eventMessage CONTAINS[cd] "GK scan"'
```

### XProtect

Το XProtect είναι μια ενσωματωμένη λειτουργία **προστασίας από κακόβουλο λογισμικό** στο macOS. Το XProtect **ελέγχει κάθε εφαρμογή κατά την πρώτη εκκίνησή της ή μετά από τροποποίηση, συγκρίνοντάς την με τη βάση δεδομένων του** που περιλαμβάνει γνωστό κακόβουλο λογισμικό και μη ασφαλείς τύπους αρχείων. Όταν κάνετε λήψη ενός αρχείου μέσω ορισμένων εφαρμογών, όπως το Safari, το Mail ή τα Μηνύματα, το XProtect σαρώνει αυτόματα το αρχείο. Αν το αρχείο αντιστοιχεί σε γνωστό κακόβουλο λογισμικό της βάσης δεδομένων του, το XProtect θα **αποτρέψει την εκτέλεσή του** και θα σας ειδοποιήσει για την απειλή.

Η Apple **ενημερώνει τακτικά** τη βάση δεδομένων του XProtect με νέους ορισμούς κακόβουλου λογισμικού και αυτές οι ενημερώσεις λαμβάνονται και εγκαθίστανται αυτόματα στο Mac σας. Έτσι διασφαλίζεται ότι το XProtect είναι πάντα ενημερωμένο με τις πιο πρόσφατες γνωστές απειλές.

Ωστόσο, αξίζει να σημειωθεί ότι το **XProtect δεν αποτελεί ολοκληρωμένη λύση προστασίας από ιούς**. Ελέγχει μόνο μια συγκεκριμένη λίστα γνωστών απειλών και δεν πραγματοποιεί σάρωση κατά την πρόσβαση, όπως τα περισσότερα προγράμματα προστασίας από ιούς.

Μπορείτε να λάβετε πληροφορίες σχετικά με την πιο πρόσφατη ενημέρωση του XProtect εκτελώντας:

```bash
system_profiler SPInstallHistoryDataType 2>/dev/null | grep -A 4 "XProtectPlistConfigData" | tail -n 5
```

Το XProtect βρίσκεται σε προστατευμένη από το SIP τοποθεσία στη διεύθυνση **/Library/Apple/System/Library/CoreServices/XProtect.bundle** , ενώ μέσα στο πακέτο μπορείτε να βρείτε πληροφορίες που χρησιμοποιεί το XProtect:

- **`XProtect.bundle/Contents/Resources/LegacyEntitlementAllowlist.plist`**: Επιτρέπει σε κώδικα με αυτά τα cdhash να χρησιμοποιεί παλαιού τύπου δικαιώματα.
- **`XProtect.bundle/Contents/Resources/XProtect.meta.plist`**: Λίστα προσθέτων και επεκτάσεων των οποίων η φόρτωση δεν επιτρέπεται, βάσει BundleID και TeamID, ή ένδειξη ελάχιστης έκδοσης.
- **`XProtect.bundle/Contents/Resources/XProtect.yara`**: Κανόνες Yara για τον εντοπισμό κακόβουλου λογισμικού.
- **`XProtect.bundle/Contents/Resources/gk.db`**: βάση δεδομένων SQLite3 με κατακερματισμούς αποκλεισμένων εφαρμογών και TeamID.

Σημειώστε ότι υπάρχει μια άλλη εφαρμογή στο **`/Library/Apple/System/Library/CoreServices/XProtect.app`** που σχετίζεται με το XProtect, αλλά δεν συμμετέχει στη διαδικασία Gatekeeper.

> XProtect Remediator: Στις σύγχρονες εκδόσεις του macOS, η Apple παρέχει σαρωτές κατ’ απαίτηση (XProtect Remediator), οι οποίοι εκτελούνται περιοδικά μέσω του launchd για να εντοπίζουν και να αντιμετωπίζουν οικογένειες κακόβουλου λογισμικού. Μπορείτε να παρατηρήσετε αυτές τις σαρώσεις στα ενοποιημένα αρχεία καταγραφής:
>
> ```bash
> log show --last 2h --predicate 'subsystem == "com.apple.XProtectFramework" || category CONTAINS "XProtect"' --style syslog
> ```

### <span class="translation-source-anchor" id="not-gatekeeper"></span>Όχι το Gatekeeper

> [!CAUTION]
> Σημειώστε ότι το Gatekeeper **δεν εκτελείται κάθε φορά** που εκτελείτε μια εφαρμογή· μόνο το _**AppleMobileFileIntegrity**_ (AMFI) θα **επαληθεύσει τις υπογραφές του εκτελέσιμου κώδικα** όταν εκτελείτε μια εφαρμογή που έχει ήδη εκτελεστεί και επαληθευτεί από το Gatekeeper.

Επομένως, παλαιότερα ήταν δυνατό να εκτελέσετε μια εφαρμογή ώστε να αποθηκευτεί στην προσωρινή μνήμη του Gatekeeper και στη συνέχεια να **τροποποιήσετε αρχεία της εφαρμογής που δεν είναι εκτελέσιμα** (όπως αρχεία asar ή NIB του Electron)· αν δεν υπήρχαν άλλες προστασίες, η εφαρμογή **εκτελούνταν** με τις **κακόβουλες** προσθήκες.

Ωστόσο, αυτό δεν είναι πλέον δυνατό, επειδή το macOS **αποτρέπει την τροποποίηση αρχείων** μέσα στα πακέτα εφαρμογών. Έτσι, αν δοκιμάσετε την επίθεση [Dirty NIB](../macos-proces-abuse/macos-dirty-nib.md), θα διαπιστώσετε ότι δεν είναι πλέον δυνατή η εκμετάλλευσή της, επειδή αφού εκτελέσετε την εφαρμογή ώστε να αποθηκευτεί στην προσωρινή μνήμη του Gatekeeper, δεν θα μπορείτε να τροποποιήσετε το πακέτο. Και αν αλλάξετε, για παράδειγμα, το όνομα του καταλόγου Contents σε NotCon (όπως υποδεικνύεται στο exploit) και έπειτα εκτελέσετε το κύριο δυαδικό αρχείο της εφαρμογής ώστε να αποθηκευτεί στην προσωρινή μνήμη του Gatekeeper, θα προκληθεί σφάλμα και η εφαρμογή δεν θα εκτελεστεί.

Για μια δοκιμή dylib-hijack σε εφαρμογή που έχει ληφθεί και βασίζεται στη διατήρηση εξωτερικών σχετικών διαδρομών, δείτε την ενότητα [συμβολικός σύνδεσμος εκτελέσιμου αρχείου και App Translocation](../macos-proces-abuse/macos-library-injection/#symlinked-executable-and-app-translocation).

## <span class="translation-source-anchor" id="gatekeeper-bypasses"></span>Παρακάμψεις του Gatekeeper

Οποιοσδήποτε τρόπος παράκαμψης του Gatekeeper (δηλαδή, να γίνει ο χρήστης να κατεβάσει κάτι και να το εκτελέσει ενώ το Gatekeeper θα έπρεπε να το απαγορεύσει) θεωρείται ευπάθεια στο macOS. Ακολουθούν ορισμένα CVE που αποδόθηκαν σε τεχνικές οι οποίες επέτρεπαν την παράκαμψη του Gatekeeper στο παρελθόν:

### [CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)

Διαπιστώθηκε ότι όταν χρησιμοποιείται το **Βοήθημα αρχειοθέτησης** για την εξαγωγή, στα αρχεία με **διαδρομές που υπερβαίνουν τους 886 χαρακτήρες** δεν προστίθεται το εκτεταμένο χαρακτηριστικό com.apple.quarantine. Αυτό επιτρέπει ακούσια στα συγκεκριμένα αρχεία να **παρακάμπτουν τους ελέγχους ασφαλείας του Gatekeeper** .<sup>[[5]](#references)</sup>

Δείτε την [**αρχική αναφορά**](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810) για περισσότερες πληροφορίες.<sup>[[5]](#references)</sup>

### [CVE-2021-30990](https://ronmasas.com/posts/bypass-macos-gatekeeper)

Όταν δημιουργείται μια εφαρμογή με το **Automator**, οι πληροφορίες σχετικά με το τι πρέπει να εκτελέσει βρίσκονται στο `application.app/Contents/document.wflow` και όχι στο εκτελέσιμο αρχείο. Το εκτελέσιμο είναι απλώς ένα γενικό δυαδικό αρχείο Automator με την ονομασία **Automator Application Stub**.

Επομένως, θα μπορούσατε να κάνετε το `application.app/Contents/MacOS/Automator\ Application\ Stub` **να δείχνει μέσω συμβολικού συνδέσμου σε ένα άλλο Automator Application Stub μέσα στο σύστημα** και αυτό θα εκτελέσει ό,τι περιέχεται στο `document.wflow` (το σκριπτ σας) **χωρίς να ενεργοποιηθεί το Gatekeeper** , επειδή το πραγματικό εκτελέσιμο αρχείο δεν έχει το χαρακτηριστικό xattr quarantine.<sup>[[6]](#references)</sup>

Παράδειγμα αναμενόμενης τοποθεσίας: `/System/Library/CoreServices/Automator\ Application\ Stub.app/Contents/MacOS/Automator\ Application\ Stub`

Δείτε την [**αρχική αναφορά**](https://ronmasas.com/posts/bypass-macos-gatekeeper) για περισσότερες πληροφορίες.<sup>[[6]](#references)</sup>

### [CVE-2022-22616](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)

Σε αυτήν την παράκαμψη, δημιουργήθηκε ένα αρχείο zip που άρχιζε να συμπιέζει από το `application.app/Contents` αντί από το `application.app`. Επομένως, το **χαρακτηριστικό quarantine** εφαρμόστηκε σε όλα τα **αρχεία από το `application.app/Contents`** , αλλά **όχι στο `application.app`**, το οποίο έλεγχε το Gatekeeper, έτσι παρακάμφθηκε το Gatekeeper, επειδή όταν ενεργοποιήθηκε το `application.app`, **δεν είχε το χαρακτηριστικό quarantine.**<sup>[[7]](#references)</sup>

```bash
zip -r test.app/Contents test.zip
```

Για περισσότερες πληροφορίες, ανατρέξτε στην [**αρχική αναφορά**](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/).<sup>[[7]](#references)</sup>

### [CVE-2022-32910](https://cve.mitre.org/cgi-bin/cvename.cgi?name=CVE-2022-32910)

Ακόμη κι αν τα στοιχεία διαφέρουν, η εκμετάλλευση αυτής της ευπάθειας μοιάζει πολύ με την προηγούμενη. Σε αυτήν την περίπτωση, θα δημιουργήσουμε ένα Apple Archive από το **`application.app/Contents`** , ώστε το **`application.app` να μην αποκτήσει το χαρακτηριστικό καραντίνας** κατά την αποσυμπίεση από το **Βοηθητικό πρόγραμμα αρχειοθέτησης**.<sup>[[8]](#references)</sup>

```bash
aa archive -d test.app/Contents -o test.app.aar
```

Για περισσότερες πληροφορίες, ανατρέξτε στην [**αρχική αναφορά**](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/).<sup>[[8]](#references)</sup>

### [CVE-2022-42821](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)

Το ACL **`writeextattr`** μπορεί να χρησιμοποιηθεί για να αποτρέψει οποιονδήποτε από το να γράψει ένα χαρακτηριστικό σε ένα αρχείο:

```bash
touch /tmp/no-attr
chmod +a "everyone deny writeextattr" /tmp/no-attr
xattr -w attrname vale /tmp/no-attr
xattr: [Errno 13] Permission denied: '/tmp/no-attr'
```

Για τον μηχανισμό `com.apple.acl.text`/AppleDouble και την πλήρη αναπαραγωγή του συνοδευτικού αρχείου, δείτε την [αναπαραγωγή παράκαμψης καραντίνας ACL του AppleDouble](macos-fs-tricks/macos-appledouble-acl-quarantine-bypass.md). Η παραλλαγή ZIP του Gatekeeper για εφαρμογές χρησιμοποιεί την ακόλουθη ακολουθία:

```bash
chmod +a "everyone deny write,writeattr,writeextattr" /tmp/test
ditto -c -k test test.zip
python3 -m http.server
# Download the zip from the browser and decompress it, the file should be without a quarantine xattr
```

Για περισσότερες πληροφορίες, ανατρέξτε στην [**αρχική αναφορά**](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/).<sup>[[9]](#references)</sup>

Σημειώστε ότι αυτό θα μπορούσε επίσης να αξιοποιηθεί με AppleArchives:

```bash
mkdir app
touch app/test
chmod +a "everyone deny write,writeattr,writeextattr" app/test
aa archive -d app -o test.aar
```

### [CVE-2023-27943](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)

Διαπιστώθηκε ότι το **Google Chrome δεν όριζε το χαρακτηριστικό καραντίνας** στα αρχεία που λαμβάνονταν, λόγω ορισμένων εσωτερικών προβλημάτων του macOS.<sup>[[10]](#references)</sup>

### [CVE-2023-27951](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)

Το AppleDouble αποθηκεύει τα χαρακτηριστικά ενός αρχείου σε ξεχωριστό αρχείο, το όνομα του οποίου αρχίζει με `._`· αυτό διευκολύνει την αντιγραφή των χαρακτηριστικών αρχείων **μεταξύ υπολογιστών macOS**. Ωστόσο, μετά την αποσυμπίεση ενός αρχείου AppleDouble, στο αρχείο που αρχίζει με `._` **δεν αποδιδόταν το χαρακτηριστικό καραντίνας**.<sup>[[11]](#references)</sup>

```bash
mkdir test
echo a > test/a
echo b > test/b
echo ._a > test/._a
aa archive -d test/ -o test.aar

# If you download and decompress the resulting test.aar, test/._a won't have a quarantine attribute
```

Η δυνατότητα δημιουργίας ενός αρχείου στο οποίο δεν θα οριστεί το χαρακτηριστικό καραντίνας, ήταν **δυνατό να παρακαμφθεί το Gatekeeper.** Το τέχνασμα ήταν να **δημιουργηθεί μια εφαρμογή σε αρχείο DMG** χρησιμοποιώντας τη σύμβαση ονοματοδοσίας AppleDouble (να αρχίζει με `._`) και να δημιουργηθεί ένα **ορατό αρχείο ως συμβολικός σύνδεσμος προς αυτό το κρυφό** αρχείο χωρίς το χαρακτηριστικό καραντίνας.\
Όταν **εκτελείται το αρχείο DMG**, καθώς δεν έχει χαρακτηριστικό καραντίνας, θα **παρακάμψει το Gatekeeper**.

```bash
# Create an app bundle with the backdoor an call it app.app

echo "[+] creating disk image with app"
hdiutil create -srcfolder app.app app.dmg

echo "[+] creating directory and files"
mkdir
mkdir -p s/app
cp app.dmg s/app/._app.dmg
ln -s ._app.dmg s/app/app.dmg

echo "[+] compressing files"
aa archive -d s/ -o app.aar
```

### [CVE-2023-41067]

Η Apple διόρθωσε ένα λογικό σφάλμα του LaunchServices στο macOS Sonoma 14.0 μέσω βελτιωμένων ελέγχων. Η δημόσια ανακοίνωση αναφέρει μόνο ότι μια εφαρμογή μπορούσε να παρακάμψει το Gatekeeper, επομένως μην συμπεραίνετε συγκεκριμένη μορφή φορέα ή αλυσίδα εκμετάλλευσης μόνο από την καταχώριση CVE.<sup>[[13]](#references)</sup>

### [CVE-2024-27853]

Μια παράκαμψη του Gatekeeper στο macOS 14.4 (κυκλοφόρησε τον Μάρτιο του 2024), που οφειλόταν στον τρόπο με τον οποίο το `libarchive` χειριζόταν κακόβουλα αρχεία ZIP, επέτρεπε σε εφαρμογές να παρακάμπτουν τον έλεγχο. Ενημερώστε στην έκδοση 14.4 ή νεότερη, όπου η Apple αντιμετώπισε το πρόβλημα.<sup>[[1]](#references)</sup>

### [CVE-2024-44128](https://support.apple.com/en-us/121234)

Μια **ροή εργασίας Quick Action του Automator** , ενσωματωμένη σε εφαρμογή που είχε ληφθεί, μπορούσε να ενεργοποιηθεί χωρίς έλεγχο από το Gatekeeper, επειδή οι ροές εργασίας αντιμετωπίζονταν ως δεδομένα και εκτελούνταν από το βοηθητικό πρόγραμμα Automator εκτός της συνήθους διαδικασίας προτροπής συμβολαιογραφικής επικύρωσης. Έτσι, ένα ειδικά διαμορφωμένο `.app` που περιλαμβάνει Quick Action η οποία εκτελεί ένα σενάριο κελύφους (π.χ. μέσα στο `Contents/PlugIns/*.workflow/Contents/document.wflow`) μπορούσε να εκτελεστεί αμέσως κατά την εκκίνηση. Η Apple πρόσθεσε ένα επιπλέον παράθυρο διαλόγου συναίνεσης και διόρθωσε τη διαδρομή αξιολόγησης στα Ventura **13.7**, Sonoma **14.7** και Sequoia **15**.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quarantine-propagation-failures-at-extraction-and-copy-boundaries"></span>Αποτυχίες διάδοσης της καραντίνας στα όρια εξαγωγής και αντιγραφής

Μια μελέτη του 2024 εντόπισε κενά στη διάδοση στις εκδόσεις των iZip (ZIP/TAR/7Z), Archiver (ARCHIVER/ZIP/TAR/7Z), BetterZip (ZIP/TAR/7Z), WinRAR (ZIP/TAR/7Z) και 7z Utility (DMG/ZIP/7Z) που εξετάστηκαν· παρατήρησε επίσης ότι το χαρακτηριστικό χανόταν κατά τις αντιγραφές από κεντρικό υπολογιστή σε επισκέπτη μέσω VMware Tools. Αρκετοί προμηθευτές ανακοίνωσαν στη συνέχεια διορθώσεις, επομένως θεωρήστε αυτά τα ονόματα ενδείξεις για **επανέλεγχο ανά έκδοση** και όχι μόνιμη λίστα ευάλωτου λογισμικού. Το ίδιο πρόβλημα ορίων εμπιστοσύνης αφορά και τις εγγενείς ροές εργασιών Unix: τα `curl`/`scp` δεν προσθέτουν την ένδειξη καραντίνας, ενώ τα εργαλεία γραμμής εντολών `tar`/`unzip` δεν την κληρονομούν αυτόματα από το αρχείο-φορέα.<sup>[[15]](#references)</sup>

Για δοκιμές επιθετικής ασφάλειας, συγκρίνετε το αρχείο-φορέα και την τελική εφαρμογή μετά από **κάθε** μετάβαση μέσω προγράμματος περιήγησης, προγράμματος-πελάτη αλληλογραφίας, αρχείου, εικόνας δίσκου, συγχρονισμού στο cloud, κοινόχρηστου φακέλου και αντιγραφής VM. Μια ρητή απόρριψη από το `spctl` δεν διορθώνει ένα xattr που λείπει: χωρίς την ένδειξη καραντίνας, η συνήθης διαδικασία του Gatekeeper κατά το πρώτο άνοιγμα ενδέχεται να μην ζητήσει ποτέ αυτήν την αξιολόγηση.<sup>[[15]](#references)</sup>

```bash
# 1. Confirm the browser-downloaded carrier is quarantined
xattr -p com.apple.quarantine ./payload.zip

# 2. Extract/copy it through the application under test, then inspect the result
xattr -p com.apple.quarantine ./out/Payload.app || echo "QUARANTINE LOST"
spctl --assess --type execute -vv ./out/Payload.app

# 3. Enumerate every app bundle whose top-level directory lost the marker
find ./out -type d -name '*.app' -prune -exec sh -c \
  'for app do xattr -p com.apple.quarantine "$app" >/dev/null 2>&1 || echo "$app"; done' sh {} +
```

### <span class="translation-source-anchor" id="uchg-from-this-talk"></span>uchg (από αυτήν την [ομιλία](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf))

- Δημιουργήστε έναν κατάλογο που περιέχει μια εφαρμογή.
- Προσθέστε το uchg στην εφαρμογή.
- Συμπιέστε την εφαρμογή σε αρχείο tar.gz.
- Στείλτε το αρχείο tar.gz σε ένα θύμα.
- Το θύμα ανοίγει το αρχείο tar.gz και εκτελεί την εφαρμογή.
- Το Gatekeeper δεν ελέγχει την εφαρμογή.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="prevent-quarantine-xattr"></span>Αποτροπή του xattr καραντίνας

Σε ένα πακέτο «.app», αν δεν προστεθεί σε αυτό το xattr καραντίνας, κατά την εκτέλεσή του **δεν θα ενεργοποιηθεί το Gatekeeper**.

Δείτε το [Κόλπα του συστήματος αρχείων macOS](macos-fs-tricks/README.md#avoid-quarantine-xattrs-tricks) για πρωτογενείς μεθόδους που βασίζονται στο σύστημα αρχείων, σε σημαίες, ACL και AppleDouble και μπορούν να αποτρέψουν ή να απορρίψουν εκτεταμένα χαρακτηριστικά.





## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ασφάλεια πλατφορμών Apple: Πληροφορίες για το περιεχόμενο ασφάλειας του macOS Sonoma 14.4 (περιλαμβάνει το CVE-2024-27853)](https://support.apple.com/en-us/HT214084)
- [2] [Eclectic Light: Πώς το macOS παρακολουθεί πλέον την προέλευση των εφαρμογών](https://eclecticlight.co/2023/05/10/how-macos-now-tracks-the-provenance-of-apps/)
- [3] [Apple: Πληροφορίες για το περιεχόμενο ασφάλειας των macOS Sonoma 14.7 / Ventura 13.7 (CVE-2024-44128)](https://support.apple.com/en-us/121234)
- [4] [MacRumors: Το macOS 15 Sequoia καταργεί την παράκαμψη του Gatekeeper μέσω «Άνοιγμα» με Control-κλικ](https://www.macrumors.com/2024/08/06/macos-sequoia-gatekeeper-security-change/)
- [5] [WithSecure Labs: Η ανακάλυψη του CVE-2021-1810](https://labs.withsecure.com/publications/the-discovery-of-cve-2021-1810)
- [6] [CVE-2021-30990, Παράκαμψη του Gatekeeper στο macOS](https://ronmasas.com/posts/bypass-macos-gatekeeper)
- [7] [Τα Jamf Threat Labs εντοπίζουν ευπάθεια στο Safari που επιτρέπει την παράκαμψη του Gatekeeper](https://www.jamf.com/blog/jamf-threat-labs-safari-vuln-gatekeeper-bypass/)
- [8] [Τα Jamf Threat Labs εντοπίζουν ευπάθεια στο Archive Utility του macOS που επιτρέπει την παράκαμψη του Gatekeeper (CVE-2022-32910)](https://www.jamf.com/blog/jamf-threat-labs-macos-archive-utility-vulnerability/)
- [9] [Η αχίλλειος πτέρνα του Gatekeeper: Αποκαλύπτοντας μια ευπάθεια του macOS](https://www.microsoft.com/en-us/security/blog/2022/12/19/gatekeepers-achilles-heel-unearthing-a-macos-vulnerability/)
- [10] [F-Secure: Ανακάλυψη παράκαμψης του Gatekeeper (CVE-2023-27943)](https://blog.f-secure.com/discovery-of-gatekeeper-bypass-cve-2023-27943/)
- [11] [Εύρεση και αναφορά ενός exploit παράκαμψης του Gatekeeper με τη βοήθεια του Mac Monitor](https://redcanary.com/blog/gatekeeper-bypass-vulnerabilities/)
- [12] [CODE BLUE 2023: Παράκαμψη των μηχανισμών ασφάλειας και απορρήτου του macOS — Από τον Gatekeeper στην Προστασία Ακεραιότητας Συστήματος (Koh Nakagawa)](https://codeblue.jp/2023/result/pdf/cb23-bypassing-macos-security-and-privacy-mechanisms-from-gatekeeper-to-system-integrity-protection-by-koh-nakagawa.pdf)
- [13] [Apple: Σχετικά με το περιεχόμενο ασφαλείας του macOS Sonoma 14 (CVE-2023-41067)](https://support.apple.com/en-us/HT213940)
- [14] [Φόρουμ προγραμματιστών της Apple: Δοκιμή ενός προϊόντος με συμβολαιογραφική επικύρωση](https://developer.apple.com/forums/thread/130560)
- [15] [Unit 42: Παράκαμψη του Gatekeeper — Αποκαλύπτοντας αδυναμίες σε έναν μηχανισμό ασφάλειας του macOS](https://unit42.paloaltonetworks.com/gatekeeper-bypass-macos/)
{{#include ../../../banners/hacktricks-training.md}}
