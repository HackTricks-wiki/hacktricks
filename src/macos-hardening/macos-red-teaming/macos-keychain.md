# <span class="translation-source-anchor" id="macos-keychain"></span>Κλειδοθήκη macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-keychains"></span>Κύριες κλειδοθήκες

- Η **Κλειδοθήκη χρήστη** (`~/Library/Keychains/login.keychain-db`), η οποία χρησιμοποιείται για την αποθήκευση **διαπιστευτηρίων ειδικά για τον χρήστη** , όπως κωδικών πρόσβασης εφαρμογών και διαδικτύου, πιστοποιητικών που δημιουργούνται από τον χρήστη, κωδικών πρόσβασης δικτύου και δημόσιων/ιδιωτικών κλειδιών που δημιουργούνται από τον χρήστη.
- Η **Κλειδοθήκη συστήματος** (`/Library/Keychains/System.keychain`), στην οποία αποθηκεύονται **διαπιστευτήρια για ολόκληρο το σύστημα** , όπως κωδικοί πρόσβασης Wi-Fi, πιστοποιητικά ρίζας συστήματος, ιδιωτικά κλειδιά συστήματος και κωδικοί πρόσβασης εφαρμογών συστήματος.<sup>[[1]](#references)</sup>
  - Είναι δυνατό να εντοπίσετε άλλα στοιχεία, όπως πιστοποιητικά, στο `/System/Library/Keychains/*`
- Η **κλειδοθήκη προστασίας δεδομένων** ανά χρήστη εμφανίζεται ως **Τοπικά στοιχεία** ή **iCloud** στην Πρόσβαση Κλειδοθήκης. Είναι ξεχωριστή από την `login.keychain-db` και περιλαμβάνει στοιχεία που είναι διαθέσιμα μόνο τοπικά, καθώς και στοιχεία που συγχρονίζονται· το `security` είναι κυρίως εργαλείο για κλειδοθήκες βασισμένες σε αρχεία, επομένως ένα σύντομο αποτέλεσμα της `dump-keychain` δεν αποκλείει την ύπαρξη διαπιστευτηρίων εδώ.<sup>[[5]](#references)</sup>
- Στο **iOS** υπάρχει μόνο μία **Κλειδοθήκη** , η οποία βρίσκεται στο `/private/var/Keychains/`. Αυτός ο φάκελος περιέχει επίσης βάσεις δεδομένων για το `TrustStore`, τις αρχές έκδοσης πιστοποιητικών (`caissuercache`) και τις εγγραφές OSCP (`ocspache`).
  - Οι εφαρμογές περιορίζονται στην πρόσβαση μόνο στην ιδιωτική τους περιοχή της κλειδοθήκης, με βάση το αναγνωριστικό εφαρμογής τους.

### <span class="translation-source-anchor" id="password-keychain-access"></span>Πρόσβαση στην κλειδοθήκη κωδικών πρόσβασης

Μια αντιγραμμένη κλειδοθήκη **βασισμένη σε αρχείο** δεν είναι απλό κείμενο. Για την αποκρυπτογράφηση των προστατευμένων στοιχείων της εκτός σύνδεσης απαιτείται ο κωδικός πρόσβασης της κλειδοθήκης ή ισοδύναμο κρυπτογραφικό υλικό· Το [**Chainbreaker**](https://github.com/n0fate/chainbreaker) υποστηρίζει αυτήν τη μορφή.<sup>[[1]](#references)</sup> Αυτό διαφέρει από την ανάγνωση σε πραγματικό χρόνο σε μια ξεκλείδωτη συνεδρία χρήστη, όπου τα στοιχεία ελέγχου πρόσβασης των στοιχείων μπορεί να επιτρέψουν την ανάγνωση ή να εμφανίσουν ένα μήνυμα επιβεβαίωσης, χωρίς να απαιτείται ξανά ο κωδικός πρόσβασης σύνδεσης. Η κλειδοθήκη προστασίας δεδομένων χρησιμοποιεί διαφορετικό μοντέλο προστασίας και ομάδων πρόσβασης.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="keychain-entries-protections"></span>Προστασίες εγγραφών κλειδοθήκης

### <span class="translation-source-anchor" id="file-based-keychain-acls"></span>ACL κλειδοθήκης βασισμένης σε αρχείο

Οι κανόνες ACL του `SecAccess` και λίστας διαμερισμάτων παρακάτω περιγράφουν κλειδοθήκες **βασισμένες σε αρχεία** . Τα στοιχεία της κλειδοθήκης προστασίας δεδομένων χρησιμοποιούν αντ’ αυτού ομάδες πρόσβασης υπογεγραμμένες με κώδικα και προαιρετικές συνθήκες `SecAccessControl`· μην εξάγετε συμπεράσματα για την προσβασιμότητά τους από μια αποτύπωση ACL κλειδοθήκης βασισμένης σε αρχείο.<sup>[[5]](#references)</sup>

Κάθε εγγραφή σε κλειδοθήκη βασισμένη σε αρχείο διέπεται από **Λίστες ελέγχου πρόσβασης (ACL)** , οι οποίες καθορίζουν ποιος μπορεί να εκτελεί διάφορες ενέργειες στην εγγραφή της κλειδοθήκης, όπως:<sup>[[1]](#references)[[2]](#references)</sup>

- **`kSecACLAuthorizationExportClear`**: Επιτρέπει στον κάτοχο να λάβει το μυστικό σε μορφή απλού κειμένου.
- **`kSecACLAuthorizationExportWrapped`**: Επιτρέπει στον κάτοχο να λάβει το απλό κείμενο κρυπτογραφημένο με έναν άλλο παρεχόμενο κωδικό πρόσβασης.
- **`kSecACLAuthorizationAny`**: Επιτρέπει στον κάτοχο να εκτελέσει οποιαδήποτε ενέργεια.

Οι ACL συνοδεύονται επίσης από μια **λίστα αξιόπιστων εφαρμογών** που μπορούν να εκτελούν αυτές τις ενέργειες χωρίς να ζητείται επιβεβαίωση. Αυτή μπορεί να είναι:<sup>[[1]](#references)</sup>

- **N`il`** (δεν απαιτείται εξουσιοδότηση, **όλοι είναι αξιόπιστοι**)
- Μια **κενή** λίστα (**κανείς** δεν είναι αξιόπιστος)
- **Κατάλογος** συγκεκριμένων **εφαρμογών**.

Επίσης, η καταχώριση μπορεί να περιέχει το κλειδί **`kSecACLAuthorizationPartitionID`,** το οποίο χρησιμοποιείται για την αναγνώριση των **teamid, apple** και **cdhash.**<sup>[[1]](#references)[[2]](#references)</sup>

- Αν καθορίζεται το **teamid** , η εφαρμογή πρέπει να έχει το **ίδιο teamid** για να **προσπελάσει την τιμή της καταχώρισης** **χωρίς** **προτροπή**.
- Αν καθορίζεται το **apple** , τότε η εφαρμογή πρέπει να είναι **υπογεγραμμένη** από την **Apple**.
- Αν καθορίζεται το **cdhash** , τότε η **εφαρμογή** πρέπει να έχει το συγκεκριμένο **cdhash**.

### <span class="translation-source-anchor" id="creating-a-file-based-keychain-entry"></span>Δημιουργία καταχώρισης κλειδοθήκης με βάση αρχείο

Όταν δημιουργείται μια **νέα** **καταχώριση** μέσω του **`Keychain Access.app`**, ισχύουν οι ακόλουθοι κανόνες:<sup>[[1]](#references)</sup>

- Όλες οι εφαρμογές μπορούν να κρυπτογραφούν.
- **Καμία εφαρμογή** δεν μπορεί να εξαγάγει/αποκρυπτογραφήσει (χωρίς να ζητηθεί από τον χρήστη).
- Όλες οι εφαρμογές μπορούν να δουν τον έλεγχο ακεραιότητας.
- Καμία εφαρμογή δεν μπορεί να αλλάξει τις ACL.
- Το **partitionID** ορίζεται σε **`apple`**.

Όταν μια **εφαρμογή δημιουργεί μια καταχώριση στην κλειδοθήκη**, οι κανόνες διαφέρουν ελαφρώς:<sup>[[1]](#references)</sup>

- Όλες οι εφαρμογές μπορούν να κρυπτογραφούν.
- Μόνο η **εφαρμογή που δημιούργησε την καταχώριση** (ή οποιεσδήποτε άλλες εφαρμογές έχουν προστεθεί ρητά) μπορεί να εξαγάγει/αποκρυπτογραφήσει (χωρίς να ζητηθεί από τον χρήστη).
- Όλες οι εφαρμογές μπορούν να δουν τον έλεγχο ακεραιότητας.
- Καμία εφαρμογή δεν μπορεί να αλλάξει τις ACL.
- Το **partitionID** ορίζεται σε **`teamid:[teamID here]`**.

## <span class="translation-source-anchor" id="accessing-the-keychain"></span>Πρόσβαση στην κλειδοθήκη

### `security`

```bash
# List keychains
security list-keychains

# Dump all metadata and decrypted secrets (a lot of pop-ups)
security dump-keychain -a -d

# Find generic password for the "Slack" account and print the secrets
security find-generic-password -a "Slack" -g

# Change the specified entry's PartitionID value
security set-generic-password-partition-list \
  -s "test service" -a "test account" \
  -S 'apple-tool:,apple:,teamid:TEAMID' \
  -k 'KEYCHAIN_PASSWORD' ~/Library/Keychains/login.keychain-db

# Dump specifically the user keychain
security dump-keychain ~/Library/Keychains/login.keychain-db
```

Το `-S` ορίζει τη λίστα διαμερισμάτων του στοιχείου, ενώ το `-k` παρέχει τον τρέχοντα κωδικό πρόσβασης της κλειδοθήκης που απαιτείται για αυτήν την αλλαγή· η σημαία που δέχεται κωδικό πρόσβασης έχει καταργηθεί.<sup>[[4]](#references)</sup> Μια επιτυχής ενημέρωση δεν αποδεικνύει ότι μια μεταγενέστερη ανάγνωση θα γίνει χωρίς ειδοποίηση: ένα παρατηρημένο, απενεργοποιημένο πρωτότυπο εξακολουθούσε να εμφανίζει προτροπή επιβεβαίωσης όταν αναζητούσε το στοιχείο μέσω του `Security.framework`. Ένα αντίστοιχο αναγνωριστικό διαμερίσματος αποτελεί μόνο ένα μέρος των ελέγχων ACL και αξιόπιστων εφαρμογών που περιγράφονται παραπάνω, επομένως επαληθεύστε την πραγματική διαδρομή ανάγνωσης.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="apis"></span>API

> [!TIP]
> Η **απαρίθμηση και εξαγωγή των περιεχομένων της κλειδοθήκης** για μυστικά που **δεν προκαλούν προτροπή** μπορεί να γίνει με το εργαλείο [**LockSmith**](https://github.com/its-a-feature/LockSmith)
>
> Άλλα τελικά σημεία API βρίσκονται στον πηγαίο κώδικα του [**SecKeyChain.h**](https://opensource.apple.com/source/libsecurity_keychain/libsecurity_keychain-55017/lib/SecKeychain.h.auto.html).

Καταχωρίστε και λάβετε **πληροφορίες** για κάθε καταχώριση στην αλυσίδα κλειδιών χρησιμοποιώντας το **Security Framework** ή μπορείτε επίσης να ελέγξετε το εργαλείο CLI ανοιχτού κώδικα της Apple [**security**](https://opensource.apple.com/source/Security/Security-59306.61.1/SecurityTool/macOS/security.c.auto.html). Ορισμένα παραδείγματα API:<sup>[[1]](#references)</sup>

- Το API **`SecItemCopyMatching`** παρέχει πληροφορίες για κάθε καταχώριση, ενώ υπάρχουν ορισμένα χαρακτηριστικά που μπορείτε να ορίσετε κατά τη χρήση του:
  - **`kSecReturnData`**: Αν είναι true, θα επιχειρήσει να αποκρυπτογραφήσει τα δεδομένα (ορίστε το σε false για να αποφύγετε πιθανά αναδυόμενα παράθυρα)
  - **`kSecReturnRef`**: Λάβετε μια αναφορά αντικειμένου για ένα κλειδί, πιστοποιητικό ή ταυτότητα· τα στοιχεία κωδικού πρόσβασης δεν έχουν αυτήν την αναπαράσταση αντικειμένου. Χρησιμοποιήστε το `kSecReturnPersistentRef` για να προσδιορίσετε έναν κωδικό πρόσβασης σε ένα μεταγενέστερο, στοχευμένο ερώτημα.<sup>[[6]](#references)</sup>
  - **`kSecReturnAttributes`**: Λάβετε μεταδεδομένα για τις καταχωρίσεις
  - **`kSecMatchLimit`**: Πόσα αποτελέσματα θα επιστραφούν
  - **`kSecClass`**: Τι είδους καταχώριση στην αλυσίδα κλειδιών

Λάβετε τις **ACL** κάθε καταχώρισης:<sup>[[1]](#references)</sup>

- Με το API **`SecAccessCopyACLList`** μπορείτε να λάβετε την **ACL για το στοιχείο της αλυσίδας κλειδιών**. Επιστρέφει μια λίστα ACL (όπως η `kSecACLAuthorizationExportClear` και οι υπόλοιπες που αναφέρθηκαν προηγουμένως), όπου κάθε καταχώριση έχει τα εξής:<sup>[[1]](#references)[[2]](#references)</sup>
  - Περιγραφή
  - **Λίστα αξιόπιστων εφαρμογών**. Αυτές μπορεί να είναι:
    - Μια εφαρμογή: /Applications/Slack.app
    - Ένα δυαδικό αρχείο: /usr/libexec/airportd
    - Μια ομάδα: group://AirPort

Εξαγωγή των δεδομένων:<sup>[[1]](#references)</sup>

- Το API **`SecKeychainItemCopyContent`** λαμβάνει το απλό κείμενο
- Το API **`SecItemExport`** εξάγει τα κλειδιά και τα πιστοποιητικά, αλλά ενδέχεται να χρειαστεί να ορίσετε κωδικούς πρόσβασης για να εξαγάγετε το περιεχόμενο κρυπτογραφημένο

Και αυτές είναι οι **προϋποθέσεις** για να μπορείτε να **εξαγάγετε ένα μυστικό χωρίς προτροπή**:<sup>[[1]](#references)</sup>

- Αν έχουν καταχωριστεί **1 ή περισσότερες αξιόπιστες** εφαρμογές:
  - Απαιτούνται οι κατάλληλες **εξουσιοδοτήσεις** (**`Nil`** ή να **συμπεριλαμβάνεστε** στη λίστα επιτρεπόμενων εφαρμογών της εξουσιοδότησης για πρόσβαση στις πληροφορίες του μυστικού)
  - Η υπογραφή κώδικα πρέπει να αντιστοιχεί στο **PartitionID**
  - Η υπογραφή κώδικα πρέπει να αντιστοιχεί σε αυτήν μιας **αξιόπιστης εφαρμογής** (ή να είστε μέλος της σωστής ομάδας KeychainAccessGroup)
- Αν **όλες οι εφαρμογές είναι έμπιστες**:
  - Χρειάζονται τα κατάλληλα **δικαιώματα**
  - Η υπογραφή κώδικα πρέπει να αντιστοιχεί στο **PartitionID**
    - Αν δεν υπάρχει **PartitionID**, τότε αυτό δεν χρειάζεται

> [!CAUTION]
> Επομένως, αν έχει καταχωριστεί **1 εφαρμογή**, πρέπει να **εισαγάγετε κώδικα σε αυτήν την εφαρμογή**.
>
> Αν στο **partitionID** αναφέρεται το **apple** , μπορείτε να αποκτήσετε πρόσβαση μέσω του **`osascript`** , καθώς έτσι μπορείτε να χρησιμοποιήσετε οτιδήποτε εμπιστεύεται όλες τις εφαρμογές με το apple στο partitionID. Μπορείτε επίσης να χρησιμοποιήσετε την **`Python`** για αυτό.

### <span class="translation-source-anchor" id="two-additional-attributes"></span>Δύο επιπλέον χαρακτηριστικά

- **Αόρατο**: Είναι μια λογική σημαία για την **απόκρυψη** της καταχώρισης από την εφαρμογή **UI** Keychain<sup>[[1]](#references)</sup>
- **Γενικά**: Χρησιμοποιείται για την αποθήκευση **μεταδεδομένων** (άρα ΔΕΝ ΕΙΝΑΙ ΚΡΥΠΤΟΓΡΑΦΗΜΕΝΑ)<sup>[[1]](#references)</sup>
  - Η Microsoft αποθήκευε σε απλό κείμενο όλα τα διακριτικά ανανέωσης για πρόσβαση σε ευαίσθητα τελικά σημεία.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="data-protection-keychain-enumerate-then-query-one-item"></span>Keychain προστασίας δεδομένων: απαρίθμηση και, στη συνέχεια, αναζήτηση ενός στοιχείου

Εκτελέστε το `SecItemCopyMatching` από μια **υπογεγραμμένη εφαρμογή στο περιβάλλον σύνδεσης του χρήστη-στόχου** με `kSecUseDataProtectionKeychain: true`· μην θεωρείτε δεδομένο ότι το `security dump-keychain` ή ένα προεπιλεγμένο ερώτημα SecItem αναζήτησε σε αυτό το αποθετήριο. Ο καλών βλέπει μόνο τις εξουσιοδοτημένες ομάδες πρόσβασής του.<sup>[[5]](#references)</sup>

Αν ο κώδικας δοκιμής εκτελείται μέσα σε άλλη διεργασία, η πρόσβασή του στο keychain προστασίας δεδομένων ακολουθεί τα δικαιώματα της εφαρμογής-ξενιστή. Επιθεωρήστε τα πραγματικά δικαιώματα της υπογεγραμμένης εφαρμογής με το `codesign -d --entitlements - /path/to/Target.app` και ανατρέξτε στο [δικαιώματα υπογραφής κώδικα του macOS](../macos-security-and-privilege-escalation/macos-security-protections/macos-dangerous-entitlements.md) για σχετικούς ελέγχους.<sup>[[7]](#references)</sup>

Αρχικά, ζητήστε **μόνο τα χαρακτηριστικά** για μία κλάση στοιχείων. Το `kSecAttrSynchronizableAny` περιλαμβάνει τόσο τοπικά στοιχεία όσο και αντιστοιχίες συγχρονισμένες με το iCloud· αν το παραλείψετε, εξαιρούνται τα συγχρονιζόμενα στοιχεία.<sup>[[8]](#references)</sup> Το `kSecUseAuthenticationUISkip` αποτρέπει την εμφάνιση διεπαφής ελέγχου ταυτότητας κατά την ευρεία απαρίθμηση, με τίμημα την παράλειψη προστατευμένων αντιστοιχιών.<sup>[[9]](#references)</sup> Αν χρειάζεται, επαναλάβετε με `kSecClassInternetPassword`.

```swift
import Security
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecUseDataProtectionKeychain as String: true,
    kSecAttrSynchronizable as String: kSecAttrSynchronizableAny,
    kSecMatchLimit as String: kSecMatchLimitAll,
    kSecReturnAttributes as String: true,
    kSecUseAuthenticationUI as String: kSecUseAuthenticationUISkip
]
var result: CFTypeRef?
let status = SecItemCopyMatching(query as CFDictionary, &result)
print(status)
if status == errSecSuccess, let items = result as? [[String: Any]] {
    for item in items { print(item) }
}
```

Για μια επιτρεπόμενη ανάγνωση μυστικού, δημιουργήστε ένα **νέο**, περιορισμένο ερώτημα για το επιλεγμένο στοιχείο (για παράδειγμα, κλάση, υπηρεσία και λογαριασμό), ορίστε `kSecReturnData: true` και `kSecMatchLimit: kSecMatchLimitOne` και αναμένετε έλεγχο ταυτότητας για το συγκεκριμένο στοιχείο ή σφάλμα. **Μην** συνδυάζετε το `kSecReturnData` με το `kSecMatchLimitAll` για στοιχεία κωδικών πρόσβασης.<sup>[[10]](#references)</sup> Ένα αποτέλεσμα `errSecItemNotFound` μπορεί επίσης να οφείλεται σε λάθος αποθηκευτικό χώρο, φίλτρο συγχρονισμού, ή απουσία δικαιώματος ομάδας πρόσβασης και όχι σε ανύπαρκτο διαπιστευτήριο.<sup>[[5]](#references)[[7]](#references)[[8]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [#OBTS v5.0: «Παραβιάζοντας το macOS Keychain» - Cody Thomas](https://www.youtube.com/watch?v=jKE1ZW33JpY)
- [2] [Προγραμματιστής Apple — kSecACLAuthorizationExportClear](https://developer.apple.com/documentation/security/ksecaclauthorizationexportclear)
- [3] [Kaspersky Securelist - Νέα έκδοση του υποκλέπτη MacSync για macOS στοχεύει λάτρεις των κρυπτονομισμάτων και προγραμματιστές](https://securelist.com/macsync-new-version/121383/)
- [4] [Αντίγραφο της σελίδας man του Apple security(1)](https://keith.github.io/xcode-man-pages/security.1.html)
- [5] [Apple TN3137 — Σχετικά με τα API και τις υλοποιήσεις της κλειδοθήκης στο Mac](https://developer.apple.com/documentation/Technotes/tn3137-on-mac-keychains)
- [6] [Φόρουμ προγραμματιστών Apple — SecItem: Βασικές αρχές](https://developer.apple.com/forums/thread/724023)
- [7] [Φόρουμ προγραμματιστών Apple — SecItem: Παγίδες και βέλτιστες πρακτικές](https://developer.apple.com/forums/thread/724013)
- [8] [Προγραμματιστής Apple — kSecAttrSynchronizable](https://developer.apple.com/documentation/security/ksecattrsynchronizable)
- [9] [Apple Developer — Πρόσβαση σε στοιχεία της κλειδοθήκης με Face ID ή Touch ID](https://developer.apple.com/documentation/localauthentication/accessing-keychain-items-with-face-id-or-touch-id)
- [10] [Προγραμματιστής Apple — SecItemCopyMatching](https://developer.apple.com/documentation/security/secitemcopymatching%28_%3A_%3A%29)
{{#include ../../banners/hacktricks-training.md}}
