# <span class="translation-source-anchor" id="secure-desktop-accessibility-registry-propagation-lpe-regpwn"></span>Κλιμάκωση δικαιωμάτων μέσω διάδοσης μητρώου προσβασιμότητας στην Ασφαλή επιφάνεια εργασίας (RegPwn)

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Επισκόπηση

Αυτή η σελίδα περιγράφει τη **συμπεριφορά πριν από τη διόρθωση**: η MDSec ανέφερε ότι το RegPwn διορθώθηκε στις **ενημερώσεις της Τρίτης ενημερώσεων ασφαλείας του Μαρτίου 2026**.<sup>[[1]](#references)</sup>

Οι δυνατότητες προσβασιμότητας των Windows αποθηκεύουν τη διαμόρφωση χρήστη στο HKCU και τη μεταφέρουν σε θέσεις HKLM ανά περίοδο λειτουργίας. Κατά τη μετάβαση στην **Ασφαλή επιφάνεια εργασίας** (οθόνη κλειδώματος ή προτροπή UAC), τα στοιχεία **SYSTEM** αντιγράφουν ξανά αυτές τις τιμές. Αν το **κλειδί HKLM ανά περίοδο λειτουργίας είναι εγγράψιμο από τον χρήστη**, γίνεται ένα προνομιακό σημείο εγγραφής που μπορεί να ανακατευθυνθεί με **συμβολικούς συνδέσμους μητρώου**, επιτρέποντας **αυθαίρετη εγγραφή στο μητρώο ως SYSTEM**.<sup>[[1]](#references)</sup>

Η τεχνική RegPwn εκμεταλλεύεται αυτήν την αλυσίδα διάδοσης με ένα μικρό χρονικό παράθυρο αγώνα, το οποίο σταθεροποιείται μέσω ενός **opportunistic lock (oplock)** σε ένα αρχείο που χρησιμοποιείται από το `osk.exe`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="registry-propagation-chain-accessibility---secure-desktop"></span>Αλυσίδα διάδοσης μητρώου (Προσβασιμότητα -> Ασφαλής επιφάνεια εργασίας)

Παράδειγμα δυνατότητας: **Πληκτρολόγιο οθόνης** (`osk`). Οι σχετικές θέσεις είναι:

- **Λίστα δυνατοτήτων για όλο το σύστημα**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs`
- **Διαμόρφωση ανά χρήστη (εγγράψιμη από τον χρήστη)**:
  - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
- **Διαμόρφωση HKLM ανά περίοδο λειτουργίας (δημιουργείται από το `winlogon.exe`, εγγράψιμη από τον χρήστη)**:
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- **Κυψέλη προφίλ LocalSystem (πλαίσιο SYSTEM)**:
  - `HKU\.DEFAULT\Software\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`

Το `HKU\.DEFAULT` είναι η **κυψέλη προφίλ LocalSystem**, όχι το πρότυπο προεπιλεγμένου προφίλ που χρησιμοποιείται για τη δημιουργία νέων προφίλ χρηστών (`C:\Users\Default\NTUSER.DAT`).<sup>[[3]](#references)[[4]](#references)</sup>

Διάδοση κατά τη μετάβαση σε ασφαλή επιφάνεια εργασίας (απλοποιημένα):

1. Ο **χρήστης `atbroker.exe`** αντιγράφει το `HKCU\...\ATConfig\osk` στο `HKLM\...\Session<session id>\ATConfig\osk`.
2. Το **SYSTEM `atbroker.exe`** αντιγράφει το `HKLM\...\Session<session id>\ATConfig\osk` στο `HKU\.DEFAULT\...\ATConfig\osk`.
3. Το **SYSTEM `osk.exe`** αντιγράφει το `HKU\.DEFAULT\...\ATConfig\osk` πίσω στο `HKLM\...\Session<session id>\ATConfig\osk`.

Αν το υποδέντρο HKLM της περιόδου λειτουργίας είναι εγγράψιμο από τον χρήστη, τα βήματα 2/3 παρέχουν δυνατότητα εγγραφής ως SYSTEM μέσω μιας θέσης που ο χρήστης μπορεί να αντικαταστήσει.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-arbitrary-system-registry-write-via-registry-links"></span>Πρωτογενής δυνατότητα: Αυθαίρετη εγγραφή στο μητρώο ως SYSTEM μέσω συνδέσμων μητρώου

Αντικαταστήστε το εγγράψιμο από τον χρήστη κλειδί ανά περίοδο λειτουργίας με έναν **συμβολικό σύνδεσμο μητρώου** που δείχνει σε έναν προορισμό της επιλογής του εισβολέα. Όταν πραγματοποιηθεί η αντιγραφή από το SYSTEM, ακολουθεί τον σύνδεσμο και γράφει τιμές που ελέγχονται από τον εισβολέα στο αυθαίρετο κλειδί-στόχο.

Βασική ιδέα:

- Προορισμός εγγραφής του θύματος (εγγράψιμος από τον χρήστη):
  - `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\osk`
- Ο εισβολέας αντικαθιστά αυτό το κλειδί με έναν **σύνδεσμο μητρώου** προς οποιοδήποτε άλλο κλειδί.
- Το SYSTEM πραγματοποιεί την αντιγραφή και γράφει στο κλειδί που επέλεξε ο εισβολέας με δικαιώματα SYSTEM.

Αυτό παρέχει μια πρωτογενή δυνατότητα **αυθαίρετης εγγραφής στο μητρώο ως SYSTEM** .<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="winning-the-race-window-with-oplocks"></span>Κερδίζοντας το παράθυρο χρονισμού με Oplocks

Υπάρχει ένα σύντομο παράθυρο χρονισμού ανάμεσα στην εκκίνηση του **SYSTEM `osk.exe`** και την εγγραφή του κλειδιού ανά συνεδρία. Για να είναι αξιόπιστη η διαδικασία, το exploit τοποθετεί ένα **oplock** στο:

```
C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml
```

Όταν ενεργοποιηθεί το oplock, ο εισβολέας αντικαθιστά το κλειδί HKLM ανά συνεδρία με έναν σύνδεσμο μητρώου, αφήνει να ολοκληρωθεί η εγγραφή από το SYSTEM και μετά αφαιρεί τον σύνδεσμο.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="example-exploitation-flow-high-level"></span>Ροή εκμετάλλευσης (σε υψηλό επίπεδο)

1. Λάβετε το τρέχον **αναγνωριστικό συνεδρίας** από το διακριτικό πρόσβασης.
2. Εκκινήστε ένα κρυφό στιγμιότυπο του `osk.exe` και περιμένετε για λίγο (ώστε να διασφαλίσετε ότι θα ενεργοποιηθεί το oplock).
3. Εγγράψτε τιμές που ελέγχει ο εισβολέας στα εξής:
   - `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\osk`
4. Ορίστε ένα **oplock** στο `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`.
5. Ενεργοποιήστε την **Ασφαλή επιφάνεια εργασίας** (`LockWorkstation()`), ώστε να εκκινηθούν τα SYSTEM `atbroker.exe` / `osk.exe`.
6. Όταν ενεργοποιηθεί το oplock, αντικαταστήστε το `HKLM\...\Session<session id>\ATConfig\osk` με έναν **σύνδεσμο μητρώου** προς έναν αυθαίρετο στόχο.
7. Περιμένετε για λίγο να ολοκληρωθεί η αντιγραφή από το SYSTEM και, στη συνέχεια, αφαιρέστε τον σύνδεσμο.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="converting-the-primitive-to-system-execution"></span>Μετατροπή του πρωτογενούς μηχανισμού σε εκτέλεση ως SYSTEM

Μια απλή ακολουθία είναι η αντικατάσταση μιας τιμής **ρύθμισης παραμέτρων υπηρεσίας** (π.χ. `ImagePath`) και στη συνέχεια η εκκίνηση της υπηρεσίας. Το PoC του RegPwn αντικαθιστά το `ImagePath` του **`msiserver`** και το ενεργοποιεί δημιουργώντας ένα στιγμιότυπο του **αντικειμένου COM του MSI**, με αποτέλεσμα την εκτέλεση κώδικα ως **SYSTEM** .<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="related"></span>Σχετικά

Για τις πολιτικές που ελέγχουν τα μηνύματα προτροπής ανύψωσης UAC, ανατρέξτε στο [UAC - Έλεγχος λογαριασμού χρήστη](../authentication-credentials-uac-and-efs/uac-user-account-control.md#uac).

Για άλλες συμπεριφορές της Ασφαλούς επιφάνειας εργασίας / του UIAccess, δείτε:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [2] [PoC του RegPwn](https://github.com/mdsecactivebreach/RegPwn)
- [3] [Ο χρήστης .Default δεν είναι ο προεπιλεγμένος χρήστης - The Old New Thing](https://devblogs.microsoft.com/oldnewthing/20070302-00/?p=27783)
- [4] [Προσαρμογή του προεπιλεγμένου προφίλ χρήστη με χρήση του CopyProfile - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/customize-the-default-user-profile-by-using-copyprofile?view=windows-11)

{{#include ../../banners/hacktricks-training.md}}
