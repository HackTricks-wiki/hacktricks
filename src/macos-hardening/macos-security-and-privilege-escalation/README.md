# <span class="translation-source-anchor" id="macos-security--privilege-escalation"></span>Ασφάλεια macOS και κλιμάκωση προνομίων

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-macos"></span>Βασικά στοιχεία του macOS

Αν δεν είστε εξοικειωμένοι με το macOS, ξεκινήστε από τα βασικά και τις παρακάτω αναφορές για απόκριση σε περιστατικά, ανάλυση κακόβουλου λογισμικού και εντολές.<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup><sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

- Ειδικά **αρχεία και δικαιώματα του macOS:**


{{#ref}}
macos-files-folders-and-binaries/
{{#endref}}

- Συνήθεις **χρήστες** του macOS


{{#ref}}
macos-users.md
{{#endref}}

- **AppleFS**


{{#ref}}
macos-applefs.md
{{#endref}}

- Η **αρχιτεκτονική** του **πυρήνα**


{{#ref}}
mac-os-architecture/
{{#endref}}

- Συνήθεις **υπηρεσίες δικτύου και πρωτόκολλα του macOS**


{{#ref}}
macos-protocols.md
{{#endref}}

- **macOS ανοιχτού κώδικα:** Το [Apple Open Source](https://opensource.apple.com/) συνδέει με δημοσιευμένα στοιχεία του λειτουργικού συστήματος μέσω του [καταλόγου εκδόσεων](https://opensource.apple.com/releases/). Για περιήγηση στον πηγαίο κώδικα, χρησιμοποιήστε τους συνδέσμους GitHub του καταλόγου αντί για τις παλιές διευθύνσεις URL `/source/...`.<sup>[[6]](#references)</sup>
  - Επιλέξτε την ετικέτα έκδοσης macOS στο [distribution-macOS](https://github.com/apple-oss-distributions/distribution-macOS) και ακολουθήστε το submodule του στοιχείου που είναι καρφιτσωμένο σε συγκεκριμένη έκδοση, για να εξετάσετε τον δημοσιευμένο πηγαίο κώδικα εκείνης της έκδοσης, αντί να υποθέσετε ότι ο κλάδος `main` του στοιχείου αντιστοιχεί σε αυτήν.<sup>[[7]](#references)</sup>
  - Για μεμονωμένα στοιχεία, όπως το [dyld](https://github.com/apple-oss-distributions/dyld), χρησιμοποιήστε τις **Ετικέτες** για να επιλέξετε μια έκδοση και να κατεβάσετε το στιγμιότυπό της σε μορφή **tar.gz** ή **zip** (για παράδειγμα, το [αρχείο πηγαίου κώδικα dyld-852.2](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)).<sup>[[8]](#references)[[9]](#references)</sup> Δείτε επίσης την [αρχιτεκτονική του πυρήνα XNU](mac-os-architecture/).

### <span class="translation-source-anchor" id="macos-mdm"></span>MDM του macOS

Σε εταιρικά περιβάλλοντα, τα συστήματα macOS συχνά διαχειρίζονται μέσω της διαχείρισης κινητών συσκευών (MDM). Επομένως, από τη σκοπιά ενός επιτιθέμενου, είναι χρήσιμο να κατανοήσει κανείς πώς λειτουργεί το MDM:


{{#ref}}
../macos-red-teaming/macos-mdm/
{{#endref}}

### <span class="translation-source-anchor" id="macos---inspecting-debugging-and-fuzzing"></span>macOS - Επιθεώρηση, αποσφαλμάτωση και fuzzing


{{#ref}}
macos-apps-inspecting-debugging-and-fuzzing/
{{#endref}}

## <span class="translation-source-anchor" id="macos-security-protections"></span>Προστασίες ασφαλείας του macOS


{{#ref}}
macos-security-protections/
{{#endref}}

## <span class="translation-source-anchor" id="attack-surface"></span>Επιφάνεια επίθεσης

### <span class="translation-source-anchor" id="file-permissions"></span>Δικαιώματα αρχείων

Αν μια **διεργασία που εκτελείται ως root γράψει** ένα αρχείο το οποίο μπορεί να ελέγξει ένας χρήστης, ο χρήστης θα μπορούσε να το εκμεταλλευτεί για να **κλιμακώσει τα προνόμιά του**.\
Αυτό θα μπορούσε να συμβεί στις ακόλουθες περιπτώσεις:

- Το αρχείο που χρησιμοποιείται έχει ήδη δημιουργηθεί από χρήστη (ανήκει στον χρήστη)
- Ο χρήστης έχει δικαίωμα εγγραφής στο αρχείο που χρησιμοποιείται μέσω μιας ομάδας
- Το αρχείο που χρησιμοποιείται βρίσκεται σε κατάλογο που ανήκει στον χρήστη (ο χρήστης θα μπορούσε να δημιουργήσει το αρχείο)
- Το αρχείο που χρησιμοποιείται βρίσκεται σε κατάλογο που ανήκει στον root, αλλά ο χρήστης έχει δικαίωμα εγγραφής σε αυτόν μέσω μιας ομάδας (ο χρήστης θα μπορούσε να δημιουργήσει το αρχείο)

Η δυνατότητα **δημιουργίας ενός αρχείου** που πρόκειται να **χρησιμοποιηθεί από τον root** επιτρέπει σε έναν χρήστη να **εκμεταλλευτεί το περιεχόμενό του** ή ακόμη και να δημιουργήσει **συμβολικούς/σκληρούς συνδέσμους** που να το παραπέμπουν αλλού.

Για αυτού του είδους τα τρωτά σημεία, μην ξεχάσετε να **ελέγξετε ευάλωτα προγράμματα εγκατάστασης `.pkg`**:


{{#ref}}
macos-files-folders-and-binaries/macos-installers-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="file-extension--url-scheme-app-handlers"></span>Χειριστές επεκτάσεων αρχείων και σχημάτων URL εφαρμογών

Οι μη αναμενόμενες εφαρμογές που έχουν καταχωριστεί για επεκτάσεις αρχείων ή σχήματα URL ενδέχεται να αποκαλύψουν χρήσιμες επιφάνειες επίθεσης ή ευκαιρίες παραβίασης χειριστών.


{{#ref}}
macos-file-extension-apps.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-tcc--sip-privilege-escalation"></span>Κλιμάκωση προνομίων TCC / SIP στο macOS

Στο macOS, οι **εφαρμογές και τα δυαδικά αρχεία μπορούν να έχουν δικαιώματα** πρόσβασης σε φακέλους ή ρυθμίσεις, γεγονός που τους παρέχει περισσότερα προνόμια σε σχέση με άλλα.

Επομένως, ένας εισβολέας που θέλει να παραβιάσει με επιτυχία ένα μηχάνημα macOS θα χρειαστεί να **κλιμακώσει τα προνόμιά του στο TCC** (ή ακόμη και να **παρακάμψει το SIP**, ανάλογα με τις ανάγκες του).

Αυτά τα προνόμια συνήθως εκχωρούνται μέσω των **δικαιωμάτων** υπογραφής κώδικα ή μέσω πρόσβασης εγκεκριμένης από τον χρήστη, η οποία καταγράφεται στις **βάσεις δεδομένων TCC**. Ορισμένα προνόμια μπορεί επίσης να κληρονομούνται από μια γονική διεργασία, ανάλογα με την αλυσίδα προστασίας και εκτέλεσης.<sup>[[5]](#references)</sup>

Ακολουθήστε αυτούς τους συνδέσμους για τρόπους [**κλιμάκωσης προνομίων TCC**](macos-security-protections/macos-tcc/index.html#tcc-privesc-and-bypasses), [**παράκαμψης του TCC**](macos-security-protections/macos-tcc/macos-tcc-bypasses/index.html), και για να κατανοήσετε πώς έχει παρακαμφθεί στο παρελθόν το [**SIP**](macos-security-protections/macos-sip.md#sip-bypasses).

## <span class="translation-source-anchor" id="macos-traditional-privilege-escalation"></span>Παραδοσιακή κλιμάκωση προνομίων στο macOS

Από την οπτική μιας ομάδας red team, η κλιμάκωση σε δικαιώματα root είναι ένας ακόμη σημαντικός στόχος. Η ακόλουθη σελίδα καλύπτει συνήθεις προσεγγίσεις:


{{#ref}}
macos-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="macos-compliance"></span>Συμμόρφωση στο macOS

- [https://github.com/usnistgov/macos_security](https://github.com/usnistgov/macos_security)

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Απόκριση σε περιστατικά στο OS X: δημιουργία σεναρίων και ανάλυση](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Η τέχνη του κακόβουλου λογισμικού για Mac, τόμ. 1 - Ανάλυση](https://taomm.org/)
- [3] [NicolasGrimonpont/Cheatsheet - Εντολές και εργαλεία ασφαλείας για macOS/Linux/Windows](https://github.com/NicolasGrimonpont/Cheatsheet)
- [4] [SentinelOne - Πόρος ασφάλειας macOS](https://assets.sentinelone.com/c/sentinal-one-mac-os-?x=FvGtLJ)
- [5] [2022 - Τοπική ασφάλεια macOS: έξοδος από το sandbox και παράκαμψη του TCC (YouTube)](https://www.youtube.com/watch?v=vMGiplQtjTY)
- [6] [Apple Open Source - Εκδόσεις](https://opensource.apple.com/releases/)
- [7] [Apple Open Source - διανομή macOS](https://github.com/apple-oss-distributions/distribution-macOS)
- [8] [Ανοιχτός κώδικας της Apple - dyld](https://github.com/apple-oss-distributions/dyld)
- [9] [GitHub Docs - Λήψη αρχείων αρχειοθέτησης πηγαίου κώδικα](https://docs.github.com/en/repositories/working-with-files/using-files/downloading-source-code-archives)

{{#include ../../banners/hacktricks-training.md}}
