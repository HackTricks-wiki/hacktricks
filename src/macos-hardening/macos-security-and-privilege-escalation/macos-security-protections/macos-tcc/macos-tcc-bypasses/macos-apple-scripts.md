# <span class="translation-source-anchor" id="macos-apple-scripts"></span>Apple Scripts για macOS

{{#include ../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="apple-scripts"></span>Σκριπτ Apple

Η AppleScript είναι μια γλώσσα αυτοματοποίησης που μπορεί να στέλνει Apple Events σε εφαρμογές που υποστηρίζουν scripting. Με τις κατάλληλες παραχωρήσεις, το κακόβουλο λογισμικό μπορεί να εισαγάγει JavaScript σε μια καρτέλα προγράμματος περιήγησης που υποστηρίζει scripting ή να χρησιμοποιήσει τα System Events/Accessibility για να κάνει κλικ σε ένα παράθυρο διαλόγου δικαιωμάτων. Τα Apple Events και το Accessibility είναι διακριτές υπηρεσίες TCC και γενικά απαιτούν τις αντίστοιχες εγκρίσεις χρήστη.<sup>[[3]](#references)</sup>

```applescript
tell window 1 of process "SecurityAgent"
     click button "Always Allow" of group 1
end tell
```

Το αποθετήριο `abbeycode/AppleScripts` περιέχει παραδείγματα αυτοματοποίησης.<sup>[[7]](#references)</sup>\
Βρείτε περισσότερες πληροφορίες σχετικά με τη χρήση AppleScripts από κακόβουλο λογισμικό [**εδώ**](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/).<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="automation--tcc-quirks"></span>Ιδιαιτερότητες αυτοματοποίησης / TCC

Οι εγκρίσεις Apple Events είναι **κατευθυντικές**: το μήνυμα αφορά ένα ζεύγος **διεργασίας προέλευσης -> διεργασίας-στόχου** . Μόλις ο χρήστης κάνει κλικ στο **Allow**, τα μελλοντικά αιτήματα από την ίδια πηγή προς τον ίδιο στόχο επιτρέπονται μέχρι να γίνει επαναφορά της καταχώρισης. Κατά τη διάρκεια των δοκιμών, αρκεί να παραχωρηθεί μία φορά το `Terminal -> Finder` ή το `Terminal -> System Events` ώστε να επαναχρησιμοποιηθεί αργότερα η άδεια χωρίς άλλο αναδυόμενο παράθυρο.<sup>[[1]](#references)</sup>

```bash
# Remove previously granted Automation permissions from Terminal
tccutil reset AppleEvents com.apple.Terminal
```

Αυτό είναι ιδιαίτερα σημαντικό όταν ο **στόχος** είναι το **Finder**, επειδή το Finder έχει πάντα **Πλήρη πρόσβαση στον δίσκο** , ακόμη κι αν δεν εμφανίζεται στο περιβάλλον χρήστη του FDA. Επομένως, οποιοσδήποτε κεντρικός υπολογιστής έχει ήδη Αυτοματοποίηση για το Finder μπορεί να χρησιμοποιηθεί ως διαμεσολαβητής AppleScript/JXA για πρόσβαση σε αρχεία που προστατεύονται από το TCC.<sup>[[1]](#references)</sup> Τα γενικά payload του Finder και των System Events έχουν ήδη τεκμηριωθεί στη [βασική σελίδα TCC](../README.md) και στη [σελίδα Apple Events](../macos-apple-events.md).

### <span class="translation-source-anchor" id="modern-offensive-tradecraft"></span>Σύγχρονες επιθετικές τεχνικές

Το `/usr/bin/osascript` είναι απλώς το πιο εμφανές σημείο εισόδου. Η AppleScript και η JXA μπορούν επίσης να εκτελεστούν από **δυαδικά αρχεία Mach-O** μέσω των **`NSAppleScript`** / **`OSAScript`**, κάτι που είναι χρήσιμο τόσο για την αποφυγή εντοπισμού όσο και για την εκτέλεση μέσα σε έναν κεντρικό υπολογιστή που έχει ήδη ενδιαφέρουσες παραχωρήσεις TCC.<sup>[[2]](#references)</sup>

```bash
osascript -l JavaScript <<'EOF'
const app = Application.currentApplication();
app.includeStandardAdditions = true;
app.doShellScript("id > /tmp/jxa_id");
EOF
```

Αν δημιουργήσετε έναν προσαρμοσμένο βοηθητικό μηχανισμό που στέλνει απευθείας Apple Events, η απόδοση μιας **πραγματικής ταυτότητας εφαρμογής** κάνει τις δοκιμές και τις λειτουργίες πολύ πιο αξιόπιστες. Στην πράξη, αυτό σημαίνει την ενσωμάτωση ενός `Info.plist` με τα `CFBundleIdentifier` και `NSAppleEventsUsageDescription`, την υπογραφή του δυαδικού αρχείου και την παραχώρηση του δικαιώματος `com.apple.security.automation.apple-events`. Διαφορετικά, το μήνυμα Apple Events αποδίδεται συχνά στη **γονική εφαρμογή υποδοχής** (για παράδειγμα, στο `Terminal`) ή η εκτέλεση του `NSAppleScript` απλώς αποτυγχάνει με δυσνόητα σφάλματα `-1750` / `errOSASystemError`.<sup>[[2]](#references)</sup>

Τα AppleScripts μπορούν να αποθηκευτούν σε μεταγλωττισμένη μορφή και συνήθως να απομεταγλωττιστούν με το `osadecompile`.

Ωστόσο, αυτά τα σενάρια μπορούν επίσης να **εξαχθούν ως «Μόνο για ανάγνωση»** (μέσω της επιλογής «Εξαγωγή...»):

<figure><img src="https://github.com/carlospolop/hacktricks/raw/master/images/image%20(556).png" alt=""><figcaption></figcaption></figure>

```
file mal.scpt
mal.scpt: AppleScript compiled
```

Σε αυτή την περίπτωση, το `osadecompile` αρνείται να ανακτήσει τον κανονικό πηγαίο κώδικα, αλλά ο bytecode και η ορολογία των Apple Events μπορούν και πάλι να αναλυθούν.

Η έρευνα της SentinelOne για σενάρια μόνο εκτέλεσης περιγράφει πώς μπορεί να ανακτηθεί η δομή παρά αυτόν τον περιορισμό. Τα `applescript-disassembler` και `aevt_decompile` βοηθούν στην επιθεώρηση του μεταγλωττισμένου σεναρίου και των δεδομένων Apple Event.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Παράκαμψη των προστασιών απορρήτου χρηστών του macOS TCC κατά λάθος και εκ προθέσεως](https://www.sentinelone.com/labs/bypassing-macos-tcc-user-privacy-protections-by-accident-and-design/)
- [2] [Κάνοντας το AppleScript να λειτουργεί στα εργαλεία CLI του macOS: τα ατεκμηρίωτα μέρη](https://steipete.me/posts/2025/applescript-cli-macos-complete-guide)
- [3] [Πώς χρησιμοποιούν το AppleScript οι επιτιθέμενοι για να επιτεθούν στο macOS](https://www.sentinelone.com/blog/how-offensive-actors-use-applescript-for-attacking-macos/)
- [4] [FADE DEAD | Περιπέτειες στην αντίστροφη μηχανική κακόβουλων AppleScripts μόνο για εκτέλεση](https://labs.sentinelone.com/fade-dead-adventures-in-reversing-malicious-run-only-applescripts/)
- [5] [Jinmo/applescript-disassembler](https://github.com/Jinmo/applescript-disassembler)
- [6] [SentineLabs/aevt_decompile](https://github.com/SentineLabs/aevt_decompile)
- [7] [abbeycode/Παραδείγματα AppleScripts](https://github.com/abbeycode/AppleScripts)

{{#include ../../../../../banners/hacktricks-training.md}}
