# <span class="translation-source-anchor" id="macos-bundles"></span>Πακέτα macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Τα πακέτα στο macOS λειτουργούν ως περιέκτες για διάφορους πόρους, όπως εφαρμογές, βιβλιοθήκες και άλλα απαραίτητα αρχεία, κάνοντάς τα να εμφανίζονται ως μεμονωμένα αντικείμενα στο Finder, όπως τα γνώριμα αρχεία `*.app`. Το πακέτο που συναντάται συχνότερα είναι το πακέτο `.app`, αν και είναι επίσης διαδεδομένοι και άλλοι τύποι, όπως τα `.framework`, `.systemextension` και `.kext`.

### <span class="translation-source-anchor" id="essential-components-of-a-bundle"></span>Βασικά στοιχεία ενός πακέτου

Μέσα σε ένα πακέτο, και ιδιαίτερα στον κατάλογο `<application>.app/Contents/`, περιλαμβάνονται διάφοροι σημαντικοί πόροι:

- **\_CodeSignature**: Αυτός ο κατάλογος αποθηκεύει λεπτομέρειες υπογραφής κώδικα, απαραίτητες για την επαλήθευση της ακεραιότητας της εφαρμογής. Μπορείτε να εξετάσετε τις πληροφορίες υπογραφής κώδικα χρησιμοποιώντας εντολές όπως:
```bash
openssl dgst -binary -sha1 /Applications/Safari.app/Contents/Resources/Assets.car | openssl base64
```
- **MacOS**: Περιέχει το εκτελέσιμο δυαδικό αρχείο της εφαρμογής, το οποίο εκτελείται όταν αλληλεπιδρά ο χρήστης.
- **Resources**: Περιέχει τα στοιχεία διεπαφής χρήστη της εφαρμογής, όπως εικόνες, έγγραφα και περιγραφές διεπαφής (αρχεία nib/xib).
- **Info.plist**: Λειτουργεί ως το κύριο αρχείο διαμόρφωσης της εφαρμογής και είναι απαραίτητο ώστε το σύστημα να την αναγνωρίζει και να αλληλεπιδρά μαζί της κατάλληλα.

#### <span class="translation-source-anchor" id="important-keys-in-infoplist"></span>Σημαντικά κλειδιά στο Info.plist

Το αρχείο `Info.plist` αποτελεί βασικό στοιχείο της διαμόρφωσης της εφαρμογής και περιέχει κλειδιά όπως:

- **CFBundleExecutable**: Καθορίζει το όνομα του κύριου εκτελέσιμου αρχείου που βρίσκεται στον κατάλογο `Contents/MacOS`.
- **CFBundleIdentifier**: Παρέχει ένα καθολικό αναγνωριστικό για την εφαρμογή, το οποίο χρησιμοποιείται εκτενώς από το macOS για τη διαχείριση εφαρμογών.
- **LSMinimumSystemVersion**: Υποδεικνύει την ελάχιστη έκδοση του macOS που απαιτείται για την εκτέλεση της εφαρμογής.

### <span class="translation-source-anchor" id="exploring-bundles"></span>Εξερεύνηση πακέτων

Για να εξερευνήσετε τα περιεχόμενα ενός πακέτου, όπως το `Safari.app`, μπορείτε να χρησιμοποιήσετε την ακόλουθη εντολή: `bash ls -lR /Applications/Safari.app/Contents`

Αυτή η εξερεύνηση αποκαλύπτει καταλόγους όπως οι `_CodeSignature`, `MacOS`, `Resources` και αρχεία όπως το `Info.plist`. Καθένα εξυπηρετεί έναν ξεχωριστό σκοπό, από την ασφάλιση της εφαρμογής έως τον ορισμό της διεπαφής χρήστη και των λειτουργικών παραμέτρων της.

#### <span class="translation-source-anchor" id="additional-bundle-directories"></span>Πρόσθετοι κατάλογοι πακέτου

Εκτός από τους συνήθεις καταλόγους, τα πακέτα μπορεί επίσης να περιλαμβάνουν:

- **Frameworks**: Περιέχει πλαίσια που περιλαμβάνονται στο πακέτο και χρησιμοποιούνται από την εφαρμογή. Τα πλαίσια μοιάζουν με dylib, αλλά διαθέτουν επιπλέον πόρους.
- **PlugIns**: Κατάλογος για πρόσθετα και επεκτάσεις που διευρύνουν τις δυνατότητες της εφαρμογής.
- **XPCServices**: Περιέχει υπηρεσίες XPC που χρησιμοποιεί η εφαρμογή για επικοινωνία εκτός διεργασίας.

Αυτή η δομή διασφαλίζει ότι όλα τα απαραίτητα στοιχεία περικλείονται στο πακέτο, διευκολύνοντας ένα αρθρωτό και ασφαλές περιβάλλον εφαρμογής.

Για πιο λεπτομερείς πληροφορίες σχετικά με τα κλειδιά του `Info.plist` και τη σημασία τους, η τεκμηρίωση για προγραμματιστές της Apple παρέχει εκτενείς πόρους: [Αναφορά κλειδιών Info.plist της Apple](https://developer.apple.com/library/archive/documentation/General/Reference/InfoPlistKeyReference/Introduction/Introduction.html).<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="security-notes--abuse-vectors"></span>Σημειώσεις ασφαλείας και φορείς κατάχρησης

- **Gatekeeper / App Translocation**: Κατά την πρώτη εκτέλεση ενός απομονωμένου bundle, το macOS πραγματοποιεί ενδελεχή επαλήθευση υπογραφής και ενδέχεται να το εκτελέσει από μια τυχαιοποιημένη διαδρομή μετατόπισης. Αφού γίνει αποδεκτό, οι επόμενες εκκινήσεις εκτελούν μόνο επιφανειακούς ελέγχους· ιστορικά, τα αρχεία πόρων στο `Resources/`, στο `PlugIns/`, τα nib κ.λπ. δεν ελέγχονταν. Από το macOS 13 Ventura επιβάλλεται ενδελεχής έλεγχος κατά την πρώτη εκτέλεση, ενώ η νέα άδεια TCC *Διαχείριση εφαρμογών* περιορίζει τις διεργασίες τρίτων από το να τροποποιούν άλλα bundle χωρίς τη συγκατάθεση του χρήστη· ωστόσο, τα παλαιότερα συστήματα παραμένουν ευάλωτα.
- **Συγκρούσεις αναγνωριστικών bundle**: Πολλαπλοί ενσωματωμένοι στόχοι (PlugIns, βοηθητικά εργαλεία) που χρησιμοποιούν το ίδιο `CFBundleIdentifier` μπορούν να διαταράξουν την επικύρωση της υπογραφής και, περιστασιακά, να επιτρέψουν την κατάληψη ή τη σύγχυση σχημάτων URL. Να απαριθμείτε πάντα τα υπο-bundle και να επαληθεύετε ότι τα αναγνωριστικά τους είναι μοναδικά.

## <span class="translation-source-anchor" id="resource-hijacking-dirty-nib--nib-injection"></span>Κατάληψη πόρων (Dirty NIB / εισαγωγή NIB)

Πριν από το Ventura, η αντικατάσταση πόρων διεπαφής χρήστη σε μια υπογεγραμμένη εφαρμογή μπορούσε να παρακάμψει τον επιφανειακό έλεγχο υπογραφής κώδικα και να οδηγήσει σε εκτέλεση κώδικα με τα δικαιώματα της εφαρμογής. Σύγχρονη έρευνα (2024) δείχνει ότι αυτό εξακολουθεί να λειτουργεί σε συστήματα προγενέστερα του Ventura και σε μη απομονωμένες εκδόσεις:<sup>[[1]](#references)</sup><sup>[[2]](#references)</sup>

1. Αντιγράψτε την εφαρμογή-στόχο σε μια εγγράψιμη θέση (π.χ. `/tmp/Victim.app`).
2. Αντικαταστήστε το `Contents/Resources/MainMenu.nib` (ή οποιοδήποτε nib έχει δηλωθεί στο `NSMainNibFile`) με ένα κακόβουλο nib που δημιουργεί αντικείμενα `NSAppleScript`, `NSTask` κ.λπ.
3. Εκκινήστε την εφαρμογή. Το κακόβουλο nib εκτελείται με το αναγνωριστικό bundle και τα δικαιώματα της εφαρμογής-θύματος (άδειες TCC, μικρόφωνο/κάμερα κ.λπ.).
4. Το Ventura και οι νεότερες εκδόσεις μετριάζουν τον κίνδυνο επαληθεύοντας ενδελεχώς το bundle κατά την πρώτη εκκίνηση και απαιτώντας την άδεια *Διαχείριση εφαρμογών* για μεταγενέστερες τροποποιήσεις. Έτσι, η διατήρηση της πρόσβασης είναι δυσκολότερη, αλλά οι επιθέσεις κατά την αρχική εκκίνηση εξακολουθούν να ισχύουν σε παλαιότερες εκδόσεις του macOS.<sup>[[1]](#references)</sup>

Παράδειγμα ελάχιστου κακόβουλου payload nib (μεταγλωττίστε το xib σε nib με το `ibtool`):
```bash
# create a nib that runs osascript -e 'do shell script "id"'
# ...build xib in Xcode, then
ibtool --compile MainMenu.nib MainMenu.xib
cp MainMenu.nib /tmp/Victim.app/Contents/Resources/
open /tmp/Victim.app
```

## <span class="translation-source-anchor" id="framework--plugin--dylib-hijacking-inside-bundles"></span>Κατάληψη Framework / PlugIn / dylib μέσα σε bundle

Επειδή οι αναζητήσεις `@rpath` προτιμούν τα ενσωματωμένα Frameworks/PlugIns, η τοποθέτηση μιας κακόβουλης βιβλιοθήκης στο `Contents/Frameworks/` ή στο `Contents/PlugIns/` μπορεί να ανακατευθύνει τη σειρά φόρτωσης, όταν το κύριο δυαδικό αρχείο είναι υπογεγραμμένο χωρίς επικύρωση βιβλιοθηκών ή με ασθενή σειρά `LC_RPATH`.

Συνήθη βήματα για την κατάχρηση ενός μη υπογεγραμμένου/ad-hoc bundle:
```bash
cp evil.dylib /tmp/Victim.app/Contents/Frameworks/
install_name_tool -add_rpath @executable_path/../Frameworks /tmp/Victim.app/Contents/MacOS/Victim
# or patch an existing load command
install_name_tool -change @rpath/Legit.dylib @rpath/evil.dylib /tmp/Victim.app/Contents/MacOS/Victim
codesign -f -s - --timestamp=none /tmp/Victim.app/Contents/Frameworks/evil.dylib
codesign -f -s - --deep --timestamp=none /tmp/Victim.app
open /tmp/Victim.app
```
Notes:
- Το Hardened Runtime, όταν απουσιάζει το `com.apple.security.cs.disable-library-validation`, αποκλείει dylib τρίτων· ελέγξτε πρώτα τα δικαιώματα.
- Οι υπηρεσίες XPC στο `Contents/XPCServices/` συχνά φορτώνουν συγγενή frameworks—τροποποιήστε αντίστοιχα τα δυαδικά αρχεία τους για διατήρηση της πρόσβασης ή για οδούς κλιμάκωσης προνομίων.

## <span class="translation-source-anchor" id="quick-inspection-cheatsheet"></span>Συνοπτικός οδηγός γρήγορης επιθεώρησης

```bash
# list top-level bundle metadata
/usr/libexec/PlistBuddy -c "Print :CFBundleIdentifier" /Applications/App.app/Contents/Info.plist

# enumerate embedded bundles
find /Applications/App.app/Contents -name "*.app" -o -name "*.framework" -o -name "*.plugin" -o -name "*.xpc"

# verify code signature depth
codesign --verify --deep --strict /Applications/App.app && echo OK

# show rpaths and linked libs
otool -l /Applications/App.app/Contents/MacOS/App | grep -A2 RPATH
otool -L /Applications/App.app/Contents/MacOS/App
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Φέρνοντας την έγχυση διεργασιών στο προσκήνιο: εκμετάλλευση εφαρμογών macOS μέσω αρχείων nib (2024)](https://sector7.computest.nl/post/2024-04-bringing-process-injection-into-view-exploiting-all-macos-apps-using-nib-files/)
- [2] [Ανάλυση της αλλοίωσης πόρων bundle Dirty NIB (2024)](https://karol-mazurek.medium.com/snake-apple-app-bundle-ext-f5c43a3c84c4)
- [3] [Apple Developer - Αναφορά κλειδιών Info.plist της Apple](https://developer.apple.com/library/archive/documentation/General/Reference/InfoPlistKeyReference/Introduction/Introduction.html)

{{#include ../../../banners/hacktricks-training.md}}
