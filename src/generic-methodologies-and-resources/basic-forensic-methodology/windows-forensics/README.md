# <span class="translation-source-anchor" id="windows-artifacts"></span>Τεχνουργήματα Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="generic-windows-artifacts"></span>Γενικά τεχνουργήματα Windows

### <span class="translation-source-anchor" id="windows-10-notifications"></span>Ειδοποιήσεις Windows 10

Η βάση δεδομένων ειδοποιήσεων ανά χρήστη βρίσκεται στο `%LOCALAPPDATA%\Microsoft\Windows\Notifications` (για παράδειγμα, `C:\Users\<username>\AppData\Local\Microsoft\Windows\Notifications`). Οι πρώτες εκδόσεις των Windows 10 χρησιμοποιούσαν το `appdb.dat`· η Ενημέρωση Επετείου (1607) εισήγαγε το `wpndatabase.db`. Η βάση δεδομένων SQLite περιλαμβάνει έναν πίνακα `Notification` με τα ωφέλιμα φορτία ειδοποιήσεων και πεδία χρονισμού, αν και η διατήρηση και τα διαθέσιμα δεδομένα διαφέρουν ανά έκδοση και πολιτική εκκαθάρισης.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="timeline"></span>Χρονολόγιο

Το Χρονολόγιο των Windows είναι μια λειτουργία ιστορικού δραστηριοτήτων που μπορεί να περιέχει εγγραφές για υποστηριζόμενες εφαρμογές, έγγραφα και άλλες δραστηριότητες χρήστη· η κάλυψή του εξαρτάται από την εφαρμογή και την έκδοση των Windows.<sup>[[4]](#references)</sup>

Η βάση δεδομένων βρίσκεται στο `\Users\<username>\AppData\Local\ConnectedDevicesPlatform\<id>\ActivitiesCache.db`. Μπορείτε να την ανοίξετε με το SQLite ή να την αναλύσετε με το [**WxTCmd**](https://github.com/EricZimmerman/WxTCmd), και να εξετάσετε το αποτέλεσμά του με το [**Timeline Explorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[4]](#references)[[5]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recall-snapshots-copilot-pcs"></span>Στιγμιότυπα Windows Recall (υπολογιστές Copilot+)

Το Recall είναι προαιρετικό σε υποστηριζόμενους υπολογιστές Windows 11 Copilot+. Οι τρέχουσες εκδόσεις κρυπτογραφούν τα στιγμιότυπα και το ευρετήριό τους με κλειδιά που συνδέονται με το Windows Hello και έναν θύλακα VBS. Μην αντιμετωπίζετε ένα αντίγραφο του αποθηκευτικού χώρου εκτός σύνδεσης ως βάση δεδομένων SQLite απλού κειμένου· η προεπισκόπηση του 2024 και η έκδοση που κυκλοφόρησε έχουν διαφορετικά χαρακτηριστικά πρόσβασης.<sup>[[77]](#references)</sup>

Για μια **ενεργή συνεδρία Recall με ενεργοποιημένη τη λειτουργία**, η διεργασία απόδοσης `AIXHost.exe` του ίδιου χρήστη αποτελεί διαφορετική επιφάνεια πρόσβασης. Η απόδειξη ιδέας TotalRecall Reloaded εισάγει ένα DLL σε αυτήν τη διεργασία και καλεί τις διεπαφές COM του Recall. Για την εξαγωγή ολόκληρου του ιστορικού εξακολουθεί να απαιτείται έλεγχος ταυτότητας του χρήστη μέσω του Windows Hello· αυτό δεν είναι αποκρυπτογράφηση εκτός σύνδεσης ούτε παράκαμψη του Hello. Ο ερευνητής τεκμηρίωσε το εργαλείο σε Windows 11 ARM64, επομένως επαληθεύστε τη συμβατότητα με την έκδοση-στόχο πριν βασιστείτε σε αυτό.<sup>[[78]](#references)[[77]](#references)</sup>

```powershell
totalrecall.exe --preauth  # Most recent capture and settings; no Hello prompt
totalrecall.exe --wait     # Wait for the user to open Recall and authenticate
```

Η επιλογή `--preauth` χρησιμοποιεί το `GetRecentCaptureThumbnail` για να ζητήσει μια μεγάλη απόδοση της πιο πρόσφατης λήψης χωρίς Hello. Μετά την εξουσιοδότηση, η επιλογή `--wait` μπορεί να εξαγάγει στιγμιότυπα οθόνης, κείμενο OCR και μεταδεδομένα ανά λήψη, συμπεριλαμβανομένων πληροφοριών για την εφαρμογή και το παράθυρο. Το αποτέλεσμα αποθηκεύεται σε έναν κατάλογο `extraction_*` με χρονική σήμανση. Πρόκειται για ευρήματα εξαρτώμενα από την έκδοση, που προκύπτουν από την απόδειξη ιδέας, και όχι για εγγύηση ότι το Recall είναι ενεργοποιημένο ή ότι καταγράφηκε κάθε οθόνη.<sup>[[78]](#references)</sup>

### <span class="translation-source-anchor" id="ads-alternate-data-streams"></span>ADS (Εναλλακτικές ροές δεδομένων)

Τα αρχεία που λαμβάνονται από το εξωτερικό όριο εμπιστοσύνης ενδέχεται να περιέχουν την **εναλλακτική ροή δεδομένων `Zone.Identifier`**, η οποία καταγράφει πληροφορίες ζώνης και μπορεί να περιλαμβάνει μεταδεδομένα προέλευσης, όπως μια διεύθυνση URL. Η παρουσία της και τα πεδία της εξαρτώνται από το πρόγραμμα δημιουργίας και την πολιτική του συστήματος.<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="file-backups"></span>**Αντίγραφα ασφαλείας αρχείων**

### <span class="translation-source-anchor" id="recycle-bin"></span>Κάδος Ανακύκλωσης

Στα Vista και νεότερες εκδόσεις, ο **Κάδος Ανακύκλωσης** βρίσκεται στον φάκελο **`$Recycle.bin`** στη ρίζα της μονάδας δίσκου (για παράδειγμα, `C:\$Recycle.bin`).\
Όταν διαγράφεται ένα αρχείο σε αυτόν τον φάκελο, δημιουργούνται 2 συγκεκριμένα αρχεία:

- `$I{id}`: Πληροφορίες αρχείου, συμπεριλαμβανομένων της ώρας διαγραφής και της αρχικής διαδρομής
- `$R{id}`: Περιεχόμενο του αρχείου

![Αντίγραφα ασφαλείας αρχείων - Κάδος Ανακύκλωσης: $R{id}: Περιεχόμενο του αρχείου](<../../../images/image (1029).png>)

Με αυτά τα αρχεία, μπορείτε να χρησιμοποιήσετε το [**Rifiuti2**](https://github.com/abelcheung/rifiuti2) για να εξαγάγετε την αρχική διαδρομή και την ώρα διαγραφής (χρησιμοποιήστε την έκδοση που αντιστοιχεί στην έκδοση των Windows που εξετάζετε).<sup>[[7]](#references)</sup>

```
.\rifiuti-vista.exe C:\Users\student\Desktop\Recycle
```

![Αντίγραφα ασφαλείας αρχείων - Κάδος Ανακύκλωσης: rifiuti-vista.exe C: Users student Desktop Recycle](<../../../images/image (495) (1) (1) (1).png>)

### <span class="translation-source-anchor" id="volume-shadow-copies"></span>Σκιώδη αντίγραφα τόμου

Η υπηρεσία Volume Shadow Copy (VSS) μπορεί να δημιουργεί σκιώδη αντίγραφα τόμων σε συγκεκριμένη χρονική στιγμή, ενώ τα αρχεία βρίσκονται σε χρήση· ένα σκιώδες αντίγραφο δεν υποκαθιστά μια εγκληματολογική εικόνα.<sup>[[8]](#references)</sup>

Τα μεταδεδομένα του αντιγράφου συνήθως συσχετίζονται με το `\System Volume Information` στη ρίζα του τόμου, με αναγνωριστικά που διαφέρουν ανάλογα με το σύστημα:

![Κάδος Ανακύκλωσης - Σκιώδη αντίγραφα τόμου: Αυτά τα αντίγραφα ασφαλείας βρίσκονται συνήθως στον φάκελο System Volume Information στη ρίζα του συστήματος αρχείων και το όνομα αποτελείται από UID που εμφανίζονται στο...](<../../../images/image (94).png>)

Αφού προσαρτήσετε μια εικόνα με κατάλληλο εργαλείο εγκληματολογικής προσάρτησης, το [**ShadowCopyView**](https://www.nirsoft.net/utils/shadow_copy_view.html) μπορεί να απαριθμήσει τα διαθέσιμα στιγμιότυπα VSS και να περιηγηθείτε σε αρχεία τους ή να τα αντιγράψετε.<sup>[[9]](#references)</sup>

![Κάδος Ανακύκλωσης - Σκιώδη αντίγραφα τόμου: Με την προσάρτηση της εγκληματολογικής εικόνας με το ArsenalImageMounter, μπορείτε να χρησιμοποιήσετε το εργαλείο ShadowCopyView για να εξετάσετε ένα σκιώδες αντίγραφο και ακόμη και να εξαγάγετε τα αρχεία...](<../../../images/image (576).png>)

Η ρύθμιση παραμέτρων του εγγραφέα μητρώου VSS περιλαμβάνει το `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\BackupRestore`, όπου μπορούν να καθοριστούν αρχεία και κλειδιά που εξαιρούνται από τα αντίγραφα ασφαλείας:<sup>[[10]](#references)[[11]](#references)</sup>

![Κάδος Ανακύκλωσης - Σκιώδη αντίγραφα τόμου: Η καταχώριση μητρώου HKEY LOCAL MACHINE SYSTEM CurrentControlSet Control BackupRestore περιέχει τα αρχεία και τα κλειδιά που δεν θα συμπεριληφθούν στα αντίγραφα ασφαλείας](<../../../images/image (254).png>)

Το κλειδί `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\VSS` περιέχει επίσης τη ρύθμιση παραμέτρων της υπηρεσίας VSS.<sup>[[8]](#references)</sup>

### <span class="translation-source-anchor" id="office-autosaved-files"></span>Αυτόματα αποθηκευμένα αρχεία του Office

Οι θέσεις του AutoRecover διαφέρουν ανάλογα με την εφαρμογή Office, την έκδοση και τις ρυθμίσεις. Για το Word, η Microsoft τεκμηριώνει ως προεπιλεγμένη θέση το `%APPDATA%\Microsoft\Word`· ελέγξτε τις ρυθμίσεις της εφαρμογής για την ενεργή διαδρομή.<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="shell-items"></span>Στοιχεία κελύφους

Ένα στοιχείο κελύφους περιέχει πληροφορίες σχετικά με τον τρόπο πρόσβασης σε ένα άλλο αρχείο.

### <span class="translation-source-anchor" id="recent-documents-lnk"></span>Πρόσφατα έγγραφα (LNK)

Τα Windows συνήθως δημιουργούν συντομεύσεις για πρόσφατα στοιχεία όταν ένας χρήστης ανοίγει ή αποκτά με άλλον τρόπο πρόσβαση σε ένα στοιχείο:

- Win7-Win10: `%APPDATA%\Microsoft\Windows\Recent\`
- Office: `%APPDATA%\Microsoft\Office\Recent\`

Η πρόσβαση σε φακέλους μπορεί επίσης να δημιουργήσει συνδέσμους για τον φάκελο και τους σχετικούς γονικούς φακέλους.

Αυτά τα αρχεία συνδέσμων μπορεί να περιέχουν τον τύπο του προορισμού, τις χρονικές σημάνσεις MAC του προορισμού, πληροφορίες τόμου και τη διαδρομή του προορισμού. Αυτά τα μεταδεδομένα μπορεί να βοηθήσουν στον εντοπισμό ενός καταργημένου προορισμού, αλλά το τεχνούργημα από μόνο του δεν αποδεικνύει ότι ένας συγκεκριμένος χρήστης άνοιξε τον προορισμό.<sup>[[13]](#references)[[14]](#references)</sup>

Οι χρονικές σημάνσεις του ίδιου του συστήματος αρχείων LNK και οι ενσωματωμένες χρονικές σημάνσεις του προορισμού είναι διαφορετικές. Μην εκλαμβάνετε τη δημιουργία συνδέσμου ως την πρώτη χρήση ή την τροποποίησή του ως την τελευταία χρήση χωρίς επιβεβαιωτικά τεχνουργήματα· η μορφή αποθηκεύει τις χρονικές σημάνσεις του προορισμού ξεχωριστά από τις χρονικές σημάνσεις του αρχείου συνδέσμου.<sup>[[13]](#references)[[14]](#references)</sup>

Ο υπάρχων σύνδεσμος [**LinkParser**](http://4discovery.com/our-tools/) διατηρείται ως ιστορική επιλογή, αλλά η τεκμηρίωσή του δεν ήταν διαθέσιμη κατά την αξιολόγηση. Για έναν τεκμηριωμένο αναλυτή γραμμής εντολών, χρησιμοποιήστε το [**LECmd**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

Αυτά τα εργαλεία συνήθως εμφανίζουν δύο σύνολα χρονικών σημάνσεων:

- **Χρονικές σημάνσεις προορισμού:**
  1. Ημερομηνία τροποποίησης αρχείου
  2. Ημερομηνία πρόσβασης σε αρχείο
  3. Ημερομηνία δημιουργίας αρχείου
- **Χρονικές σημάνσεις αρχείου συνδέσμου:**
  1. Ημερομηνία τροποποίησης συνδέσμου
  2. Ημερομηνία πρόσβασης σε σύνδεσμο
  3. LinkCreationDate.

Το πρώτο σύνολο αφορά τον προορισμό· το δεύτερο αφορά το ίδιο το αρχείο LNK. Ερμηνεύστε και τα δύο με βάση την τεκμηρίωση του αναλυτή και το περιβάλλον του συστήματος αρχείων.<sup>[[14]](#references)[[15]](#references)</sup>

Μπορείτε να λάβετε τις ίδιες πληροφορίες εκτελώντας το εργαλείο CLI των Windows: [**LECmd.exe**](https://github.com/EricZimmerman/LECmd).<sup>[[15]](#references)</sup>

```
LECmd.exe -d C:\Users\student\Desktop\LNKs --csv C:\Users\student\Desktop\LNKs
```

Σε αυτήν την περίπτωση, οι πληροφορίες θα αποθηκευτούν σε ένα αρχείο CSV.

### <span class="translation-source-anchor" id="jumplists"></span>Λίστες Jump

Οι λίστες Jump είναι λίστες ανά εφαρμογή με πρόσφατα ή συγκεκριμένα για εργασίες στοιχεία και μπορεί να είναι αυτόματες ή προσαρμοσμένες.<sup>[[13]](#references)</sup>

Οι αυτόματες λίστες Jump αποθηκεύονται στο `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\` και χρησιμοποιούν ονόματα όπως `{id}.automaticDestinations-ms`, όπου το αναγνωριστικό προσδιορίζει την εφαρμογή.

Οι προσαρμοσμένες λίστες Jump αποθηκεύονται στο `C:\Users\{username}\AppData\Roaming\Microsoft\Windows\Recent\CustomDestinations\`· η εφαρμογή καθορίζει ποιες καταχωρίσεις εργασιών ή στοιχείων δημιουργεί.

Οι χρόνοι δημιουργίας και τροποποίησης του συστήματος αρχείων περιγράφουν το αρχείο της λίστας Jump, όχι αυτομάτως την πρώτη και την τελευταία πρόσβαση σε κάθε καταχωρισμένο προορισμό. Συσχετίστε τις αναλυμένες καταχωρίσεις με τις χρονικές σημάνσεις του αρχείου και άλλα τεχνουργήματα.<sup>[[13]](#references)</sup>

Μπορείτε να επιθεωρήσετε τις λίστες Jump χρησιμοποιώντας το [**JumplistExplorer**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)</sup>

![Πρόσφατα έγγραφα (LNK) - Λίστες Jump: Μπορείτε να επιθεωρήσετε τις λίστες Jump χρησιμοποιώντας το JumplistExplorer](<../../../images/image (168).png>)

(_Σημειώστε ότι οι χρονικές σημάνσεις που παρέχει το JumplistExplorer σχετίζονται με το ίδιο το αρχείο jumplist_)

### <span class="translation-source-anchor" id="shellbags"></span>Αποτυπώματα φακέλων Shellbags

[**Ακολουθήστε αυτόν τον σύνδεσμο για να μάθετε τι είναι τα shellbags.**](interesting-windows-registry-keys.md#shellbags)

## <span class="translation-source-anchor" id="use-of-windows-usbs"></span>Χρήση USB στα Windows

Η χρήση USB μπορεί μερικές φορές να επιβεβαιωθεί από τεχνουργήματα που δημιουργούνται κατά την πρόσβαση σε αρχεία από αφαιρούμενα μέσα, όπως:

- Ο φάκελος «Πρόσφατα» των Windows
- Ο φάκελος «Πρόσφατα» του Microsoft Office
- Λίστες συντομεύσεων

Εργαλεία όπως το [**USBDetective**](https://usbdetective.com) συσχετίζουν αυτά τα τεχνουργήματα με εγγραφές συσκευών USB, αλλά η διαθεσιμότητα των τεχνουργημάτων εξαρτάται από την έκδοση των Windows και την εφαρμογή.<sup>[[18]](#references)</sup>

Σε δοκιμές που τεκμηριώθηκαν για ροές εργασίας MTP στα Windows XP και Windows 7, ορισμένα LNK παρέπεμπαν σε έναν φάκελο `WPDNSE` αντί για την αρχική διαδρομή.<sup>[[16]](#references)</sup>

![Shellbags - Χρήση USB στα Windows: Σημειώστε ότι ορισμένα αρχεία LNK, αντί να παραπέμπουν στην αρχική διαδρομή, παραπέμπουν στον φάκελο WPDNSE](<../../../images/image (218).png>)

Η μελέτη εντόπισε αντίγραφα στη διαδρομή `%LOCALAPPDATA%\Temp\WPDNSE\{FolderGUID}`· στις δοκιμές της, τα προσωρινά περιεχόμενα δεν διατηρήθηκαν μετά από επανεκκίνηση, ενώ το GUID μπορούσε να συσχετιστεί με δεδομένα shellbag. Αντιμετωπίστε αυτήν τη συμπεριφορά ως εξαρτώμενη από το λειτουργικό σύστημα, τη συσκευή και την εφαρμογή, και όχι ως καθολικό κανόνα.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="registry-information"></span>Πληροφορίες μητρώου

[Δείτε αυτήν τη σελίδα για να μάθετε](interesting-windows-registry-keys.md#usb-information) ποια κλειδιά μητρώου περιέχουν ενδιαφέρουσες πληροφορίες σχετικά με συνδεδεμένες συσκευές USB.

### setupapi

Στα Vista και νεότερες εκδόσεις, εξετάστε το αρχείο `C:\Windows\inf\setupapi.dev.log` για δραστηριότητα εγκατάστασης συσκευών. Οι κεφαλίδες των ενοτήτων περιλαμβάνουν χρονικές σημάνσεις `Section start`· καταγράφουν την επεξεργασία της εγκατάστασης και θα πρέπει να συσχετίζονται με άλλα στοιχεία σύνδεσης αντί να θεωρούνται ακριβής ώρα φυσικής σύνδεσης.<sup>[[17]](#references)</sup>

![Πληροφορίες μητρώου - setupapi: Ελέγξτε το αρχείο C: Windows inf setupapi.dev.log για να βρείτε τις χρονικές σημάνσεις σύνδεσης του USB (αναζητήστε το Section start)](<../../../images/image (477) (2) (2) (2) (2) (2) (2) (2) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (14) (2).png>)

### USB Detective

Το [**USBDetective**](https://usbdetective.com) μπορεί να χρησιμοποιηθεί για την ανάκτηση πληροφοριών σχετικά με τις συσκευές USB που έχουν συνδεθεί σε ένα είδωλο.<sup>[[18]](#references)</sup>

![setupapi - USB Detective: Το USBDetective μπορεί να χρησιμοποιηθεί για την ανάκτηση πληροφοριών σχετικά με τις συσκευές USB που έχουν συνδεθεί σε ένα είδωλο](<../../../images/image (452).png>)

### <span class="translation-source-anchor" id="plug-and-play-cleanup"></span>Εκκαθάριση Plug and Play

Η προγραμματισμένη εργασία με την ονομασία `Plug and Play Cleanup` καταργεί παλιές εκδόσεις προγραμμάτων οδήγησης. Ένας ορισμός εργασίας των Windows 10 που τεκμηρίωσε ο Adam Harrison στοχεύει επίσης προγράμματα οδήγησης που παρέμειναν ανενεργά για 30 ημέρες, επομένως τα στοιχεία προγραμμάτων οδήγησης αφαιρούμενων συσκευών ενδέχεται να διαγραφούν· επιβεβαιώστε τον τοπικό ορισμό της εργασίας και την έκδοση των Windows προτού γενικεύσετε αυτήν τη συμπεριφορά.<sup>[[1]](#references)</sup>

Η εργασία βρίσκεται στην ακόλουθη διαδρομή: `C:\Windows\System32\Tasks\Microsoft\Windows\Plug and Play\Plug and Play Cleanup`.

![Ορισμός XML της προγραμματισμένης εργασίας εκκαθάρισης του Windows Plug and Play](https://2.bp.blogspot.com/-wqYubtuR_W8/W19bV5S9XyI/AAAAAAAANhU/OHsBDEvjqmg9ayzdNwJ4y2DKZnhCdwSMgCLcBGAs/s1600/xml.png)

**Βασικά στοιχεία και ρυθμίσεις της εργασίας:**

- **pnpclean.dll**: Αυτό το DLL είναι υπεύθυνο για την ίδια τη διαδικασία εκκαθάρισης.
- **UseUnifiedSchedulingEngine**: Ορίζεται σε `TRUE`, υποδεικνύοντας τη χρήση της γενικής μηχανής προγραμματισμού εργασιών.
- **Ρυθμίσεις συντήρησης**:
  - **Period ('P1M')**: Καθοδηγεί τον Προγραμματιστή εργασιών να ξεκινά την εργασία εκκαθάρισης κάθε μήνα, κατά την τακτική Αυτόματη συντήρηση.
  - **Deadline ('P2M')**: Καθοδηγεί τον Προγραμματιστή εργασιών, εάν η εργασία αποτύχει για δύο συνεχόμενους μήνες, να την εκτελέσει κατά την έκτακτη Αυτόματη συντήρηση.

Αυτή η ρύθμιση προγραμματίζει τακτική συντήρηση και επαναλαμβάνει την προσπάθεια μετά από διαδοχικές αποτυχίες· το ακριβές XML και η συμπεριφορά εξαρτώνται από την έκδοση.<sup>[[1]](#references)</sup>

**Για περισσότερες πληροφορίες, δείτε:** [**https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html**](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="emails"></span>Email

Τα email περιέχουν **2 ενδιαφέροντα μέρη: τις κεφαλίδες και το περιεχόμενο** του email. Στις **κεφαλίδες** μπορείτε να βρείτε πληροφορίες όπως:

- **Ποιος** έστειλε τα email (διεύθυνση email, IP, διακομιστές αλληλογραφίας που ανακατεύθυναν το email)
- **Πότε** στάλθηκε το email

Επίσης, οι κεφαλίδες `References` και `In-Reply-To` μπορούν να περιέχουν αναγνωριστικά μηνυμάτων που χρησιμοποιούνται για τη συσχέτιση των απαντήσεων με μια συνομιλία.<sup>[[76]](#references)</sup>

![Εκκαθάριση Plug and Play - Email: Πότε στάλθηκε το email](<../../../images/image (593).png>)

### <span class="translation-source-anchor" id="windows-mail-app"></span>Εφαρμογή Windows Mail

Αυτή η εφαρμογή αποθηκεύει το περιεχόμενο των email σε βοηθητικά αρχεία κειμένου ή HTML σε διαδρομές όπως η `\Users\<username>\AppData\Local\Comms\Unistore\data\3\`· η ακριβής αρίθμηση των φακέλων και η διάταξη των αρχείων μπορεί να διαφέρει ανάλογα με το τεκμήριο.<sup>[[75]](#references)</sup>

Τα **μεταδεδομένα** των email και οι **επαφές** βρίσκονται μέσα στη **βάση δεδομένων ESE** `\Users\<username>\AppData\Local\Comms\UnistoreDB\store.vol`.<sup>[[75]](#references)</sup>

Το `store.vol` χρησιμοποιεί τη μορφή Extensible Storage Engine (ESE). Εργαστείτε σε αντίγραφο και χρησιμοποιήστε έναν αναλυτή ESE, όπως το [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)· αν ένα εργαλείο απαιτεί την κατάληξη `.edb`, μετονομάστε μόνο το αντίγραφο, και επαληθεύστε το σχήμα του πίνακα πριν βασιστείτε σε έναν πίνακα `Message`.<sup>[[19]](#references)[[75]](#references)</sup>

### Microsoft Outlook

Κατά την εξέταση ιδιοτήτων MAPI του Outlook, οι κανονικές ιδιότητες περιλαμβάνουν:

- `PidTagClientSubmitTime`: η ώρα UTC κατά την οποία ο υπολογιστής-πελάτης υπέβαλε το μήνυμα.
- `PidTagConversationIndex`: η σχετική θέση του μηνύματος σε ένα νήμα συνομιλίας.
- `PidTagEntryId`: ένα αναγνωριστικό για το αντικείμενο μηνύματος.
- `PidTagMessageFlags`: σημαίες κατάστασης, όπως υποβληθέν, αναγνωσμένο, μη αναγνωσμένο ή με συνημμένα.
- `PidTagLastVerbExecuted`: η τελευταία ενέργεια που καταγράφηκε για το μήνυμα, όπως άνοιγμα, απάντηση ή προώθηση.<sup>[[20]](#references)[[21]](#references)[[22]](#references)[[23]](#references)[[24]](#references)</sup>

Οι θέσεις των αρχείων δεδομένων του Outlook διαφέρουν ανάλογα με την έκδοση και τον τύπο λογαριασμού. Η Microsoft τεκμηριώνει τις ακόλουθες συνήθεις θέσεις για αρχεία PST/OST:

- `%USERPROFILE%\Local Settings\Application Data\Microsoft\Outlook` (WinXP)
- `%USERPROFILE%\AppData\Local\Microsoft\Outlook`

Η διαδρομή μητρώου `HKEY_CURRENT_USER\Software\Microsoft\Windows NT\CurrentVersion\Windows Messaging Subsystem\Profiles\Outlook` μπορεί να προσδιορίζει το προφίλ του Outlook και τη σχετική διαμόρφωση αρχείων δεδομένων.

Τα αρχεία PST μπορεί να περιέχουν μηνύματα, επαφές, δεδομένα ημερολογίου και άλλα στοιχεία του Outlook. Μπορείτε να εξετάσετε ένα αντίγραφο με το [**Kernel PST Viewer**](https://www.nucleustechnologies.com/es/visor-de-pst.html).<sup>[[25]](#references)[[67]](#references)</sup>

![Εφαρμογή Windows Mail - Microsoft Outlook: Μπορείτε να ανοίξετε το αρχείο PST χρησιμοποιώντας το εργαλείο Kernel PST Viewer](<../../../images/image (498).png>)

### <span class="translation-source-anchor" id="microsoft-outlook-ost-files"></span>Αρχεία OST του Microsoft Outlook

Ένα **αρχείο OST** είναι μια τοπική προσωρινή μνήμη για λογαριασμούς Exchange ή Microsoft 365· η λειτουργία Cached Exchange δεν ισχύει για λογαριασμούς POP ή IMAP. Η περίοδος διατήρησης χωρίς σύνδεση μπορεί να ρυθμιστεί και συχνά έχει προεπιλεγμένη τιμή 12 μηνών, ενώ τα όρια μεγέθους PST/OST αποτελούν ξεχωριστές ρυθμιζόμενες επιλογές. Για να προβάλετε ένα αρχείο OST, μπορείτε να χρησιμοποιήσετε το [**Kernel OST viewer**](https://www.nucleustechnologies.com/ost-viewer.html).<sup>[[26]](#references)[[27]](#references)[[28]](#references)[[68]](#references)</sup>

### <span class="translation-source-anchor" id="retrieving-attachments"></span>Ανάκτηση συνημμένων

Τα χαμένα συνημμένα ενδέχεται να μπορούν να ανακτηθούν από:

- Για παλαιότερες διαμορφώσεις Outlook/IE: `%LOCALAPPDATA%\Temporary Internet Files\Content.Outlook`
- Για νεότερες διαμορφώσεις Outlook/IE11: `%LOCALAPPDATA%\Microsoft\Windows\INetCache\Content.Outlook`.<sup>[[65]](#references)</sup>

### <span class="translation-source-anchor" id="thunderbird-mbox-files"></span>Αρχεία MBOX του Thunderbird

Το **Thunderbird** αποθηκεύει τα δεδομένα προφίλ στη θέση `%APPDATA%\Thunderbird\Profiles`· οι φάκελοι αλληλογραφίας χρησιμοποιούν συνήθως αρχεία mbox χωρίς επέκταση, στους καταλόγους `Mail` ή `ImapMail` που αντιστοιχούν στον λογαριασμό.<sup>[[29]](#references)[[30]](#references)</sup>

### <span class="translation-source-anchor" id="image-thumbnails"></span>Μικρογραφίες εικόνων

- **Windows XP**: Οι προεπισκοπήσεις μικρογραφιών αποθηκεύονταν συνήθως σε αρχεία `thumbs.db` ανά φάκελο.
- **Φάκελοι δικτύου**: Ενδέχεται να δημιουργείται ακόμη αρχείο `thumbs.db` για έναν φάκελο UNC, όταν είναι ενεργοποιημένη η σχετική συμπεριφορά μικρογραφιών· μην θεωρείτε δεδομένο ότι κάθε έκδοση ή πολιτική των Windows δημιουργεί τέτοιο αρχείο.
- **Windows Vista και νεότερες εκδόσεις**: Η κεντρική μνήμη cache μικρογραφιών του συστήματος βρίσκεται στη θέση `%USERPROFILE%\AppData\Local\Microsoft\Windows\Explorer`, με αρχεία όπως **thumbcache_xxx.db**. Το [**Thumbsviewer**](https://thumbsviewer.github.io) μπορεί να αναλύσει παλαιότερα αρχεία `Thumbs.db`, ενώ το [**ThumbCache Viewer**](https://thumbcacheviewer.github.io) μπορεί να αναλύσει σύγχρονες βάσεις δεδομένων cache μικρογραφιών.<sup>[[31]](#references)[[32]](#references)[[33]](#references)</sup>

### <span class="translation-source-anchor" id="windows-registry-information"></span>Πληροφορίες μητρώου των Windows

Το μητρώο των Windows, όπου αποθηκεύονται δεδομένα ρυθμίσεων συστήματος και χρηστών, περιλαμβάνεται σε αρχεία hive στις εξής θέσεις:

- `%WINDIR%\System32\Config` για τα hive του υπολογιστή, που υποστηρίζουν διάφορα δευτερεύοντα κλειδιά του `HKEY_LOCAL_MACHINE`.
- `%USERPROFILE%\NTUSER.DAT` για το hive `HKEY_CURRENT_USER` ενός χρήστη.
- Ορισμένες παλαιότερες εγκαταστάσεις των Windows περιέχουν αντίγραφα στη θέση `%WINDIR%\System32\Config\RegBack\`· στα Windows 10 έκδοση 1803 και νεότερες, αυτός ο κατάλογος δεν συμπληρώνεται αυτόματα, εκτός αν είναι ενεργοποιημένη η περιοδική δημιουργία αντιγράφων ασφαλείας.<sup>[[34]](#references)[[35]](#references)</sup>
- Στα σύγχρονα Windows, δεδομένα κελύφους και καταχώρισης κλάσεων ανά χρήστη αποθηκεύονται επίσης συνήθως στη θέση `%LOCALAPPDATA%\Microsoft\Windows\UsrClass.dat`.<sup>[[34]](#references)[[66]](#references)</sup>

### <span class="translation-source-anchor" id="tools"></span>Εργαλεία

Ορισμένα εργαλεία είναι χρήσιμα για την ανάλυση hive του μητρώου· προτού βασιστείτε σε ένα αποτέλεσμα, επιβεβαιώστε τις υποστηριζόμενες μορφές hive και εκδόσεις για κάθε εργαλείο:

- **Επεξεργαστής μητρώου**: Είναι εγκατεστημένος στα Windows. Πρόκειται για γραφικό περιβάλλον εργασίας που επιτρέπει την περιήγηση στο μητρώο των Windows της τρέχουσας περιόδου λειτουργίας.
- [**Registry Explorer**](https://ericzimmerman.github.io/#!index.md): Σας επιτρέπει να φορτώσετε το αρχείο μητρώου και να περιηγηθείτε σε αυτό μέσω γραφικού περιβάλλοντος εργασίας. Περιλαμβάνει επίσης σελιδοδείκτες που επισημαίνουν κλειδιά με ενδιαφέρουσες πληροφορίες.
- [**RegRipper**](https://github.com/keydet89/RegRipper3.0): Διαθέτει επίσης γραφικό περιβάλλον εργασίας που επιτρέπει την περιήγηση στο φορτωμένο μητρώο, καθώς και πρόσθετα που επισημαίνουν ενδιαφέρουσες πληροφορίες μέσα σε αυτό.
- [**Windows Registry Recovery**](https://www.mitec.cz/wrr.html): Μια ακόμη εφαρμογή γραφικού περιβάλλοντος εργασίας, ικανή να εξαγάγει πληροφορίες από ένα φορτωμένο hive μητρώου.<sup>[[5]](#references)[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-deleted-element"></span>Ανάκτηση διαγραμμένων στοιχείων

Τα διαγραμμένα κελιά hive ενδέχεται να παραμείνουν μέχρι να χρησιμοποιηθεί ξανά ο χώρος τους, αλλά η ανάκτηση εξαρτάται από την κατάσταση του hive και τον αναλυτή· αντιμετωπίζετε τα ανακτημένα διαγραμμένα κλειδιά ως αποδεικτικά στοιχεία που χρειάζονται επικύρωση και όχι ως εγγυημένες εγγραφές.

### <span class="translation-source-anchor" id="last-write-time"></span>Χρόνος τελευταίας εγγραφής

Τα κλειδιά μητρώου φέρουν χρονική σήμανση τελευταίας εγγραφής· τα Windows την παρέχουν για το κλειδί ή για οποιαδήποτε από τις καταχωρίσεις τιμών του, επομένως μια τιμή δεν έχει απαραίτητα τη δική της ανεξάρτητη χρονική σήμανση τροποποίησης.<sup>[[69]](#references)</sup>

### SAM

Το hive **SAM** περιέχει δεδομένα τοπικών λογαριασμών χρηστών και ομάδων, συμπεριλαμβανομένων κατακερματισμών κωδικών πρόσβασης που προστατεύονται από το υλικό κλειδιού εκκίνησης του συστήματος.<sup>[[38]](#references)[[39]](#references)</sup>

Στο `SAM\Domains\Account\Users` μπορείτε να βρείτε αναγνωριστικά λογαριασμών και ορισμένα πεδία σύνδεσης και πολιτικής. Για την εξαγωγή κατακερματισμών εκτός σύνδεσης απαιτείται επίσης το hive `SYSTEM`, ώστε να ανακτηθεί το σχετικό υλικό κλειδιού εκκίνησης.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-entries-in-the-windows-registry"></span>Ενδιαφέρουσες καταχωρίσεις στο μητρώο των Windows


{{#ref}}
interesting-windows-registry-keys.md
{{#endref}}

## <span class="translation-source-anchor" id="programs-executed"></span>Προγράμματα που εκτελέστηκαν

### <span class="translation-source-anchor" id="basic-windows-processes"></span>Βασικές διεργασίες των Windows

Μια υπάρχουσα [ανάρτηση σχετικά με συνήθεις διεργασίες των Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d) παρατίθεται ως πρόσθετο ανάγνωσμα· επαληθεύετε τους ισχυρισμούς για τη συμπεριφορά των διεργασιών με την τρέχουσα τεκμηρίωση των Windows και με τοπικά στοιχεία.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="windows-recent-apps"></span>Πρόσφατες εφαρμογές των Windows

Στις εκδόσεις των Windows 10 όπου είναι διαθέσιμο, το `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Search\RecentApps` περιέχει δευτερεύοντα κλειδιά ανά εφαρμογή με πεδία όπως την ώρα τελευταίας χρήσης και τον αριθμό εκκινήσεων· το τεκμήριο αφαιρέθηκε από μεταγενέστερες εκδόσεις, οπότε επαληθεύστε την έκδοση-στόχο.<sup>[[64]](#references)</sup>

### <span class="translation-source-anchor" id="bam-background-activity-moderator"></span>BAM (Διαχειριστής δραστηριότητας στο παρασκήνιο)

Σε συστήματα όπου είναι διαθέσιμο το Background Activity Moderator, εξετάστε τη διαδρομή `SYSTEM\CurrentControlSet\Services\bam\UserSettings\{SID}` ή τη νεότερη διαδρομή `...\bam\State\UserSettings\{SID}`. Οι τιμές έχουν ως κλειδί το SID του χρήστη και μπορεί να περιέχουν διαδρομές εκτελέσιμων αρχείων που παρακολουθούνται και δεδομένα εκτέλεσης τύπου FILETIME· το τεκμήριο εξαρτάται από την έκδοση και θα πρέπει να επιβεβαιώνεται από άλλα στοιχεία.<sup>[[63]](#references)</sup>

### <span class="translation-source-anchor" id="windows-prefetch"></span>Προφόρτωση των Windows

Η προανάκτηση αποθηκεύει προσωρινά πόρους και μεταδεδομένα εκκίνησης, ώστε τα προγράμματα να ξεκινούν πιο γρήγορα.

Τα αρχεία Prefetch αποθηκεύονται ως αρχεία `.pf` στη διαδρομή `C:\Windows\Prefetch`· η μορφή, η διατήρηση και τα όρια πλήθους αρχείων διαφέρουν ανάλογα με την έκδοση των Windows. Η Microsoft αναφέρει ότι διατηρούνται οι τελευταίοι οκτώ χρόνοι εκτέλεσης και έως 1024 αρχεία στα Windows 8 και νεότερα, επομένως οι παλαιότερες περιλήψεις με σταθερά όρια δεν θα πρέπει να γενικεύονται.<sup>[[13]](#references)</sup>

Το όνομα αρχείου συνήθως ακολουθεί τη μορφή `{program_name}-{hash}.pf`, με την τιμή κατακερματισμού να προκύπτει από το πλαίσιο εκτέλεσης, όπως τη διαδρομή και τα ορίσματα· τα Windows 10 και νεότερα ενδέχεται να συμπιέζουν το αρχείο. Η παρουσία του αποτελεί χρήσιμο στοιχείο εκτέλεσης, αλλά από μόνη της δεν αποδεικνύει ότι το εκτέλεσε χρήστης και θα πρέπει να συσχετίζεται με άλλα τεκμήρια.<sup>[[13]](#references)</sup>

Για να εξετάσετε αυτά τα αρχεία, μπορείτε να χρησιμοποιήσετε το [**PECmd.exe**](https://github.com/EricZimmerman/PECmd), το οποίο τεκμηριώνει την ανάλυση καταλόγων, την εξαγωγή σε CSV/HTML και την υποστήριξη αποσυμπίεσης για τα κατάλληλα αρχεία Prefetch των Windows 10.<sup>[[40]](#references)</sup>

```bash
.\PECmd.exe -d C:\Users\student\Desktop\Prefetch --html "C:\Users\student\Desktop\out_folder"
```

![BAM (Επόπτης δραστηριότητας στο παρασκήνιο) - Windows Prefetch: PECmd.exe -d C: Users student Desktop Prefetch --html "C: Users student Desktop out folder"](<../../../images/image (315).png>)

### Superprefetch

Το **Superfetch/SysMain** συμπληρώνει το Prefetch, αξιοποιώντας ιστορικά μοτίβα χρήσης για τη βελτίωση της φόρτωσης. Σε συστήματα που τα δημιουργούν, τα αρχεία βάσης δεδομένων του βρίσκονται συνήθως ως `C:\Windows\Prefetch\Ag*.db`· η μορφή και η παρουσία τους εξαρτώνται από την έκδοση.<sup>[[41]](#references)</sup>

Αυτές οι βάσεις δεδομένων ενδέχεται να περιέχουν ονόματα εφαρμογών, αριθμούς χρήσεων, αρχεία ή τόμους στους οποίους έγινε πρόσβαση, διαδρομές και χρονικά διαστήματα, αλλά δεν θα πρέπει να θεωρούνται ακριβές αρχείο καταγραφής εκτελέσεων.<sup>[[41]](#references)</sup>

Ο υπάρχων σύνδεσμος [**CrowdResponse**](https://www.crowdstrike.com/resources/community-tools/crowdresponse/) διατηρείται ως πιθανός αναλυτής· πριν από τη χρήση, επαληθεύστε την τρέχουσα διαθεσιμότητά του και τις υποστηριζόμενες μορφές εξόδου στην τεκμηρίωση του εργαλείου.

### SRUM

Το **System Resource Usage Monitor** (SRUM) καταγράφει τη χρήση πόρων από εφαρμογές και χρήστες. Παρουσιάστηκε στα Windows 8 και αποθηκεύει δεδομένα στη βάση δεδομένων ESE `C:\Windows\System32\sru\SRUDB.dat`.<sup>[[13]](#references)</sup>

Παρέχει τις ακόλουθες πληροφορίες:

- AppID και διαδρομή
- Χρήστης/SID που σχετίζεται με την εγγραφή
- Απεσταλμένα byte
- Ληφθέντα byte
- Διεπαφή δικτύου
- Διάρκεια σύνδεσης
- Διάρκεια διεργασίας

Ο ρυθμός συλλογής και η διατήρηση εξαρτώνται από την υλοποίηση· μην υποθέτετε ότι κάθε εγγραφή αντιστοιχεί σε ακριβές διάστημα εκτέλεσης 60 λεπτών.<sup>[[13]](#references)</sup>

Μπορείτε να εξαγάγετε και να εξετάσετε δεδομένα με το [**srum_dump**](https://github.com/MarkBaggett/srum-dump), χρησιμοποιώντας τις επιλογές που τεκμηριώνονται στην τρέχουσα έκδοση του εργαλείου.<sup>[[42]](#references)</sup>

```bash
.\srum_dump.exe -i C:\Users\student\Desktop\SRUDB.dat -o C:\Users\student\Desktop\srum --NO_CONFIRM
```

### AppCompatCache (ShimCache)

Το **AppCompatCache**, γνωστό και ως **ShimCache**, αποτελεί μέρος της υποδομής συμβατότητας εφαρμογών των Windows και καταγράφει μεταδεδομένα αρχείων για αποφάσεις συμβατότητας. Η διαδρομή της ομάδας μητρώου, η μορφή εγγραφών, η διατηρούμενη χωρητικότητα και τα πεδία διαφέρουν ανά έκδοση των Windows· στα σύγχρονα Windows, το ShimCache από μόνο του δεν αποδεικνύει ότι κάποιος χρήστης εκτέλεσε ένα αρχείο. Αναλύστε την αντίστοιχη ομάδα μητρώου `SYSTEM` με το εργαλείο [**AppCompatCacheParser** ](https://github.com/EricZimmerman/AppCompatCacheParser) και διασταυρώστε τα αποτελέσματά του με τεκμήρια εκτέλεσης.<sup>[[13]](#references)[[43]](#references)</sup>

![SRUM - AppCompatCache (ShimCache): Για την ανάλυση των αποθηκευμένων πληροφοριών συνιστάται η χρήση του εργαλείου AppCompatCacheParser](<../../../images/image (75).png>)

### Amcache

Το αρχείο **Amcache.hve** είναι μια ομάδα μητρώου που καταγράφει εφαρμογές και αρχεία τα οποία έχουν παρατηρηθεί από τα Windows. Συνήθως βρίσκεται στη διαδρομή `C:\Windows\AppCompat\Programs\Amcache.hve`.

Μπορεί να περιέχει καταχωρίσεις αρχείων που σχετίζονται ή δεν σχετίζονται με προγράμματα, διαδρομές και τιμές SHA1, αλλά η παρουσία του αποτελεί τεκμήριο καταγραφής και δεν αποδεικνύει από μόνη της ότι εκτελέστηκε κάποια διεργασία.<sup>[[13]](#references)[[44]](#references)</sup>

Για να εξαγάγετε και να αναλύσετε το **Amcache.hve**, χρησιμοποιήστε το εργαλείο [**AmcacheParser**](https://github.com/EricZimmerman/AmcacheParser). Αυτή η εντολή αναλύει την ομάδα μητρώου και γράφει τα αποτελέσματα σε μορφή CSV.<sup>[[44]](#references)</sup>

Για παράδειγμα:

```bash
AmcacheParser.exe -f C:\Users\genericUser\Desktop\Amcache.hve --csv C:\Users\genericUser\Desktop\outputFolder
```

Ανάμεσα στα αρχεία CSV που δημιουργούνται, το `Amcache_Unassociated file entries` μπορεί να φανεί χρήσιμο κατά τη διερεύνηση αρχείων που δεν σχετίζονται με αναγνωρισμένο πρόγραμμα.<sup>[[44]](#references)</sup>

### RecentFileCache

Σε συστήματα Windows 7, το `C:\Windows\AppCompat\Programs\RecentFileCache.bcf` ενδέχεται να περιέχει πληροφορίες σχετικά με δυαδικά αρχεία που παρατηρήθηκαν πρόσφατα· η διαθεσιμότητα και η σημασία του εξαρτώνται από την έκδοση.

Μπορείτε να χρησιμοποιήσετε το [**RecentFileCacheParser**](https://github.com/EricZimmerman/RecentFileCacheParser) για να αναλύσετε το αρχείο.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Προγραμματισμένες εργασίες

Τεκμήρια προγραμματισμένων εργασιών μπορεί να βρίσκονται στο `C:\Windows\System32\Tasks` για σύγχρονες εργασίες και στο `C:\Windows\Tasks`, σε αρχεία `.job`, για παλαιότερες εργασίες· εξετάστε τη μορφή ορισμού εργασιών που αντιστοιχεί στο λειτουργικό σύστημα.<sup>[[73]](#references)[[74]](#references)</sup>

### <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

Η βάση δεδομένων του Service Control Manager βρίσκεται στη διαδρομή `SYSTEM\CurrentControlSet\Services` (σε μια ομάδα μητρώου SYSTEM εκτός σύνδεσης, εξετάστε το αντίστοιχο κλειδί control set)· περιέχει ρυθμίσεις υπηρεσιών και προγραμμάτων οδήγησης, όπως διαδρομές εκτελέσιμων αρχείων και τύπους εκκίνησης.<sup>[[72]](#references)</sup>

### **Windows Store**

Οι εγκατεστημένες εφαρμογές του Windows Store ενδέχεται να αναπαρίστανται στη διαδρομή `\ProgramData\Microsoft\Windows\AppRepository\`, συμπεριλαμβανομένης της βάσης δεδομένων **`StateRepository-Machine.srd`**. Το σχήμα και οι διαδρομές διαφέρουν ανά έκδοση των Windows.<sup>[[71]](#references)</sup>

Η βάση δεδομένων μπορεί να περιέχει αναγνωριστικά εφαρμογών, αριθμούς πακέτων και ονόματα εμφάνισης. Τα κενά στα αναγνωριστικά δεν αποτελούν από μόνα τους απόδειξη ότι μια εφαρμογή απεγκαταστάθηκε· επιβεβαιώστε το διασταυρώνοντας την κατάσταση των πακέτων και του μητρώου.

Οι καταχωρίσεις πακέτων μπορεί επίσης να εμφανίζονται κάτω από το `HKLM\Software\Microsoft\Windows\CurrentVersion\Appx\AppxAllUserStore\Applications\`. Η Microsoft τεκμηριώνει ένα υποκλειδί `Deprovisioned` για εφαρμογές που έχουν αφαιρεθεί από την προεγκατάσταση, το οποίο εξαρτάται από την έκδοση· μην θεωρείτε δεδομένο ότι υπάρχει υποκλειδί `Deleted` σε κάθε έκδοση.<sup>[[70]](#references)</sup>

## <span class="translation-source-anchor" id="windows-events"></span>Συμβάντα των Windows

Ανάλογα με την υπηρεσία παροχής, τα συμβάντα των Windows μπορεί να περιέχουν:

- Τι συνέβη
- Μια χρονική σήμανση `TimeCreated`, η οποία πρέπει να ερμηνεύεται με βάση το σχήμα του συμβάντος και το χρονικό πλαίσιο του κεντρικού υπολογιστή
- Εμπλεκόμενοι χρήστες
- Εμπλεκόμενοι κεντρικοί υπολογιστές (όνομα κεντρικού υπολογιστή, IP)
- Περιουσιακά στοιχεία στα οποία έγινε πρόσβαση (αρχεία, φάκελοι, εκτυπωτές ή υπηρεσίες).<sup>[[49]](#references)</sup>

Πριν από τα Windows Vista, τα αρχεία καταγραφής συμβάντων χρησιμοποιούσαν γενικά την παλαιού τύπου δυαδική μορφή, στη θέση `C:\Windows\System32\config`· τα Vista και οι νεότερες εκδόσεις χρησιμοποιούν τη μορφή Windows Event Log, συνήθως στη θέση `C:\Windows\System32\winevt\Logs`, με αρχεία `.evtx` που περιέχουν δεδομένα συμβάντων αποδοσμένα σε XML.<sup>[[46]](#references)[[47]](#references)</sup>

Το μητρώο SYSTEM αποθηκεύει τις ρυθμίσεις παραμέτρων των καναλιών στη θέση **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, συμπεριλαμβανομένης της διαδρομής του αρχείου και των ρυθμίσεων διατήρησης.<sup>[[47]](#references)</sup>

Μπορείτε να τα προβάλετε με το Windows Event Viewer (**`eventvwr.msc`**) ή με εργαλεία όπως το [**Event Log Explorer**](https://eventlogxp.com) και το [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[5]](#references)[[48]](#references)[[61]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Κατανόηση της καταγραφής συμβάντων ασφαλείας των Windows

Στα Vista και στις νεότερες εκδόσεις, το κανάλι Security αποθηκεύεται συνήθως στη θέση `C:\Windows\System32\winevt\Logs\Security.evtx`. Το μέγιστο μέγεθος και η πολιτική διατήρησής του είναι διαμορφώσιμα· με κυκλική καταγραφή, παλαιότερες εγγραφές μπορεί να αντικατασταθούν όταν το αρχείο φτάσει στο όριό του. Το κανάλι μπορεί να καταγράφει συμβάντα ελέγχου ταυτότητας, αποσύνδεσης, δικαιωμάτων, πολιτικής ελέγχου και πρόσβασης σε αντικείμενα, όταν είναι ενεργοποιημένος ο σχετικός έλεγχος.<sup>[[46]](#references)[[47]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Βασικά αναγνωριστικά συμβάντων για τον έλεγχο ταυτότητας χρηστών:

- **Αναγνωριστικό συμβάντος 4624**: Επιτυχής σύνδεση λογαριασμού.<sup>[[50]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4625**: Αποτυχημένη σύνδεση λογαριασμού.<sup>[[51]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4634**: Τερματίστηκε μια περίοδος σύνδεσης.<sup>[[52]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4647**: Ένας χρήστης ξεκίνησε αποσύνδεση.<sup>[[53]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4672**: Εκχωρήθηκαν ειδικά δικαιώματα σε μια νέα σύνδεση· αυτό είναι συνηθισμένο για λογαριασμούς συστήματος και διαχειριστών, επομένως δεν αποτελεί από μόνο του απόδειξη κακόβουλης δραστηριότητας.<sup>[[54]](#references)</sup>

#### <span class="translation-source-anchor" id="logon-types-commonly-recorded-in-4624-4625-4634-and-4647"></span>Τύποι σύνδεσης που καταγράφονται συνήθως στα συμβάντα 4624, 4625, 4634 και 4647:

- **Interactive (2)**: Διαδραστική τοπική σύνδεση.
- **Network (3)**: Πρόσβαση σε κοινόχρηστο πόρο.
- **Batch (4)**: Σύνδεση διεργασίας δέσμης.
- **Service (5)**: Σύνδεση υπηρεσίας.
- **Unlock (7)**: Ξεκλείδωμα σταθμού εργασίας.
- **NetworkCleartext (8)**: Σύνδεση δικτύου που παρέχει διαπιστευτήρια σε απλό κείμενο στο πακέτο ελέγχου ταυτότητας.
- **NewCredentials (9)**: Σύνδεση με χρήση εναλλακτικών παρεχόμενων διαπιστευτηρίων για εξερχόμενες συνδέσεις.
- **RemoteInteractive (10)**: Σύνδεση μέσω Απομακρυσμένης επιφάνειας εργασίας ή Terminal Services.
- **CachedInteractive (11)**: Διαδραστική σύνδεση με χρήση αποθηκευμένων διαπιστευτηρίων τομέα.
- **CachedRemoteInteractive (12)**: Αποθηκευμένη σύνδεση απομακρυσμένης αλληλεπίδρασης.
- **CachedUnlock (13)**: Ξεκλείδωμα με χρήση αποθηκευμένων διαπιστευτηρίων.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="status-and-sub-status-codes-for-eventid-4625"></span>Κωδικοί κατάστασης και υποκατάστασης για το EventID 4625:

- **0xC0000064**: Δεν υπάρχει τέτοιος χρήστης.
- **0xC000006A**: Σωστό όνομα χρήστη, αλλά λάθος κωδικός πρόσβασης.
- **0xC0000234**: Ο λογαριασμός είναι κλειδωμένος.
- **0xC0000072**: Ο λογαριασμός είναι απενεργοποιημένος.
- **0xC000006F**: Σύνδεση εκτός των επιτρεπόμενων ωρών.
- **0xC0000070**: Παραβίαση περιορισμού σταθμού εργασίας.
- **0xC0000193**: Ο λογαριασμός έχει λήξει.
- **0xC0000071**: Ο κωδικός πρόσβασης έχει λήξει.
- **0xC0000133**: Η διαφορά ώρας μεταξύ του προγράμματος-πελάτη και του διακομιστή είναι υπερβολικά μεγάλη.
- **0xC0000224**: Ο λογαριασμός πρέπει να αλλάξει τον κωδικό πρόσβασής του.
- **0xC0000225**: `STATUS_NOT_FOUND`· ο κωδικός από μόνος του δεν υποδεικνύει σφάλμα συστήματος ή επίθεση.
- **0xC000015B**: Δεν έχει εκχωρηθεί στον λογαριασμό ο ζητούμενος τύπος σύνδεσης.<sup>[[51]](#references)[[55]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Αναγνωριστικό συμβάντος 4616:

- **Αλλαγή ώρας**: Η ώρα του συστήματος άλλαξε. Πολλά συμβάντα οφείλονται σε συνήθεις διορθώσεις από την υπηρεσία ώρας, γι’ αυτό συσχετίστε τον δράστη και την πηγή ώρας προτού θεωρήσετε ότι πρόκειται για παραποίηση.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Αναγνωριστικά συμβάντων 12, 13, 1074, 6005, 6006, 6008 και 6009:

- **Πλαίσιο τροφοδοσίας και υπηρεσιών**: Το συμβάν 12 καταγράφει την εκκίνηση του λειτουργικού συστήματος, το 13 τον τερματισμό του, το 1074 έναν προγραμματισμένο τερματισμό ή επανεκκίνηση, το 6008 υποδεικνύει απρόσμενο τερματισμό και το 6009 καταγράφει την έκδοση των Windows κατά την εκκίνηση. Τα συμβάντα 6005 και 6006 υποδεικνύουν, αντίστοιχα, ότι η υπηρεσία αρχείου καταγραφής συμβάντων ξεκίνησε και σταμάτησε· δεν αποτελούν από μόνα τους απόδειξη εκκίνησης και τερματισμού του λειτουργικού συστήματος.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Αναγνωριστικό συμβάντος 1102:

- **Διαγραφή αρχείου καταγραφής**: Το συμβάν 1102 καταγράφει ότι εκκαθαρίστηκε το αρχείο καταγραφής ελέγχου ασφαλείας· διερευνήστε τον δράστη και τα συμβάντα γύρω από αυτό, αντί να υποθέσετε πρόθεση με βάση μόνο αυτό το συμβάν.<sup>[[62]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Αναγνωριστικά συμβάντων για την παρακολούθηση συσκευών USB:

- **20001 / 20003**: Συμβάντα εγκατάστασης συσκευών του `UserPnp` που μπορούν να βοηθήσουν στον προσδιορισμό της πρώτης χρήσης ή της δραστηριότητας εγκατάστασης.
- **10000 / 10100**: Συμβάντα του `DriverFrameworks-UserMode` που ενδέχεται να συνοδεύουν τη δραστηριότητα συσκευών.
- **Αναγνωριστικό συμβάντος 112**: Δραστηριότητα του `DeviceSetupManager/Admin` που μπορεί να παρέχει χρονικές σημάνσεις σχετικές με τη σύνδεση συσκευών.
- Ο πάροχος, το κανάλι και η σημασιολογία των συμβάντων διαφέρουν ανάλογα με την έκδοση των Windows· ελέγξτε το όνομα του παρόχου και τα δεδομένα του συμβάντος προτού του αποδώσετε σημασία.<sup>[[59]](#references)</sup>

Για πρακτικά παραδείγματα σχετικά με τους τύπους σύνδεσης και τα αντίστοιχα διαπιστευτήρια, ανατρέξτε στον [αναλυτικό οδηγό της Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[60]](#references)</sup>

Οι λεπτομέρειες του συμβάντος, όπως ο τύπος σύνδεσης, η κατάσταση, η υποκατάσταση κατάστασης, η διεύθυνση προέλευσης και τα πεδία διεργασίας, παρέχουν πλαίσιο για το Αναγνωριστικό συμβάντος 4625· ένας κωδικός κατάστασης ή ένα επαναλαμβανόμενο μοτίβο αποτυχιών αποτελεί στοιχείο προς διερεύνηση, όχι συμπέρασμα.<sup>[[51]](#references)[[55]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Ανάκτηση συμβάντων των Windows

Επειδή τα αρχεία καταγραφής συμβάντων είναι συνήθως κυκλικά, οι εγγραφές που έχουν αντικατασταθεί από το σύστημα καταγραφής ενδέχεται να μην μπορούν να ανακτηθούν. Δημιουργήστε και διατηρήστε μια εγκληματολογική εικόνα ή ένα αντίγραφο εργασίας πριν αλληλεπιδράσετε με ένα ενεργό σύστημα· χρησιμοποιήστε έναν επικυρωμένο αναλυτή ή εργαλείο ανάκτησης, όπως το **Bulk_extractor** , μόνο αφού επιβεβαιώσετε ότι η έκδοση του εργαλείου υποστηρίζει τα δεδομένα `.evtx` που εξετάζετε, και μην αποσυνδέετε ένα σύστημα που βρίσκεται σε λειτουργία αποκλειστικά και μόνο για να προσπαθήσετε να ανακτήσετε συμβάντα.<sup>[[46]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Εντοπισμός συνηθισμένων επιθέσεων μέσω συμβάντων των Windows

Για μια πρακτική αναφορά αναγνωριστικών συμβάντων, δείτε τον υπάρχοντα σύνδεσμο [Red Team Recipe](https://redteamrecipe.com/event-codes/) και επαληθεύστε τα παραδείγματά του με βάση την παραπάνω τεκμηρίωση του παρόχου.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Επιθέσεις ωμής βίας

Συσχετίστε τις επαναλαμβανόμενες αποτυχίες του Αναγνωριστικού συμβάντος 4625 με μια μεταγενέστερη επιτυχημένη σύνδεση 4624, τον τύπο σύνδεσης, την κατάσταση, την προέλευση και το πλαίσιο του λογαριασμού· η ακολουθία αποτελεί ένδειξη προς διερεύνηση, όχι απόδειξη επίθεσης.<sup>[[50]](#references)[[51]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Αλλαγή ώρας

Το Αναγνωριστικό συμβάντος 4616 καταγράφει αλλαγές στην ώρα του συστήματος, οι οποίες μπορούν να δυσχεράνουν την ανάλυση χρονολογίου· συγκρίνετέ το με τα στοιχεία της υπηρεσίας ώρας και του κεντρικού υπολογιστή.<sup>[[56]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Παρακολούθηση συσκευών USB

Τα αναγνωριστικά συμβάντων USB είναι ειδικά για κάθε πάροχο· συσχετίστε τα `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 και `DeviceSetupManager/Admin` 112 με τα τεχνουργήματα του SetupAPI και του μητρώου.<sup>[[17]](#references)[[59]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Συμβάντα τροφοδοσίας συστήματος

Χρησιμοποιήστε τα 12/13/1074/6008/6009 για πληροφορίες σχετικά με την εκκίνηση, τον τερματισμό και την επανεκκίνηση του λειτουργικού συστήματος, καθώς και την απροσδόκητη απώλεια τροφοδοσίας· τα 6005/6006 υποδεικνύουν την έναρξη/διακοπή της υπηρεσίας Αρχείου καταγραφής συμβάντων.<sup>[[57]](#references)[[58]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Διαγραφή αρχείου καταγραφής

Το αναγνωριστικό συμβάντος 1102 της Ασφάλειας καταγράφει ότι έγινε εκκαθάριση του αρχείου καταγραφής ελέγχου ασφαλείας και θα πρέπει να συσχετιστεί με τον υπεύθυνο λογαριασμό και τη διεργασία.<sup>[[62]](#references)</sup>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Εκκαθάριση του Windows Plug and Play](https://blog.1234n6.com/2018/07/windows-plug-and-play-cleanup.html)
- [2] [jonahacks.medium.com - Διερεύνηση συνηθισμένων διεργασιών των Windows](https://jonahacks.medium.com/investigating-common-windows-processes-18dee5f97c1d)
- [3] [Μια ψηφιακή εγκληματολογική ματιά στις ειδοποιήσεις των Windows 10](https://iconline.ipleiria.pt/server/api/core/bitstreams/833e160a-e382-46b4-82ad-fb2c8c995d62/content)
- [4] [WxTCmd](https://github.com/EricZimmerman/WxTCmd)
- [5] [Εργαλεία ψηφιακής εγκληματολογίας του Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [6] [Zone.Identifier και εναλλακτικές ροές δεδομένων](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-fscc/6e3f7352-d11c-4d76-8c39-2516a9df36e8)
- [7] [Rifiuti2](https://github.com/abelcheung/rifiuti2)
- [8] [Υπηρεσία σκιωδών αντιγράφων τόμου](https://learn.microsoft.com/en-us/windows-server/storage/file-server/volume-shadow-copy-service)
- [9] [ShadowCopyView](https://www.nirsoft.net/utils/shadow_copy_view.html)
- [10] [Λειτουργίες δημιουργίας αντιγράφων ασφαλείας και επαναφοράς του μητρώου μέσω VSS](https://learn.microsoft.com/en-us/windows/win32/vss/registry-backup-and-restore-operations-under-vss)
- [11] [Κλειδιά μητρώου για δημιουργία αντιγράφων ασφαλείας και επαναφορά](https://learn.microsoft.com/en-us/windows/win32/backup/registry-keys-for-backup-and-restore)
- [12] [Πρόβλημα απόδοσης του Word στη θέση AutoRecover](https://learn.microsoft.com/en-us/previous-versions/troubleshoot/microsoft-365/microsoft-365-apps/word/performance-issue-on-autorecover-location)
- [13] [Εγχειρίδιο αντιμετώπισης περιστατικών](https://cdn-dynmedia-1.microsoft.com/is/content/microsoftcorp/microsoft/final/en-us/microsoft-brand/documents/IR-Guidebook-Final.pdf)
- [14] [MS-SHLLINK: Δυαδική μορφή αρχείου συνδέσμου Shell](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-shllink/c3376b21-0931-45e4-b2fc-a48ac0e60d15)
- [15] [LECmd](https://github.com/EricZimmerman/LECmd)
- [16] [Ψηφιακή εγκληματολογία USB MTP: εντοπισμός τεχνουργημάτων εξαγωγής δεδομένων](https://studylib.net/doc/8690663/usb-devices-and-media-transfer-protocol)
- [17] [Καταχωρίσεις αρχείου καταγραφής εγκατάστασης συσκευών SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [18] [USB Detective](https://usbdetective.com)
- [19] [ESEDatabaseView](https://www.nirsoft.net/utils/ese_database_view.html)
- [20] [PidTagClientSubmitTime](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/ca98145f-7f87-42b4-b0ef-124c6c6f8d83)
- [21] [PidTagConversationIndex](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxprops/57f8de0f-5f53-423a-8947-7943dd959997)
- [22] [EntryID και σχετικοί τύποι](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcdata/57e8bcbf-11d0-40fe-8833-5558bb9c0c89)
- [23] [PidTagMessageFlags](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxcmsg/a0c52fe2-3014-43a7-942d-f43f6f91c366)
- [24] [PidTagLastVerbExecuted](https://learn.microsoft.com/en-us/openspecs/exchange_server_protocols/ms-oxomsg/87a8b6b8-59a4-4859-9dcd-8b0f36e3d729?redirectedfrom=MSDN)
- [25] [Εύρεση και μεταφορά αρχείων δεδομένων του Outlook](https://support.microsoft.com/en-us/outlook/find-and-transfer-outlook-data-files-from-one-computer-to-another)
- [26] [Ενεργοποίηση της λειτουργίας Cached Exchange](https://support.microsoft.com/en-us/outlook/turn-on-cached-exchange-mode)
- [27] [Συγχρονίζεται μόνο ένα υποσύνολο στοιχείων](https://learn.microsoft.com/en-us/troubleshoot/outlook/user-interface/only-subset-items-synchronized)
- [28] [Ρύθμιση ορίων μεγέθους για αρχεία δεδομένων του Outlook](https://learn.microsoft.com/en-us/microsoft-365-apps/outlook/data-files/configure-size-limit-outlook-data-files)
- [29] [Προφίλ - Πού αποθηκεύει το Thunderbird τα δεδομένα χρήστη](https://support.mozilla.org/bm/kb/profiles-where-thunderbird-stores-user-data)
- [30] [Ρυθμίσεις λογαριασμών Thunderbird και κατάλογοι mbox](https://support.mozilla.org/en-US/kb/dangerous-directories-Thunderbird-account-settings)
- [31] [Διασύνδεση IThumbnailCache](https://learn.microsoft.com/en-us/windows/win32/api/thumbcache/nn-thumbcache-ithumbnailcache)
- [32] [Προβολή μικρογραφιών](https://thumbsviewer.github.io)
- [33] [Thumbcache Viewer](https://thumbcacheviewer.github.io)
- [34] [Κυψέλες μητρώου](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives)
- [35] [Δεν δημιουργείται αντίγραφο ασφαλείας του μητρώου συστήματος στο RegBack](https://learn.microsoft.com/en-gb/troubleshoot/windows-client/installing-updates-features-roles/system-registry-no-backed-up-regback-folder)
- [36] [RegRipper 3.0](https://github.com/keydet89/RegRipper3.0)
- [37] [Ανάκτηση μητρώου των Windows](https://www.mitec.cz/wrr.html)
- [38] [Απομακρυσμένη επεξεργασία του μητρώου](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/remotely-edit-the-registry)
- [39] [Τεχνική επισκόπηση κωδικών πρόσβασης](https://learn.microsoft.com/en-us/windows-server/security/kerberos/passwords-technical-overview)
- [40] [PECmd](https://github.com/EricZimmerman/PECmd)
- [41] [Ενδείξεις Superfetch](https://kb.binalyze.com/air/features/acquisition/supported-evidence/windows-collections-detail/superfetch)
- [42] [srum-dump](https://github.com/MarkBaggett/srum-dump)
- [43] [AppCompatCacheParser](https://github.com/EricZimmerman/AppCompatCacheParser)
- [44] [AmcacheParser](https://github.com/EricZimmerman/AmcacheParser)
- [45] [RecentFileCacheParser](https://github.com/EricZimmerman/RecentFileCacheParser)
- [46] [Μορφή αρχείου αρχείου καταγραφής συμβάντων](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [47] [Κλειδί μητρώου Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [48] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [49] [Ιδιότητα συμβάντος TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [50] [Συμβάν 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [51] [Συμβάν 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [52] [Συμβάν 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [53] [Συμβάν 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [54] [Συμβάν 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [55] [MS-ERREF: τιμές NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [56] [Συμβάν 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [57] [Αντιμετώπιση προβλημάτων απροσδόκητων επανεκκινήσεων με χρήση αρχείων καταγραφής συμβάντων συστήματος](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [58] [Αντιμετώπιση προβλημάτων τερματισμού λειτουργίας σε εξέλιξη](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [59] [Ψηφιακή εγκληματολογική ανάλυση συσκευών αποθήκευσης USB για τα Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [60] [Εξαιρετικοί τύποι σύνδεσης στα Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [61] [Εξερεύνηση αρχείων καταγραφής συμβάντων](https://eventlogxp.com)
- [62] [Συμβάν 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)
- [63] [Διαχειριστής δραστηριότητας παρασκηνίου](https://winreg-kb.readthedocs.io/en/latest/sources/system-keys/Background-activity-moderator.html)
- [64] [Μητρώο - RecentApps](https://artefacts.help/windows_registry_recentapps.html)
- [65] [Η Γρήγορη εκτύπωση σταματά να εκτυπώνει συνημμένα PDF στο Outlook για υπολογιστές](https://support.microsoft.com/en-gb/office/quick-print-stops-printing-pdf-attachments-in-outlook-desktop-512fdeb0-6a88-4e6c-9285-cf957290aad2)
- [66] [Αρχεία μητρώου των Windows](https://winreg-kb.readthedocs.io/en/latest/sources/windows-registry/Files.html)
- [67] [Προβολή PST Kernel](https://www.nucleustechnologies.com/es/visor-de-pst.html)
- [68] [Προβολή OST Kernel](https://www.nucleustechnologies.com/ost-viewer.html)
- [69] [RegQueryInfoKeyA](https://learn.microsoft.com/en-us/windows/win32/api/winreg/nf-winreg-regqueryinfokeya)
- [70] [Αποτρέψτε την επανεμφάνιση των καταργημένων εφαρμογών κατά την ενημέρωση](https://learn.microsoft.com/en-us/windows/application-management/remove-provisioned-apps-during-update)
- [71] [NIST CFTT: Αποτελέσματα δοκιμών FTK και Registry Viewer](https://www.dhs.gov/sites/default/files/publications/test_results_nist_windows_registry_forensic_tool_ftk_7.0.0.163_registry_viewer_2.0.0.7_april_2019.pdf)
- [72] [Βάση δεδομένων εγκατεστημένων υπηρεσιών](https://learn.microsoft.com/en-us/windows/win32/services/database-of-installed-services)
- [73] [Εργασίες](https://learn.microsoft.com/en-us/windows/win32/taskschd/tasks)
- [74] [Οι προγραμματισμένες εργασίες αποτυγχάνουν με το σφάλμα «Η υπηρεσία Χρονοδιάγραμμα εργασιών δεν είναι διαθέσιμη»](https://learn.microsoft.com/en-us/troubleshoot/windows-client/system-management-components/task-schedular-service-is-not-available)
- [75] [Περιήγηση στη βάση δεδομένων του Windows Mail](https://eprints.whiterose.ac.uk/133161/1/Navigating_the_Windows_Mail_database_accepted.pdf)
- [76] [RFC 5322: Μορφή μηνυμάτων Internet](https://datatracker.ietf.org/doc/html/rfc5322#section-3.6.4)
- [77] [Διαχείριση του Recall για προγράμματα-πελάτες Windows](https://learn.microsoft.com/en-us/windows/client-management/manage-recall)
- [78] [TotalRecall Reloaded](https://github.com/xaitax/TotalRecall)
{{#include ../../../banners/hacktricks-training.md}}
