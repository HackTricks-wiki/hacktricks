# <span class="translation-source-anchor" id="windows-event-log-analysis"></span>Ανάλυση αρχείων καταγραφής συμβάντων των Windows

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="log-locations-and-viewers"></span>Θέσεις αρχείων καταγραφής και προγράμματα προβολής

Ανάλογα με την υπηρεσία παροχής, τα συμβάντα των Windows μπορεί να περιέχουν:

- Τι συνέβη
- Μια χρονική σήμανση `TimeCreated`, η οποία πρέπει να ερμηνεύεται με βάση το σχήμα του συμβάντος και το χρονικό πλαίσιο του κεντρικού υπολογιστή
- Εμπλεκόμενοι χρήστες
- Εμπλεκόμενοι κεντρικοί υπολογιστές (όνομα κεντρικού υπολογιστή, IP)
- Προσβάσιμα στοιχεία (αρχεία, φάκελοι, εκτυπωτές ή υπηρεσίες).<sup>[[6]](#references)</sup>

Πριν από τα Windows Vista, τα αρχεία καταγραφής συμβάντων χρησιμοποιούσαν γενικά την παλαιότερη δυαδική μορφή στη θέση `C:\Windows\System32\config`· τα Vista και οι νεότερες εκδόσεις χρησιμοποιούν τη μορφή Windows Event Log, συνήθως στη θέση `C:\Windows\System32\winevt\Logs`, με αρχεία `.evtx` που περιέχουν δεδομένα συμβάντων αποδοσμένα σε XML.<sup>[[3]](#references)[[4]](#references)</sup>

Το μητρώο SYSTEM αποθηκεύει τη διαμόρφωση καναλιών στη θέση **`HKLM\SYSTEM\CurrentControlSet\services\EventLog\{Application|System|Security}`**, συμπεριλαμβανομένης της διαδρομής του αρχείου και των ρυθμίσεων διατήρησης.<sup>[[4]](#references)</sup>

Μπορείτε να τα προβάλετε με την Προβολή συμβάντων των Windows (**`eventvwr.msc`**) ή με εργαλεία όπως το [**Event Log Explorer**](https://eventlogxp.com) και το [**Evtx Explorer/EvtxECmd**](https://ericzimmerman.github.io/#!index.md).<sup>[[1]](#references)[[5]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="understanding-windows-security-event-logging"></span>Κατανόηση της καταγραφής συμβάντων ασφαλείας των Windows

Στα Vista και στις νεότερες εκδόσεις, το κανάλι Security αποθηκεύεται συνήθως στη θέση `C:\Windows\System32\winevt\Logs\Security.evtx`. Το μέγιστο μέγεθος και η πολιτική διατήρησής του είναι διαμορφώσιμα· με κυκλική καταγραφή, παλαιότερες εγγραφές μπορεί να αντικατασταθούν όταν το αρχείο φτάσει στο όριό του. Το κανάλι μπορεί να καταγράφει συμβάντα ελέγχου ταυτότητας, αποσύνδεσης, δικαιωμάτων, πολιτικής ελέγχου και πρόσβασης σε αντικείμενα, όταν είναι ενεργοποιημένος ο σχετικός έλεγχος.<sup>[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="key-event-ids-for-user-authentication"></span>Βασικά αναγνωριστικά συμβάντων για τον έλεγχο ταυτότητας χρηστών:

- **Αναγνωριστικό συμβάντος 4624**: Επιτυχής σύνδεση λογαριασμού.<sup>[[7]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4625**: Αποτυχημένη σύνδεση λογαριασμού.<sup>[[8]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4634**: Τερματίστηκε μια περίοδος λειτουργίας σύνδεσης.<sup>[[9]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4647**: Ένας χρήστης ξεκίνησε αποσύνδεση.<sup>[[10]](#references)</sup>
- **Αναγνωριστικό συμβάντος 4672**: Εκχωρήθηκαν ειδικά δικαιώματα σε νέα σύνδεση· αυτό είναι συνηθισμένο για λογαριασμούς συστήματος και διαχειριστών, επομένως από μόνο του δεν αποδεικνύει κακόβουλη δραστηριότητα.<sup>[[11]](#references)</sup>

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
- **CachedUnlock (13)**: Ξεκλείδωμα με χρήση αποθηκευμένων διαπιστευτηρίων.<sup>[[7]](#references)[[8]](#references)</sup>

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
- **0xC000015B**: Ο ζητούμενος τύπος σύνδεσης δεν έχει εκχωρηθεί στον λογαριασμό.<sup>[[8]](#references)[[12]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-4616"></span>Αναγνωριστικό συμβάντος 4616:

- **Αλλαγή ώρας**: Η ώρα του συστήματος άλλαξε. Πολλά συμβάντα οφείλονται σε συνήθεις διορθώσεις της υπηρεσίας ώρας, γι’ αυτό συσχετίστε τον δράστη και την πηγή ώρας πριν θεωρήσετε ότι πρόκειται για παραποίηση.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="event-ids-12-13-1074-6005-6006-6008-and-6009"></span>Αναγνωριστικά συμβάντων 12, 13, 1074, 6005, 6006, 6008 και 6009:

- **Πλαίσιο τροφοδοσίας και υπηρεσιών**: Το συμβάν 12 καταγράφει την εκκίνηση του λειτουργικού συστήματος, το 13 τον τερματισμό του, το 1074 έναν προγραμματισμένο τερματισμό ή επανεκκίνηση, το 6008 υποδεικνύει απρόσμενο τερματισμό και το 6009 καταγράφει την έκδοση των Windows κατά την εκκίνηση. Τα συμβάντα 6005 και 6006 υποδεικνύουν αντίστοιχα ότι η υπηρεσία αρχείου καταγραφής συμβάντων ξεκίνησε και σταμάτησε· δεν αποτελούν από μόνα τους απόδειξη εκκίνησης και τερματισμού λειτουργίας του λειτουργικού συστήματος.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="eventid-1102"></span>Αναγνωριστικό συμβάντος 1102:

- **Διαγραφή αρχείου καταγραφής**: Το συμβάν 1102 καταγράφει ότι το αρχείο καταγραφής ελέγχου ασφαλείας εκκαθαρίστηκε· διερευνήστε τον δράστη και τα συμβάντα γύρω από αυτό, αντί να υποθέσετε πρόθεση μόνο από αυτό το συμβάν.<sup>[[19]](#references)</sup>

#### <span class="translation-source-anchor" id="eventids-for-usb-device-tracking"></span>Αναγνωριστικά συμβάντων για την παρακολούθηση συσκευών USB:

- **20001 / 20003**: Συμβάντα εγκατάστασης συσκευών του `UserPnp` που μπορούν να βοηθήσουν στον προσδιορισμό της πρώτης χρήσης ή της δραστηριότητας εγκατάστασης.
- **10000 / 10100**: Συμβάντα του `DriverFrameworks-UserMode` που ενδέχεται να συνοδεύουν τη δραστηριότητα συσκευών.
- **Αναγνωριστικό συμβάντος 112**: Δραστηριότητα του `DeviceSetupManager/Admin` που μπορεί να παρέχει χρονικές σημάνσεις σχετικές με τη σύνδεση συσκευών.
- Η σημασιολογία των παρόχων, των καναλιών και των συμβάντων διαφέρει ανάλογα με την έκδοση των Windows· εξετάστε το όνομα του παρόχου και το φορτίο δεδομένων του συμβάντος πριν του αποδώσετε σημασία.<sup>[[16]](#references)</sup>

Για πρακτικά παραδείγματα σχετικά με τους τύπους σύνδεσης και τα αντίστοιχα διαπιστευτήρια, δείτε τον [αναλυτικό οδηγό της Altered Security](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them).<sup>[[17]](#references)</sup>

Οι λεπτομέρειες του συμβάντος, όπως ο τύπος σύνδεσης, η κατάσταση, η δευτερεύουσα κατάσταση, η διεύθυνση προέλευσης και τα πεδία διεργασίας, παρέχουν το απαραίτητο πλαίσιο για το συμβάν με αναγνωριστικό 4625· ένας κωδικός κατάστασης ή ένα επαναλαμβανόμενο μοτίβο αποτυχιών αποτελεί έναυσμα για διερεύνηση, όχι συμπέρασμα.<sup>[[8]](#references)[[12]](#references)</sup>

### <span class="translation-source-anchor" id="recovering-windows-events"></span>Ανάκτηση συμβάντων των Windows

Επειδή τα αρχεία καταγραφής συμβάντων είναι συνήθως κυκλικά, οι εγγραφές που έχουν αντικατασταθεί από το σύστημα καταγραφής ενδέχεται να μην μπορούν να ανακτηθούν. Διατηρήστε ένα εγκληματολογικό είδωλο ή ένα αντίγραφο εργασίας πριν αλληλεπιδράσετε με ένα ενεργό σύστημα· χρησιμοποιήστε έναν επικυρωμένο αναλυτή ή εργαλείο εξαγωγής δεδομένων, όπως το **Bulk_extractor** , μόνο αφού επιβεβαιώσετε ότι η έκδοση του εργαλείου υποστηρίζει τα δεδομένα `.evtx` που εξετάζετε, και μην αποσυνδέετε ένα σύστημα που βρίσκεται σε λειτουργία μόνο και μόνο για να προσπαθήσετε να ανακτήσετε συμβάντα.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="identifying-common-attacks-via-windows-events"></span>Εντοπισμός συνηθισμένων επιθέσεων μέσω συμβάντων των Windows

Για μια πρακτική αναφορά αναγνωριστικών συμβάντων, δείτε τον υπάρχοντα σύνδεσμο [Red Team Recipe](https://redteamrecipe.com/event-codes/) και επαληθεύστε τα παραδείγματά του με βάση την παραπάνω τεκμηρίωση του παρόχου.

#### <span class="translation-source-anchor" id="brute-force-attacks"></span>Επιθέσεις ωμής βίας

Συσχετίστε τις επαναλαμβανόμενες αποτυχίες με αναγνωριστικό συμβάντος 4625 με μια μεταγενέστερη επιτυχή σύνδεση 4624, τον τύπο σύνδεσης, την κατάσταση, την προέλευση και το πλαίσιο του λογαριασμού· αυτή η ακολουθία αποτελεί ένδειξη προς διερεύνηση, όχι απόδειξη επίθεσης.<sup>[[7]](#references)[[8]](#references)</sup>

#### <span class="translation-source-anchor" id="time-change"></span>Αλλαγή ώρας

Το συμβάν με αναγνωριστικό 4616 καταγράφει αλλαγές στην ώρα του συστήματος, οι οποίες μπορεί να περιπλέξουν την ανάλυση του χρονολογίου· συγκρίνετέ το με τα στοιχεία της υπηρεσίας ώρας και του κεντρικού υπολογιστή.<sup>[[13]](#references)</sup>

#### <span class="translation-source-anchor" id="usb-device-tracking"></span>Παρακολούθηση συσκευών USB

Τα αναγνωριστικά συμβάντων USB εξαρτώνται από τον πάροχο· συσχετίστε τα `UserPnp` 20001/20003, `DriverFrameworks-UserMode` 10000/10100 και `DeviceSetupManager/Admin` 112 με τα [SetupAPI](README.md#setupapi) και [τεχνουργήματα μητρώου](interesting-windows-registry-keys.md#usb-information).<sup>[[2]](#references)[[16]](#references)</sup>

#### <span class="translation-source-anchor" id="system-power-events"></span>Συμβάντα τροφοδοσίας συστήματος

Χρησιμοποιήστε τα 12/13/1074/6008/6009 για το πλαίσιο εκκίνησης, τερματισμού λειτουργίας, επανεκκίνησης του λειτουργικού συστήματος και απρόσμενης απώλειας ισχύος· τα 6005/6006 σηματοδοτούν την έναρξη/διακοπή της υπηρεσίας αρχείου καταγραφής συμβάντων.<sup>[[14]](#references)[[15]](#references)</sup>

#### <span class="translation-source-anchor" id="log-deletion"></span>Διαγραφή αρχείου καταγραφής

Το αναγνωριστικό συμβάντος ασφαλείας 1102 καταγράφει ότι το αρχείο καταγραφής ελέγχου ασφαλείας εκκαθαρίστηκε και θα πρέπει να συσχετιστεί με τον υπεύθυνο λογαριασμό και τη διεργασία.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="related-windows-artifacts"></span>Σχετικά τεχνουργήματα των Windows

Για στοιχεία συστήματος αρχείων, εφαρμογών και μητρώου, χρησιμοποιήστε τον [κατάλογο τεχνουργημάτων των Windows](README.md#choose-by-evidence-type).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Εργαλεία εγκληματολογικής διερεύνησης του Eric Zimmerman](https://ericzimmerman.github.io/#!index.md)
- [2] [Εγγραφές αρχείου καταγραφής εγκατάστασης συσκευών SetupAPI](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/setupapi-device-installation-log-entries)
- [3] [Μορφή αρχείου καταγραφής συμβάντων](https://learn.microsoft.com/en-us/windows/win32/eventlog/event-log-file-format)
- [4] [Κλειδί μητρώου Eventlog](https://learn.microsoft.com/en-us/windows/win32/eventlog/eventlog-key)
- [5] [Get-WinEvent](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.diagnostics/get-winevent?view=powershell-7.5)
- [6] [Ιδιότητα συμβάντος TimeCreated](https://learn.microsoft.com/en-us/windows/win32/wes/eventschema-timecreated-systempropertiestype-element)
- [7] [Συμβάν 4624](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624)
- [8] [Συμβάν 4625](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4625)
- [9] [Συμβάν 4634](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4634)
- [10] [Συμβάν 4647](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4647)
- [11] [Συμβάν 4672](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4672)
- [12] [MS-ERREF: Τιμές NTSTATUS](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-erref/596a1078-e883-4972-9bbc-49e60bebca55)
- [13] [Συμβάν 4616](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4616)
- [14] [Αντιμετώπιση προβλημάτων απρόσμενων επανεκκινήσεων με χρήση αρχείων καταγραφής συμβάντων συστήματος](https://learn.microsoft.com/en-us/troubleshoot/windows-server/performance/troubleshoot-unexpected-reboots-system-event-logs)
- [15] [Αντιμετώπιση προβλημάτων κατά τη διαδικασία τερματισμού λειτουργίας](https://learn.microsoft.com/en-us/troubleshoot/windows-server/installing-updates-features-roles/troubleshoot-error-shutdown-in-process)
- [16] [Εγκληματολογική ανάλυση συσκευών αποθήκευσης USB για Windows 10](https://www.researchgate.net/publication/318514858_USB_Storage_Device_Forensics_for_Windows_10)
- [17] [Εξαιρετικοί τύποι σύνδεσης στα Windows](https://www.alteredsecurity.com/post/fantastic-windows-logon-types-and-where-to-find-credentials-in-them)
- [18] [Εξερεύνηση αρχείου καταγραφής συμβάντων](https://eventlogxp.com)
- [19] [Συμβάν 1102](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-1102)

{{#include ../../../banners/hacktricks-training.md}}
