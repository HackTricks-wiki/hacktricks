# <span class="translation-source-anchor" id="interesting-windows-registry-keys"></span>Ενδιαφέροντα κλειδιά μητρώου των Windows

{{#include ../../../banners/hacktricks-training.md}}

Οι κυψέλες μητρώου των Windows είναι ένας από τους ταχύτερους τρόπους για να περάσετε από το _τι συνέβη;_ στο _ποιος χρήστης, πότε και από πού;_. Για ζωντανή ανάλυση, προτιμήστε το `CurrentControlSet`· για ανάλυση κυψελών εκτός σύνδεσης, προσδιορίστε πρώτα ποιο `ControlSet00x` ήταν ενεργό αντί να ορίσετε εξαρχής το `ControlSet001`.

### <span class="translation-source-anchor" id="windows-version-and-owner-info"></span>Πληροφορίες έκδοσης των Windows και κατόχου

- `SOFTWARE\Microsoft\Windows NT\CurrentVersion`: έκδοση/δομή των Windows, χρόνος εγκατάστασης, καταχωρισμένος κάτοχος, όνομα προϊόντος και άλλα μεταδεδομένα δομής.
- `SYSTEM\Select`: αντιστοιχίζει τα `Current`, `Default` και `LastKnownGood` στις πραγματικές τιμές `ControlSet00x` που χρησιμοποιεί το σύστημα.

### <span class="translation-source-anchor" id="computer-name"></span>Όνομα υπολογιστή

- `SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName`: τρέχον όνομα κεντρικού υπολογιστή.

### <span class="translation-source-anchor" id="time-zone-setting"></span>Ρύθμιση ζώνης ώρας

- `SYSTEM\CurrentControlSet\Control\TimeZoneInformation`: διαμορφωμένη ζώνη ώρας και τιμές που σχετίζονται με τη θερινή ώρα.

### <span class="translation-source-anchor" id="access-time-tracking"></span>Παρακολούθηση χρόνου πρόσβασης

- `SYSTEM\CurrentControlSet\Control\FileSystem`: το `NtfsDisableLastAccessUpdate` υποδεικνύει αν ενημερώνονται οι χρονικές σημάνσεις τελευταίας πρόσβασης του NTFS.
- Για να την ενεργοποιήσετε, χρησιμοποιήστε: `fsutil behavior set disablelastaccess 0`

### <span class="translation-source-anchor" id="shutdown-details"></span>Λεπτομέρειες τερματισμού λειτουργίας

- `SYSTEM\CurrentControlSet\Control\Windows`: ώρα τελευταίου τερματισμού λειτουργίας.
- `SYSTEM\CurrentControlSet\Control\Watchdog\Display`: παλαιότερα συστήματα ενδέχεται επίσης να εμφανίζουν μετρητές τερματισμού λειτουργίας.

### <span class="translation-source-anchor" id="network-configuration"></span>Ρύθμιση δικτύου

- `SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\{GUID}`: IP διεπαφών, μισθώσεις DHCP, δεδομένα πύλης και DNS.<sup>[[1]](#references)</sup>
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles\{GUID}`: όνομα/SSID προφίλ δικτύου και χρόνοι πρώτης και τελευταίας σύνδεσης.
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Managed\{GUID}` και `...\Unmanaged\{GUID}`: δεδομένα συσχέτισης προφίλ, όπως η διεύθυνση MAC της πύλης και το επίθημα DNS.
- `SYSTEM\CurrentControlSet\Services\LanmanServer\Shares`: τοπικοί κοινόχρηστοι φάκελοι που δημοσιεύονται από τον κεντρικό υπολογιστή.

### <span class="translation-source-anchor" id="remote-access-and-network-share-history"></span>Ιστορικό απομακρυσμένης πρόσβασης και κοινόχρηστων στοιχείων δικτύου

- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Default`: λίστα MRU εξερχόμενων συνδέσεων RDP (`MRU0`..`MRU9`).<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Terminal Server Client\Servers\<target>`: ιστορικό εξερχόμενων συνδέσεων RDP ανά κεντρικό υπολογιστή. Τα δευτερεύοντα κλειδιά αποθηκεύουν συνήθως το `UsernameHint`, ενώ ο χρόνος `LastWrite` του κλειδιού αποτελεί χρήσιμο σημείο διερεύνησης.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: αντιστοιχισμένες μονάδες δίσκου δικτύου, κοινόχρηστοι πόροι UNC και σημεία προσάρτησης αφαιρούμενων μέσων που συνδέονται με συγκεκριμένο χρήστη.

### <span class="translation-source-anchor" id="programs-that-start-automatically-and-scheduled-persistence"></span>Προγράμματα που ξεκινούν αυτόματα και προγραμματισμένη παραμονή στο σύστημα

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Run`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\Run`
- `SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce`
- `SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\<TaskName>` και `...\Tasks\{GUID}`: μεταδεδομένα προγραμματισμένων εργασιών. Αν υπάρχει εδώ μια εργασία, αλλά λείπει η τιμή `SD` από το `Tree\<TaskName>`, υποψιαστείτε κρυφή παραποίηση εργασιών τύπου Tarrask και συσχετίστε τη με το `C:\Windows\System32\Tasks\<TaskName>`.

### <span class="translation-source-anchor" id="searches-typed-paths-and-mrus"></span>Αναζητήσεις, πληκτρολογημένες διαδρομές και MRU

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\WordWheelQuery`: όροι αναζήτησης της Εξερεύνησης αρχείων.<sup>[[1]](#references)</sup>
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\TypedPaths`: διαδρομές της Εξερεύνησης που πληκτρολογήθηκαν χειροκίνητα.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RunMRU`: οι τελευταίες 26 εντολές `Win + R`. Το `MRUList` διατηρεί τη σειρά τους.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\RecentDocs`: έγγραφα και φάκελοι που ανοίχτηκαν πρόσφατα.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\OpenSavePidlMRU`
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\ComDlg32\LastVisitedPidlMRU`
- `NTUSER.DAT\Software\Microsoft\Office\<VERSION>\UserMRU\*\FileMRU`: πρόσφατα αρχεία του Office.

### <span class="translation-source-anchor" id="user-activity-tracking"></span>Παρακολούθηση δραστηριότητας χρήστη

- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist\{GUID}\Count`: ιστορικό εκτέλεσης μέσω γραφικού περιβάλλοντος. Τα ονόματα των τιμών είναι κωδικοποιημένα με ROT13 και τα δυαδικά δεδομένα περιλαμβάνουν μετρητές εκτελέσεων και την ώρα τελευταίας εκτέλεσης.<sup>[[1]](#references)</sup>
- Αντιμετωπίστε το `UserAssist` ως ισχυρό συμπληρωματικό στοιχείο, όχι ως αυτόνομη απόδειξη: καταγράφει κυρίως εφαρμογές ή αρχεία `.lnk` που εκκινούνται μέσω της Εξερεύνησης και μπορεί να μην εντοπίσει εκτέλεση από τη γραμμή εντολών ή μέσω υπηρεσίας. Στα Windows 10 και νεότερα, ορισμένες καταχωρίσεις δεν σημαίνουν απαραίτητα ότι η διεργασία εκτελέστηκε πλήρως.
- `SYSTEM\CurrentControlSet\Services\bam\State\UserSettings\{SID}` και `SYSTEM\CurrentControlSet\Services\dam\State\UserSettings\{SID}`: ίχνη εκτέλεσης σε σύγχρονα Windows 10/11, με απόδοση σε SID και ώρα τελευταίας εκτέλεσης. Είναι ιδιαίτερα χρήσιμα για τοπικά εκτελεσμένα δυαδικά αρχεία, αλλά οι παλαιότερες καταχωρίσεις μπορεί να διαγραφούν γρήγορα και τα στοιχεία για εκτελέσεις από κοινόχρηστους φακέλους δικτύου ή αφαιρούμενα μέσα είναι λιγότερο αξιόπιστα.
- Για ευρύτερα τεκμήρια εκτέλεσης, όπως Prefetch, Amcache, ShimCache και SRUM, ανατρέξτε στην κύρια [επισκόπηση ψηφιακής εγκληματολογίας των Windows](./#programs-executed).

### <span class="translation-source-anchor" id="shellbags"></span>Αποτυπώματα φακέλων Shellbags

- Τα Shellbags αποθηκεύονται τόσο στα `NTUSER.DAT\Software\Microsoft\Windows\Shell\BagMRU` / `Bags` όσο και στα `UsrClass.dat\Local Settings\Software\Microsoft\Windows\Shell\BagMRU` / `Bags`.<sup>[[1]](#references)</sup>
- Οι καταχωρίσεις του `NTUSER.DAT` είναι ιδιαίτερα χρήσιμες για περιήγηση σε UNC/δίκτυο, ενώ το `UsrClass.dat` είναι το σημείο όπου τα Windows Vista και νεότερα αποθηκεύουν συνήθως τα shellbags τοπικών φακέλων και φακέλων σε αφαιρούμενα μέσα.
- Μπορούν να αποκαλύψουν την ύπαρξη φακέλων, την περιήγηση σε αυτούς και τις προτιμήσεις προβολής φακέλων, ακόμη κι αν ο φάκελος έχει διαγραφεί. Η πρόσβαση σε αρχεία αρχειοθέτησης μέσω της Εξερεύνησης μπορεί επίσης να αφήσει ίχνη shellbag.<sup>[[1]](#references)</sup>
- Δεν αποδεικνύει κάθε shellbag επιτυχή πρόσβαση σε φάκελο, οπότε διασταυρώστε τα ευρήματα με LNK, Jump Lists, χρονικές σημάνσεις ή αντιστοιχίσεις τόμων.
- Χρησιμοποιήστε το **[Shellbag Explorer](https://ericzimmerman.github.io/#!index.md)** ή το **SBECmd** για να τα αναλύσετε.

### <span class="translation-source-anchor" id="usb-information"></span>Πληροφορίες USB

- `HKLM\SYSTEM\CurrentControlSet\Enum\USBSTOR`: κύρια καταγραφή συσκευών μαζικής αποθήκευσης USB (κατασκευαστής, προϊόν, αναθεώρηση, σειριακός αριθμός/στιγμιότυπο συσκευής).
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB`: ευρύτερη καταγραφή συσκευών USB, συμπεριλαμβανομένων συσκευών που δεν είναι αποθηκευτικά μέσα.
- `HKLM\SYSTEM\CurrentControlSet\Enum\USB\VID_*\PID_*\...\Properties\{83da6326-97a6-4088-9453-a1923f573b29}`: σε πρόσφατες εκδόσεις των Windows 10/11, αυτό είναι σημαντικό σημείο για χρονικές σημάνσεις κύκλου ζωής ανά συσκευή, όπως εγκατάσταση, πρώτη εγκατάσταση, τελευταία σύνδεση και τελευταία αποσύνδεση.<sup>[[2]](#references)</sup>
- `HKLM\SYSTEM\MountedDevices`: αντιστοιχίζει τόμους και αναγνωριστικά συσκευών σε γράμματα μονάδων δίσκου / GUID τόμων. Ενδέχεται να διατηρηθεί μόνο η τελευταία αντιστοίχιση για κάθε γράμμα μονάδας δίσκου.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EMDMgmt`: χρήσιμο σημείο αναφοράς για σειριακούς αριθμούς τόμων και μεταδεδομένα προηγούμενων μέσων.
- `NTUSER.DAT\Software\Microsoft\Windows\CurrentVersion\Explorer\MountPoints2`: ιστορικό αλληλεπίδρασης με γράμματα μονάδων δίσκου και κοινόχρηστους πόρους ανά χρήστη.<sup>[[2]](#references)</sup>
- Τα σύγχρονα τηλέφωνα και tablet που συνδέονται μέσω MTP/PTP ενδέχεται να **μην** εμφανίζονται στο `USBSTOR`. Ελέγξτε επίσης τα `HKLM\SYSTEM\CurrentControlSet\Enum\SWD\WPDBUSENUM` και `HKLM\SOFTWARE\Microsoft\Windows Portable Devices\Devices`.<sup>[[2]](#references)</sup>
- Για να συσχετίσετε μια συσκευή με έναν χρήστη, ξεκινήστε από αναγνωριστικά συσκευών ή τόμων και εξετάστε τεχνουργήματα ανά χρήστη, όπως shellbags, LNK, λίστες Jump, `RecentDocs` και `MountPoints2`.<sup>[[2]](#references)</sup>

Για συσχέτιση με αρχεία καταγραφής ειδικά για τον πάροχο, ανατρέξτε στα [συμβάντα παρακολούθησης συσκευών USB](windows-event-logs.md#eventids-for-usb-device-tracking).



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Συνοπτικός οδηγός ψηφιακής εγκληματολογίας του μητρώου των Windows 2026 - Cyber Triage](https://www.cybertriage.com/blog/windows-registry-forensics-cheat-sheet-2026/)
- [2] [Ψηφιακή εγκληματολογία συσκευών USB στα Windows 10 και 11 - ElcomSoft](https://blog.elcomsoft.com/2026/02/usb-device-forensics-on-windows-10-and-11/)
{{#include ../../../banners/hacktricks-training.md}}
