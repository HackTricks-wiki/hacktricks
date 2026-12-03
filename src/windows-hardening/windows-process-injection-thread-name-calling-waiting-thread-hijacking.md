# <span class="translation-source-anchor" id="windows-process-injection-via-thread-names-and-waiting-threads"></span>Εγχύσεις διεργασιών των Windows μέσω ονομάτων νημάτων και νημάτων σε αναμονή

{{#include ../banners/hacktricks-training.md}}

Το Thread Name-Calling (TNC) μεταφέρει byte σε μια διεργασία που εκτελείται, χωρίς `WriteProcessMemory`· Το Waiting Thread Hijacking (WTH) τα εκτελεί σε ένα υπάρχον νήμα χωρίς `SetThreadContext` ή δημιουργία απομακρυσμένου νήματος.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Πρόκειται για **πρωτογενείς μηχανισμούς έγχυσης διεργασιών, όχι για ευπάθειες κλιμάκωσης προνομίων**: ο injector εξακολουθεί να χρειάζεται πρόσβαση στη διεργασία-στόχο και στο νήμα. Τα API περιγραφής νημάτων απαιτούν Windows 10 έκδοση 1607 ή νεότερη.<sup>[[1]](#references)[[3]](#references)</sup> Δείτε την ενότητα [Παράκαμψη antivirus (AV)](av-bypass.md) για άλλες προσεγγίσεις έγχυσης και αποφυγής εντοπισμού.

## <span class="translation-source-anchor" id="thread-name-calling-target-side-payload-copying"></span>Thread Name-Calling: αντιγραφή ωφέλιμου φορτίου στην πλευρά του στόχου

Το `NtSetInformationThread(ThreadNameInformation)` αντιγράφει μια παρεχόμενη `UNICODE_STRING` στον χώρο αποθήκευσης του ονόματος του νήματος. Η κλήση του `GetThreadDescription` **μέσα στη διεργασία-στόχο** δημιουργεί κατόπιν ένα αντίγραφο αυτού του ονόματος στον σωρό της λειτουργίας χρήστη. Έτσι, η μεταφορά του ωφέλιμου φορτίου διαχωρίζεται από την τελική αντιγραφή στη μνήμη: ο injector μπορεί να διαβάσει τον επιστρεφόμενο **δείκτη** του σωρού, ενώ ένα APC που εκτελεί το `RtlMoveMemory` μέσα στη διεργασία-στόχο αντιγράφει τα byte στον προορισμό τους.<sup>[[1]](#references)</sup> Η αρχική τεχνική υποστηρίζει επίσης ειδικά APC χρήστη· η υλοποίηση WhisperHijack χρησιμοποιεί αντί γι’ αυτά το συνηθισμένο `NtQueueApcThread` σε ένα νήμα που βρίσκεται σε αναμονή.<sup>[[1]](#references)[[3]](#references)</sup>

Για κάθε τμήμα έως και `0xFFFE` byte, το PoC ακολουθεί αυτή τη σειρά. Ένα διπλότυπο συμβάν αυτόματης επαναφοράς σηματοδοτεί την ολοκλήρωση μόνο αφού η διεργασία-στόχος συμπληρώσει τη θέση προσωρινής αποθήκευσης· ο injector περιμένει αυτό το σήμα προτού διαβάσει τον δείκτη. Το συμβάν επιβεβαιώνει την ολοκλήρωση του APC που χειρίζεται τον δείκτη σωρού, όχι του επόμενου APC αντιγραφής. Το PoC ειδοποιεί το ίδιο νήμα μετά την τοποθέτηση του APC αντιγραφής στην ουρά και βασίζεται στη σειρά των APC αντί για δεύτερο σήμα ολοκλήρωσης.<sup>[[3]](#references)[[4]](#references)</sup>

```text
NtSetInformationThread(ThreadNameInformation, chunk)
APC: RtlFillMemory(scratch, sizeof(void *), 0)
APC: GetThreadDescription(NtCurrentThread(), scratch)
APC: NtSetEvent(duplicated_event)
NtWaitForSingleObject(local_event); NtReadVirtualMemory(scratch, &heap_ptr, 8)
APC: RtlMoveMemory(destination + offset, heap_ptr, chunk_length)
NtAlertThread(thread)
```

Η διεύθυνση προσωρινής αποθήκευσης πρέπει να είναι εγγράψιμη στη διεργασία-στόχο και γνωστή στον injector, χωρίς να έχει προηγηθεί εγγραφή σε αυτήν. Το αρχικό PoC χρησιμοποιεί το `PEB.SpareUlongs`.<sup>[[1]](#references)</sup> Το WhisperHijack προσφέρει επίσης τα `PEB.PostProcessInitRoutine` και, από προεπιλογή, το `TEB.TlsSlots[63]` (το οποίο εντοπίζεται με το `NtQueryInformationThread(ThreadBasicInformation)`). Δεν είναι **εγγυημένο ότι η υποδοχή TLS δεν χρησιμοποιείται** σε κάθε διεργασία-στόχο· η αντικατάσταση μιας ενεργής υποδοχής μπορεί να προκαλέσει δυσλειτουργία στο συγκεκριμένο νήμα. Ενεργοποιήστε ακριβώς μία επιλογή στο `Main.c`. Οι έλεγχοι κατά τη μεταγλώττιση απορρίπτουν παραλειπόμενες ή αντικρουόμενες επιλογές PEB/TEB.<sup>[[4]](#references)</sup>

Μια κανονική κλήση `RtlInitUnicodeString` θα σταματούσε σε ένα ενσωματωμένο ευρύ null. Για τη μεταφορά δυαδικών δεδομένων, αρχικοποιήστε το μήκος του `UNICODE_STRING` χρησιμοποιώντας ένα μη μηδενικό συμπληρωματικό buffer ίδιου μεγέθους, αντικαταστήστε τα byte του `Buffer` με το πραγματικό τμήμα και, στη συνέχεια, περάστε το στο `NtSetInformationThread`. Αυτή η μεταφορά βάσει μήκους διαφέρει από την απευθείας μεταβίβαση του shellcode στο `SetThreadDescription` ως συμβολοσειράς που τερματίζεται με null.<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="waiting-thread-hijacking-return-from-a-queue-wait"></span>Waiting Thread Hijacking: επιστροφή από αναμονή ουράς

Απαριθμήστε τα νήματα με το `NtQuerySystemInformation(SystemProcessInformation)` και αναζητήστε `ThreadState == Waiting` με `WaitReason == WrQueue`. Ένα νήμα που έχει μπλοκάρει σε ένα περιτύλιγμα κλήσης συστήματος, όπως το `NtWaitForWorkViaWorkerFactory`, έχει αποθηκευμένη τη διεύθυνση επιστροφής του καλούντος στη θέση `[Rsp]`. Η αντικατάσταση αυτής της θέσης στη στοίβα ανακατευθύνει το `ret` του περιτυλίγματος σε ένα stub, χωρίς να αλλάξει το `Rip` μέσω του `SetThreadContext`. Το stub πρέπει να αποθηκεύσει τις σημαίες και τους καταχωρητές, να **καλέσει** ένα payload που επιστρέφει, να επαναφέρει την κατάσταση και έπειτα να μεταβεί μέσω της αρχικής αποθηκευμένης διεύθυνσης επιστροφής.<sup>[[2]](#references)[[3]](#references)</sup>

Στο x64 PoC, το stub έχει μια θέση 8 byte για την αποθηκευμένη διεύθυνση επιστροφής στη `+0x00`, εντολές στη `+0x08` και το payload στη `+0x45`. Η θέση στη στοίβα λαμβάνει την τιμή `allocation_base + 0x08`, όχι τη διεύθυνση της θέσης δεδομένων. Το `WrQueue` από μόνο του **δεν αποτελεί απόδειξη** αναμονής worker factory: η αρχική έρευνα προσδιορίζει επίσης τα `NtRemoveIoCompletion`/`GetQueuedCompletionStatus` ως διαδρομή αναμονής σε ουρά. Ελέγξτε την πραγματική στοίβα αναμονής/κλήσεων και ότι το `[Rsp]` είναι η προβλεπόμενη θέση επιστροφής πριν βασιστείτε σε αυτήν τη διάταξη.<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="combining-tnc-and-wth-without-cross-process-writes"></span>Συνδυασμός TNC και WTH χωρίς εγγραφές μεταξύ διεργασιών

Το WhisperHijack παρουσιάζει τη συνδυασμένη ροή εργασίας σε μια υπάρχουσα εγγενή διεργασία x64. Το Writer επιλέγει μια υποψήφια διεργασία/νήμα, ενώ μια θυγατρική διεργασία Flipper κληρονομεί τις λαβές που χρειάζονται για την τελική παράδοση. Η λαβή διεργασίας ζητά `PROCESS_VM_OPERATION | PROCESS_VM_READ | PROCESS_QUERY_INFORMATION | PROCESS_DUP_HANDLE`, **όχι** `PROCESS_VM_WRITE`· ωστόσο, το τρέχον PoC ανοίγει το νήμα με `THREAD_ALL_ACCESS`. Εξακολουθούν να ισχύουν οι έλεγχοι πρόσβασης και τα μέτρα μετριασμού της διεργασίας.<sup>[[3]](#references)[[4]](#references)</sup>

Το συνδυασμένο PoC χρησιμοποιεί την εξής ακολουθία· τα APC αντιγραφής μνήμης εκτελούνται στη διεργασία-στόχο και όχι μέσω λαβής με δικαιώματα απομακρυσμένης εγγραφής.<sup>[[4]](#references)</sup>

1. Δεσμεύστε ελεύθερα μπλοκ ευθυγραμμισμένα στα 64 KB στη διεργασία-στόχο και, στη συνέχεια, δεσμεύστε τις σελίδες των 4 KB ως `PAGE_READWRITE`. Το PoC ελέγχει σταθερές υποψήφιες διευθύνσεις με το `NtQueryVirtualMemory`· αυτές οι διευθύνσεις αποτελούν επιλογές υλοποίησης και όχι απαίτηση του TNC ή του WTH.
2. Συναρμολογήστε `[0x45-byte WTH stub][returning x64 payload][8-byte stub-entry pointer]`, όπου ο τελικός δείκτης είναι `allocation_base + 0x08`. Παραδώστε αυτό το buffer με τον βρόχο τμημάτων TNC.
3. Στο Flipper, λάβετε την τιμή `Rsp` του νήματος που βρίσκεται σε αναμονή με το `NtGetContextThread(CONTEXT_CONTROL)`. Θέστε σε ουρά ένα APC `RtlMoveMemory` εντός της διεργασίας-στόχου, ώστε να αντιγράψει την αρχική τιμή των 8 byte στη θέση `[Rsp]` στη θέση δεδομένων του stub.
4. Αλλάξτε την περιοχή που έχει προετοιμαστεί σε εκτελέσιμη με το `NtProtectVirtualMemory`. Αυτό το PoC επιλέγει το `PAGE_EXECUTE_READWRITE`, επειδή το πολυμορφικό payload του αποκωδικοποιείται μόνο του· το WTH αυτό καθαυτό δεν απαιτεί payload που τροποποιεί τον εαυτό του.
5. Θέστε σε ουρά ένα ακόμη APC `RtlMoveMemory` εντός της διεργασίας-στόχου, ώστε να αντιγράψει τον **δείκτη τέλους που έχει προετοιμαστεί εκ των προτέρων** στη θέση `[Rsp]` και, στη συνέχεια, καλέστε το `NtAlertThread`. Η σειρά FIFO των APC αποθηκεύει την αρχική διεύθυνση επιστροφής πριν την αντικαταστήσει· η επιστροφή του περιτυλίγματος εισέρχεται στο stub και, αφού επιστρέψει το payload, συνεχίζει την εκτέλεση του αρχικού καλούντος.

Η απουσία του `NtWriteVirtualMemory` **δεν** σημαίνει ότι δεν γίνονται εγγραφές στη διεργασία-στόχο: Τα `GetThreadDescription` και `RtlMoveMemory` τις εκτελούν μέσα στη διεργασία-στόχο.<sup>[[1]](#references)[[3]](#references)</sup> Η παράδοση συνηθισμένων APC χρήστη εξαρτάται επίσης από το αν το επιλεγμένο νήμα εξυπηρετεί την ουρά APC του· ένα στιγμιότυπο `WrQueue` και μια ειδοποίηση δεν εγγυώνται γενικά την άμεση εκτέλεση.<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup> Το παράδειγμα αποφεύγει τη δημιουργία απομακρυσμένου νήματος, την αναστολή και την άμεση αντικατάσταση περιβάλλοντος, αλλά παραμένει ανιχνεύσιμο μέσω των APC του και της αλλαγής προστασίας.<sup>[[3]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Check Point Research – Κλήση με όνομα νήματος](https://research.checkpoint.com/2024/thread-name-calling-using-thread-name-for-offense/)
- [2] [Check Point Research – Παραβίαση νήματος σε αναμονή](https://research.checkpoint.com/2025/waiting-thread-hijacking/)
- [3] [Maldev Academy – WhisperHijack PoC και README](https://github.com/Maldev-Academy/WhisperHijack)
- [4] [Maldev Academy – υλοποίηση του WhisperHijack Main.c](https://raw.githubusercontent.com/Maldev-Academy/WhisperHijack/main/WhisperHijack/Main.c)
