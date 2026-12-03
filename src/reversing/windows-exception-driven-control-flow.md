# <span class="translation-source-anchor" id="windows-exception-driven-control-flow-and-anti-debugging"></span>Ροή ελέγχου μέσω εξαιρέσεων στα Windows και αντι-debugging

{{#include ../banners/hacktricks-training.md}}

Ένα προστατευμένο πρόγραμμα Windows μπορεί να χρησιμοποιήσει μια σκόπιμη εξαίρεση ως διακλάδωση: η εντολή που προκαλεί το σφάλμα είναι μόνο η είσοδος σε έναν χειριστή, ο οποίος επιλέγει την επόμενη διεύθυνση κώδικα χρήστη. Έτσι αποκρύπτονται ακμές από τη γραμμική αποσυναρμολόγηση και το επόμενο βήμα μεταφέρεται στη διαχείριση εξαιρέσεων.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="dispatch-matters"></span>Η αποστολή εξαιρέσεων έχει σημασία

Ένας debugger συνδεδεμένος στη διεργασία λαμβάνει την εξαίρεση **πρώτης ευκαιρίας** πριν από τους χειριστές της εφαρμογής. Αν προωθήσει το συμβάν ως μη διαχειρισμένο, τα Windows αναζητούν τους χειριστές της διεργασίας· μια εξαίρεση χωρίς χειριστή επιστρέφει στον debugger ως εξαίρεση **τελευταίας ευκαιρίας**. Επομένως, ένας debugger που καταναλώνει ένα συμβάν breakpoint ή single-step μπορεί να αλλάξει το αν θα εκτελεστεί ο χειριστής του προγράμματος.<sup>[[2]](#references)</sup>

Η `AddVectoredExceptionHandler(1, handler)` καταχωρίζει έναν VEH σε επίπεδο διεργασίας στην αρχή της λίστας vectored handlers. Εκτελείται πριν από το SEH που βασίζεται σε πλαίσια, αλλά μια μεταγενέστερη καταχώριση με πρώτη προτεραιότητα μπορεί να τοποθετήσει έναν άλλο χειριστή πριν από αυτόν. Η επιστροφή `EXCEPTION_CONTINUE_SEARCH` αφήνει την εξαίρεση στους άλλους χειριστές· η `EXCEPTION_CONTINUE_EXECUTION` συνεχίζει από το αποθηκευμένο `CONTEXT`, συμπεριλαμβανομένων τυχόν αλλαγών στους καταχωρητές που έκανε ο χειριστής.<sup>[[3]](#references)[[4]](#references)[[7]](#references)</sup>

Το κλασικό SEH στο x86 χρησιμοποιεί καταχωρίσεις συνδεδεμένες στη στοίβα, τις οποίες μπορεί να επιθεωρήσει η εντολή `!exchain`. Το εγγενές x64 χρησιμοποιεί καταχωρίσεις `RUNTIME_FUNCTION` στο `.pdata`, με δεδομένα unwind στο `.xdata`, και όχι εκείνη την αλυσίδα x86. Μην εφαρμόζετε τη [ροή εργασίας παράκαμψης SEH στο x86](../binary-exploitation/stack-overflow/windows-seh-overflow.md) σε εγγενή διεργασία x64.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="turn-a-fault-into-a-control-flow-edge"></span>Μετατρέψτε ένα σφάλμα σε ακμή ροής ελέγχου

Για παράδειγμα, ένας μηδενικός διαιρέτης μπορεί σκόπιμα να προκαλέσει την `EXCEPTION_INT_DIVIDE_BY_ZERO` αντί να αποτελεί σφάλμα. Ο χειριστής πρέπει να αναγνωρίσει την εξαίρεση και τη διεύθυνση σφάλματος και, στη συνέχεια, να ορίσει το `ContextRecord->Rip` (ή το `Eip` στο x86) σε μια έγκυρη συνέχεια πριν επιστρέψει `EXCEPTION_CONTINUE_EXECUTION`.<sup>[[5]](#references)[[7]](#references)[[10]](#references)</sup>

```asm
xor ecx, ecx
div ecx                 ; deliberate fault, not a normal fall-through
```

Ο πυρήνας του χειριστή παρακάτω προϋποθέτει ότι οι διευθύνσεις `fault_site` και `continuation` είναι γνωστές και ανήκουν στο ίδιο πλαίσιο ροής ελέγχου. Μια πραγματική υλοποίηση πρέπει να διατηρεί την αναμενόμενη στοίβα και τους καταχωρητές και δεν πρέπει να συνεχίζει από την ίδια εντολή που προκάλεσε το σφάλμα, διαφορετικά θα προκληθεί ξανά σφάλμα.<sup>[[7]](#references)</sup>

```c
if (e->ExceptionRecord->ExceptionCode == EXCEPTION_INT_DIVIDE_BY_ZERO &&
    e->ExceptionRecord->ExceptionAddress == fault_site) {
#ifdef _M_X64
    e->ContextRecord->Rip = (DWORD64)continuation;
#else
    e->ContextRecord->Eip = (DWORD)continuation;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
return EXCEPTION_CONTINUE_SEARCH;
```

Ο ίδιος μηχανισμός μπορεί να καταναλώσει ένα σκόπιμο `INT3`/`__debugbreak()` (`EXCEPTION_BREAKPOINT`) και να ανακατευθύνει την εκτέλεση. **Μην** αυξάνετε τυφλά το `Rip` για να «παραλείψετε το breakpoint»: η αποθηκευμένη διεύθυνση και η απαιτούμενη προσαρμογή εξαρτώνται από την παγίδα, την κωδικοποίηση της εντολής και τη συμπεριφορά του debugger. Συγκρίνετε το `ExceptionRecord->ExceptionAddress` με τον αποθηκευμένο δείκτη εντολής και αποσυναρμολογήστε τα byte πριν επιλέξετε τη συνέχεια.<sup>[[8]](#references)</sup> Ο φορτωτής [Vectored Overloading](../binary-exploitation/windows-vectored-overloading.md) είναι ένα ξεχωριστό παράδειγμα hardware breakpoint που αλλάζει την κατάσταση επιστροφής μιας κλήσης συστήματος του φορτωτή.

## <span class="translation-source-anchor" id="fault-driven-page-materialization"></span>Υλοποίηση σελίδων κατά απαίτηση μέσω σφαλμάτων

Ένας VEH μπορεί να μετατρέψει ένα σφάλμα σελίδας σε **τεμπέλη φορτωτή**, όχι μόνο σε άλμα. Δεσμεύστε μια ιδιωτική περιοχή εικόνας αφήνοντας σελίδες μη δεσμευμένες ή χρησιμοποιήστε σελίδες χαρτογράφησης με προστασία guard, όπου υποστηρίζεται. Πριν από την εκτέλεση της εικόνας, καταχωρίστε τα σημεία επανατοποθέτησης και τις απολήξεις IAT ανά σελίδα προορισμού. Σε σφάλμα εντός αυτού του εύρους, ο χειριστής δεσμεύει ή καθιστά εγγράψιμη τη σελίδα στην οποία έγινε πρόσβαση, αντιγράφει τα byte της ενότητας, εφαρμόζει τις μετατοπίσεις και τις εισαγωγές της σελίδας, ορίζει την τελική προστασία της και επιστρέφει `EXCEPTION_CONTINUE_EXECUTION`. Η αρχική εντολή επαναλαμβάνεται· **μην** προωθήσετε το `Rip`, όπως θα κάνατε σε χειριστή που παρακάμπτει το σφάλμα. Οι σελίδες στις οποίες δεν έγινε ποτέ πρόσβαση δεν χρειάζεται να περιέχουν το ωφέλιμο φορτίο στη μνήμη.<sup>[[11]](#references)</sup>

Σε παραβίαση πρόσβασης, το `ExceptionRecord->ExceptionAddress` προσδιορίζει την **εντολή** που προκάλεσε το σφάλμα, ενώ το `ExceptionInformation[1]` προσδιορίζει τη διεύθυνση στην οποία έγινε πρόσβαση.<sup>[[10]](#references)</sup> Ελέγξτε τον κωδικό εξαίρεσης, τον αριθμό παραμέτρων και το εύρος της διεύθυνσης στην οποία έγινε πρόσβαση πριν από την υλοποίηση μιας σελίδας· διαφορετικά, ένα άσχετο σφάλμα μπορεί να εκληφθεί ως αίτημα του φορτωτή.<sup>[[10]](#references)[[11]](#references)</sup> Το `PAGE_GUARD` προκαλεί `STATUS_GUARD_PAGE_VIOLATION` (`0x80000001`) κατά την πρώτη πρόσβαση, και τα Windows εκκαθαρίζουν αυτόματα το bit προστασίας, οπότε η επαναφορά της προστασίας είναι ξεχωριστό βήμα και όχι συνεχής παρακολούθηση.<sup>[[12]](#references)</sup> Διατηρήστε το VEH και όλα τα μεταδεδομένα που χρειάζεται προσβάσιμα κατά τη διαχείριση της εξαίρεσης.<sup>[[11]](#references)</sup> Σε x64, τα δεδομένα αναδίπλωσης στοίβας ενδέχεται να πρέπει να είναι διαθέσιμα πριν από το πρώτο σφάλμα· ο αναφερόμενος φορτωτής υλοποιεί εκ των προτέρων τις σελίδες πριν καλέσει το `DllMain`, ώστε να αποφύγει συνθήκες ανταγωνισμού κατά την αρχικοποίηση.<sup>[[11]](#references)</sup> Εκκαθαρίστε την κρυφή μνήμη εντολών μετά την εγγραφή κώδικα και πριν από την εκτέλεσή του.<sup>[[13]](#references)</sup>

Για να ανακτήσετε αυτήν τη ροή κατά την αντίστροφη μηχανική, διακόψτε την εκτέλεση σε εξαιρέσεις guard page και παραβιάσεις πρόσβασης πρώτης ευκαιρίας, εξετάστε την εγγραφή εξαίρεσης, και, στη συνέχεια, παραδώστε το συμβάν στον χειριστή της εφαρμογής με `gn`.<sup>[[14]](#references)[[16]](#references)[[17]](#references)</sup> Χρησιμοποιήστε την εντολή `!vprot` στη διεύθυνση πρόσβασης για να εξετάσετε την τρέχουσα προστασία της σελίδας.<sup>[[15]](#references)</sup>

```text
sxe 80000001
sxe av
.exr -1
!vprot <fault-address>
gn
```

Αφού ο χειριστής υλοποιήσει τη σελίδα, αποτυπώστε τα byte της και συγκρίνετέ τα με την εικόνα του αρχείου.<sup>[[11]](#references)</sup> Μια εντολή `!vprot` μετά το σφάλμα δεν μπορεί να αποδείξει ότι η σελίδα είχε προστασία guard προηγουμένως, επειδή η κατάσταση guard είναι μιας χρήσης.<sup>[[11]](#references)[[12]](#references)</sup> Περιορίστε τα φίλτρα εξαιρέσεων ή τα σημεία διακοπής του χειριστή μόλις προσδιοριστεί το σχετικό εύρος της εικόνας, ώστε να αποφύγετε άσχετα σφάλματα.<sup>[[16]](#references)</sup> Δείτε την ενότητα [Αυτοματοποίηση εξαιρέσεων στο WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception) για τη ρύθμιση των φίλτρων.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="trap-flag-as-a-debugger-dependent-gate"></span>Το Trap Flag ως πύλη εξαρτώμενη από το πρόγραμμα εντοπισμού σφαλμάτων

Το bit `0x100` στα `EFLAGS`/`RFLAGS` είναι το Trap Flag (TF). Η ρύθμισή του προκαλεί την εμφάνιση της εξαίρεσης `STATUS_SINGLE_STEP` (`0x80000004`) στο όριο της επόμενης εντολής. Ένας κλάδος VEH ή SEH μπορεί να διακρίνει ένα συμβάν μονού βήματος που παραδίδεται στην εφαρμογή από ένα συμβάν που καταναλώνεται από πρόγραμμα εντοπισμού σφαλμάτων, αλλά αυτό αποτελεί **ευρετική που ελέγχεται από την πολιτική εξαιρέσεων του προγράμματος εντοπισμού σφαλμάτων**, όχι αξιόπιστη απόδειξη ότι υπάρχει πρόγραμμα εντοπισμού σφαλμάτων.<sup>[[2]](#references)[[8]](#references)[[9]](#references)</sup>

```asm
pushfq
or qword ptr [rsp], 100h
popfq
```

Αν ο χειριστής θέλει μόνο ένα βήμα, εκκαθαρίστε το `0x100` στο `EFlags` του πλαισίου περιβάλλοντος που θα συνεχιστεί, πριν συνεχίσετε. Διακρίνετε επίσης τα βήματα που προκαλούνται από το TF από τα συμβάντα σημείων διακοπής υλικού, ελέγχοντας τη διεύθυνση που τα προκάλεσε και την κατάσταση εντοπισμού σφαλμάτων· και τα δύο μπορούν να εμφανιστούν ως `EXCEPTION_SINGLE_STEP`.<sup>[[8]](#references)[[9]](#references)</sup> Για τις ρυθμίσεις πρώτης και δεύτερης ευκαιρίας των εντολών `sxe` του WinDbg, `sxd` και `sxi`, δείτε την ενότητα [Αυτοματοποίηση εξαιρέσεων στο WinDbg](reversing-tools-basic-methods/windbg-automation.md#start-at-a-useful-exception).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Check Point Research - Αντι-εντοπισμός σφαλμάτων: Εξαιρέσεις](https://anti-debug.checkpoint.com/techniques/exceptions.html)
- [2] [Microsoft Learn - Διαχείριση εξαιρέσεων από το πρόγραμμα εντοπισμού σφαλμάτων](https://learn.microsoft.com/en-us/windows/win32/debug/debugger-exception-handling)
- [3] [Εκμάθηση Microsoft - AddVectoredExceptionHandler](https://learn.microsoft.com/en-us/windows/win32/api/errhandlingapi/nf-errhandlingapi-addvectoredexceptionhandler)
- [4] [Microsoft Learn - Διανυσματικός χειρισμός εξαιρέσεων](https://learn.microsoft.com/en-us/windows/win32/debug/vectored-exception-handling)
- [5] [Microsoft Learn - Χειρισμός εξαιρέσεων x64](https://learn.microsoft.com/en-us/cpp/build/exception-handling-x64?view=msvc-170)
- [6] [Εκμάθηση Microsoft - !exchain](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exchain)
- [7] [Microsoft Learn - Χρήση διανυσματικού χειριστή εξαιρέσεων](https://learn.microsoft.com/en-us/windows/win32/debug/using-a-vectored-exception-handler)
- [8] [Check Point Research - Αντι-εντοπισμός σφαλμάτων: εντολές Assembly](https://anti-debug.checkpoint.com/techniques/assembly.html)
- [9] [Microsoft Learn - Αρχιτεκτονική x86](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/x86-architecture)
- [10] [Microsoft Learn - εγγραφή εξαίρεσης](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ns-winnt-exception_record)
- [11] [Eidolon - Φόρτωση εικόνων με βάση σφάλματα](https://github.com/rafaelwdornelas/Eidolon)
- [12] [Microsoft Learn - Δημιουργία σελίδων προστασίας](https://learn.microsoft.com/en-us/windows/win32/memory/creating-guard-pages)
- [13] [Εκμάθηση Microsoft - VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [14] [Microsoft Learn - .exr (Εμφάνιση εγγραφής εξαίρεσης)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-exr--display-exception-record-)
- [15] [Εκμάθηση Microsoft - !vprot](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/-vprot)
- [16] [Microsoft Learn - φίλτρα εξαιρέσεων sx](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/sx--sxd--sxe--sxi--sxn--sxr--sx---set-exceptions-)
- [17] [Microsoft Learn - gn (Συνέχιση όταν η εξαίρεση δεν έχει αντιμετωπιστεί)](https://learn.microsoft.com/en-us/windows-hardware/drivers/debuggercmds/gn--gn--go-with-exception-not-handled-)
{{#include ../banners/hacktricks-training.md}}
