# <span class="translation-source-anchor" id="access-tokens"></span>Διακριτικά πρόσβασης

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="access-tokens-1"></span>Διακριτικά πρόσβασης

Κάθε διεργασία έχει ένα **κύριο διακριτικό πρόσβασης** που καθορίζει το πλαίσιο ασφαλείας της. Ένα νήμα χρησιμοποιεί κανονικά αυτό το διακριτικό, αλλά μπορεί προσωρινά να έχει και ένα **διακριτικό πλαστοπροσωπίας** . Τα διακριτικά περιέχουν το SID του χρήστη, τα SID ομάδων, δικαιώματα, πληροφορίες ακεραιότητας και ένα SID σύνδεσης για την περίοδο σύνδεσης. Οι διεργασίες συνήθως κληρονομούν μια αναφορά στο κύριο διακριτικό της γονικής διεργασίας· δεν λαμβάνουν ανεξάρτητο αντίγραφο του περιεχομένου του.<sup>[[4]](#references)</sup>

Μπορείτε να δείτε αυτές τις πληροφορίες εκτελώντας την εντολή `whoami /all`

```
whoami /all

USER INFORMATION
----------------

User Name             SID
===================== ============================================
desktop-rgfrdxl\cpolo S-1-5-21-3359511372-53430657-2078432294-1001


GROUP INFORMATION
-----------------

Group Name                                                    Type             SID                                                                                                           Attributes
============================================================= ================ ============================================================================================================= ==================================================
Mandatory Label\Medium Mandatory Level                        Label            S-1-16-8192
Everyone                                                      Well-known group S-1-1-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account and member of Administrators group Well-known group S-1-5-114                                                                                                     Group used for deny only
BUILTIN\Administrators                                        Alias            S-1-5-32-544                                                                                                  Group used for deny only
BUILTIN\Users                                                 Alias            S-1-5-32-545                                                                                                  Mandatory group, Enabled by default, Enabled group
BUILTIN\Performance Log Users                                 Alias            S-1-5-32-559                                                                                                  Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\INTERACTIVE                                      Well-known group S-1-5-4                                                                                                       Mandatory group, Enabled by default, Enabled group
CONSOLE LOGON                                                 Well-known group S-1-2-1                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Authenticated Users                              Well-known group S-1-5-11                                                                                                      Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\This Organization                                Well-known group S-1-5-15                                                                                                      Mandatory group, Enabled by default, Enabled group
MicrosoftAccount\cpolop@outlook.com                           User             S-1-11-96-3623454863-58364-18864-2661722203-1597581903-3158937479-2778085403-3651782251-2842230462-2314292098 Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Local account                                    Well-known group S-1-5-113                                                                                                     Mandatory group, Enabled by default, Enabled group
LOCAL                                                         Well-known group S-1-2-0                                                                                                       Mandatory group, Enabled by default, Enabled group
NT AUTHORITY\Cloud Account Authentication                     Well-known group S-1-5-64-36                                                                                                   Mandatory group, Enabled by default, Enabled group


PRIVILEGES INFORMATION
----------------------

Privilege Name                Description                          State
============================= ==================================== ========
SeShutdownPrivilege           Shut down the system                 Disabled
SeChangeNotifyPrivilege       Bypass traverse checking             Enabled
SeUndockPrivilege             Remove computer from docking station Disabled
SeIncreaseWorkingSetPrivilege Increase a process working set       Disabled
SeTimeZonePrivilege           Change the time zone                 Disabled
```

ή χρησιμοποιώντας το _Process Explorer_ της Sysinternals (επιλέξτε τη διεργασία και ανοίξτε την καρτέλα "Security"):

![Διακριτικά πρόσβασης - Διακριτικά πρόσβασης: ή χρησιμοποιώντας το Process Explorer της Sysinternals (επιλέξτε τη διεργασία και ανοίξτε την καρτέλα "Security")](<../../images/image (772).png>)

### <span class="translation-source-anchor" id="local-administrator"></span>Τοπικός διαχειριστής

Όταν εφαρμόζεται η **Λειτουργία έγκρισης διαχειριστή UAC** σε έναν διαχειριστή, η διαδραστική σύνδεση δημιουργεί ένα πλήρες διακριτικό διαχειριστή και ένα φιλτραρισμένο διακριτικό. Η Εξερεύνηση αρχείων και οι συνήθεις θυγατρικές διεργασίες χρησιμοποιούν από προεπιλογή το φιλτραρισμένο διακριτικό. Ένα αίτημα ανύψωσης, όπως η επιλογή **Εκτέλεση ως διαχειριστής** , ζητά από το UAC να ξεκινήσει το πρόγραμμα με το πλήρες διακριτικό. Η ακριβής συμπεριφορά διαφέρει για τον ενσωματωμένο λογαριασμό Administrator και όταν είναι απενεργοποιημένη η Λειτουργία έγκρισης διαχειριστή.<sup>[[5]](#references)</sup>

Διαβάστε την ειδική [**σελίδα UAC**](../authentication-credentials-uac-and-efs/uac-user-account-control.md) για τεχνικές παράκαμψης και λεπτομέρειες πολιτικής.

Στην πράξη, αυτό σημαίνει ότι ένα **μη ανυψωμένο κέλυφος διαχειριστή συνήθως εκτελείται με φιλτραρισμένο διακριτικό**. Γι’ αυτό η εντολή `whoami /groups` συχνά εμφανίζει την ομάδα **`BUILTIN\Administrators` ως `Deny only`** μέχρι να ανυψωθούν τα δικαιώματα της διεργασίας. Εσωτερικά, τα Windows διατηρούν ένα **συνδεδεμένο ανυψωμένο διακριτικό** (`TokenLinkedToken`) και παρακολουθούν την κατάσταση μέσω πεδίων όπως το `TokenElevationType`.

### <span class="translation-source-anchor" id="credentials-user-impersonation"></span>Πλαστοπροσωπία χρήστη με διαπιστευτήρια

Αν έχετε **έγκυρα διαπιστευτήρια οποιουδήποτε άλλου χρήστη**, μπορείτε να **δημιουργήσετε** μια **νέα περίοδο σύνδεσης** με αυτά τα διαπιστευτήρια:

```
runas /user:domain\username cmd.exe
```

Το **διακριτικό πρόσβασης** περιέχει επίσης μια **αναφορά** στις περιόδους σύνδεσης μέσα στο **LSASS**· αυτό είναι χρήσιμο αν η διεργασία χρειάζεται να αποκτήσει πρόσβαση σε ορισμένα αντικείμενα του δικτύου.\
Μπορείτε να εκκινήσετε μια διεργασία που **χρησιμοποιεί διαφορετικά διαπιστευτήρια για πρόσβαση σε υπηρεσίες δικτύου** χρησιμοποιώντας:

```
runas /user:domain\username /netonly cmd.exe
```

Αυτό είναι χρήσιμο αν διαθέτετε διαπιστευτήρια για πρόσβαση σε αντικείμενα του δικτύου, αλλά αυτά δεν είναι έγκυρα στον τρέχοντα κεντρικό υπολογιστή, καθώς θα χρησιμοποιηθούν μόνο στο δίκτυο (στον τρέχοντα κεντρικό υπολογιστή θα χρησιμοποιηθούν τα δικαιώματα του τρέχοντος χρήστη σας).

#### <span class="translation-source-anchor" id="runas-netonly-details"></span>Λεπτομέρειες για το `runas /netonly`

Η `runas /netonly` (και βοηθητικά εργαλεία C2 όπως το `make_token`) δημιουργεί ένα διακριτικό **`LOGON32_LOGON_NEW_CREDENTIALS`** . Αυτό είναι πολύ χρήσιμο να το κατανοήσετε κατά την πλευρική μετακίνηση, επειδή:<sup>[[3]](#references)</sup>

- **Τοπικά**, η νέα διεργασία διατηρεί την **ίδια τοπική ταυτότητα**, τις ομάδες, το επίπεδο ακεραιότητας και τις περισσότερες ίδιες αποφάσεις πρόσβασης με το τρέχον διακριτικό.
- **Απομακρυσμένα**, ο εξερχόμενος έλεγχος ταυτότητας μπορεί να χρησιμοποιεί τα **παρεχόμενα διαπιστευτήρια** για SMB / WinRM / LDAP / HTTP / Kerberos / NTLM.
- Επομένως, το `whoami` μπορεί να εξακολουθεί να εμφανίζει τον **αρχικό τοπικό χρήστη** , ενώ η πρόσβαση στο δίκτυο γίνεται ως ο **εναλλακτικός λογαριασμός**.

Αυτή είναι μια εξαιρετική επιλογή όταν τα διαπιστευτήρια είναι έγκυρα στον τομέα ή σε έναν άλλο κεντρικό υπολογιστή, αλλά ο χρήστης **δεν μπορεί ή δεν πρέπει να συνδεθεί τοπικά** στον τρέχοντα υπολογιστή.

### <span class="translation-source-anchor" id="types-of-tokens"></span>Τύποι διακριτικών

Υπάρχουν δύο διαθέσιμοι τύποι διακριτικών:<sup>[[4]](#references)[[6]](#references)</sup>

- **Πρωτεύον διακριτικό**: Αναπαριστά το περιβάλλον ασφαλείας μιας διεργασίας. Μια θυγατρική διεργασία κληρονομεί συνήθως το πρωτεύον διακριτικό της γονικής διεργασίας, ενώ τα API δημιουργίας διεργασιών με ρητό διακριτικό επιβάλλουν τις δικές τους απαιτήσεις πρόσβασης στο διακριτικό και προνομίων του καλούντος.
- **Διακριτικό πλαστοπροσωπίας**: Επιτρέπει σε ένα νήμα διακομιστή να χρησιμοποιεί προσωρινά το περιβάλλον ασφαλείας ενός πελάτη για ελέγχους πρόσβασης. Τα τέσσερα επίπεδά του είναι:
  - **Ανώνυμο**: Παρέχει στον διακομιστή πρόσβαση αντίστοιχη με εκείνη ενός μη αναγνωρισμένου χρήστη.
  - **Αναγνώριση**: Επιτρέπει στον διακομιστή να επαληθεύσει την ταυτότητα του πελάτη χωρίς να τη χρησιμοποιήσει για πρόσβαση σε αντικείμενα.
  - **Πλαστοπροσωπία**: Επιτρέπει στον διακομιστή να λειτουργεί υπό την ταυτότητα του πελάτη.
  - **Ανάθεση**: Επιτρέπει στον διακομιστή να πλαστοπροσωπεί τον πελάτη σε απομακρυσμένα συστήματα, όταν ο μηχανισμός ελέγχου ταυτότητας και η διαμόρφωση του λογαριασμού υποστηρίζουν την ανάθεση.

#### <span class="translation-source-anchor" id="triage-a-captured-token-before-using-it"></span>Αξιολογήστε ένα καταγεγραμμένο διακριτικό πριν το χρησιμοποιήσετε

Μην επιλέγετε διακριτικό μόνο με βάση το όνομα χρήστη. Ο ίδιος λογαριασμός μπορεί να έχει πολλά διακριτικά με διαφορετικές περιόδους σύνδεσης, SID υπηρεσιών, προνόμια, επίπεδα ακεραιότητας, περιορισμούς και διαπιστευτήρια δικτύου.<sup>[[9]](#references)</sup> Εξετάστε τουλάχιστον τα **`TokenType`**, **`TokenImpersonationLevel`**, **`TokenElevationType`**, **`TokenLinkedToken`**, **`TokenIntegrityLevel`**, **`TokenSessionId`**, **`TokenIsRestricted`** / **`TokenHasRestrictions`**, και το **`TokenStatistics.AuthenticationId`** με το `GetTokenInformation`.<sup>[[7]](#references)</sup>

Ένα περιορισμένο διακριτικό μπορεί να περιέχει SID μόνο για άρνηση, προνόμια που έχουν αφαιρεθεί και SID περιορισμού. Όταν υπάρχουν SID περιορισμού, τα Windows εκτελούν έναν έλεγχο πρόσβασης με τα ενεργοποιημένα SID και έναν δεύτερο με τα SID περιορισμού· **και οι δύο έλεγχοι πρέπει να επιτρέπουν την πρόσβαση**. Επομένως, ένα SID χρήστη που φαίνεται κατάλληλο ή μια ενεργοποιημένη ομάδα στην έξοδο δεν αποδεικνύει από μόνο του ότι το διακριτικό μπορεί να αποκτήσει πρόσβαση στο αντικείμενο-στόχο.<sup>[[8]](#references)</sup>

Χρησιμοποιήστε αυτή τη ροή αποφάσεων για τις τεκμηριωμένες απαιτήσεις διακριτικών και δημιουργίας διεργασιών:<sup>[[6]](#references)[[9]](#references)[[10]](#references)</sup>

1. Ένα **πρωτεύον διακριτικό** χρειάζεται μια λαβή με δικαιώματα `TOKEN_QUERY | TOKEN_DUPLICATE | TOKEN_ASSIGN_PRIMARY` προτού μπορέσει να δοθεί στο `CreateProcessWithTokenW` ή στο `CreateProcessAsUserW`.
2. Μετατρέψτε ένα **διακριτικό πλαστοπροσωπίας** με `DuplicateTokenEx(..., SecurityImpersonation, TokenPrimary, ...)`. Τα διακριτικά επιπέδου αναγνώρισης μπορούν να εκθέσουν δεδομένα ταυτότητας, αλλά δεν μπορούν να εκτελέσουν ελέγχους πρόσβασης ως ο συγκεκριμένος πελάτης.
3. Το `CreateProcessWithTokenW` απαιτεί το `SeImpersonatePrivilege` και εκκινεί τη θυγατρική διεργασία στη συνεδρία του καλούντος. Αντίθετα, το `CreateProcessAsUserW` χρησιμοποιεί τη συνεδρία του διακριτικού, αλλά συνήθως απαιτεί το `SeIncreaseQuotaPrivilege` και ενδέχεται να χρειάζεται το `SeAssignPrimaryTokenPrivilege`. Αν υπάρχουν διαθέσιμα διαπιστευτήρια και λείπουν αυτά τα προνόμια, η τεκμηριωμένη εναλλακτική είναι το `CreateProcessWithLogonW`.

#### <span class="translation-source-anchor" id="hunt-token-handles-not-only-process-owners"></span>Αναζητήστε λαβές διακριτικών, όχι μόνο κατόχους διεργασιών

Το άνοιγμα του κύριου διακριτικού κάθε διεργασίας μπορεί να παραλείψει **διακριτικά πλαστοπροσωπίας που διατηρούνται ως συνηθισμένες λαβές** μέσα σε υπηρεσίες και διεργασίες διαμεσολαβητών. Μια επαναχρησιμοποιήσιμη ροή εργασίας για πίνακες λαβών είναι η απαρίθμηση των λαβών του συστήματος, το φιλτράρισμα των αντικειμένων διακριτικών, το άνοιγμα κάθε κατόχου με `PROCESS_DUP_HANDLE`, η αντιγραφή της υποψήφιας λαβής στη διεργασία που εκτελείται τώρα και, στη συνέχεια, η ανάκτηση των πεδίων που αναφέρθηκαν παραπάνω. Επιβεβαιώστε ότι η αντιγραμμένη λαβή περιλαμβάνει τα `TOKEN_QUERY` και `TOKEN_DUPLICATE`· η παρουσία μιας λαβής διακριτικού δεν σημαίνει ότι μπορεί να αντιγραφεί σε ένα χρησιμοποιήσιμο κύριο διακριτικό. Οι προστατευμένες διεργασίες και οι DACL διεργασιών εξακολουθούν να μπορούν να αποκλείσουν τη λαβή της διεργασίας-κατόχου.<sup>[[11]](#references)[[12]](#references)</sup>

Το `SharpToken` αυτοματοποιεί τόσο την απαρίθμηση κύριων διακριτικών διεργασιών όσο και των διατηρούμενων λαβών διακριτικών. Η `list_token` διατηρεί έναν προτιμώμενο υποψήφιο ανά όνομα χρήστη, ενώ η `list_all_token` εμφανίζει όλους τους υποψηφίους. Ένα PID περιορίζει την απαρίθμηση σε μία διεργασία-κάτοχο.<sup>[[12]](#references)</sup>

```cmd
SharpToken.exe list_token
SharpToken.exe list_all_token
SharpToken.exe list_all_token 1234
SharpToken.exe execute "DOMAIN\User" "cmd /c whoami /all"
```

Για χειροκίνητη επιθεώρηση και έλεγχο πρόσβασης, το **TokenUniverse** μπορεί να ανοίξει διακριτικά διεργασιών/νημάτων, να αναζητήσει υπάρχουσες λαβές διακριτικών, να επιθεωρήσει περιορισμούς και περιόδους σύνδεσης, να αντιγράψει διακριτικά και να δοκιμάσει διάφορες μεθόδους δημιουργίας διεργασιών.<sup>[[13]](#references)</sup> Για την υποκείμενη πρωτόγονη λειτουργία λαβών μεταξύ διεργασιών, δείτε:

{{#ref}}
leaked-handle-exploitation.md
{{#endref}}

### <span class="translation-source-anchor" id="hunt-live-thread-impersonation-tokens"></span>Αναζητήστε ενεργά διακριτικά πλαστοπροσωπίας νημάτων

Ένα νήμα υπηρεσίας μπορεί προσωρινά να πλαστοπροσωπήσει έναν πελάτη, ακόμη κι όταν το **κύριο διακριτικό της διεργασίας** του ανήκει στον λογαριασμό υπηρεσίας, επομένως οι σαρώσεις των κατόχων διεργασιών μπορεί να παραλείψουν το περιβάλλον του πελάτη.<sup>[[4]](#references)</sup> Το TokenUniverse μπορεί να απαριθμήσει προσβάσιμα διακριτικά διεργασιών/νημάτων· στο System Informer, επιθεωρήστε την καρτέλα **Νήματα** μιας διεργασίας και τη στήλη **Πλαστοπροσωπία** για να εντοπίσετε υποψήφια νήματα.<sup>[[13]](#references)[[14]](#references)</sup>

Για έναν στοχευμένο έλεγχο API, λάβετε ένα στιγμιότυπο `TH32CS_SNAPTHREAD`, φιλτράρετε το `THREADENTRY32.th32OwnerProcessID` ως προς το PID της υπηρεσίας, έπειτα καλέστε το `OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid)` και το `OpenThreadToken(thread, TOKEN_QUERY | TOKEN_DUPLICATE, TRUE, &token)` για κάθε προσβάσιμο νήμα.<sup>[[15]](#references)[[16]](#references)</sup> Το `TRUE` κάνει τον έλεγχο πρόσβασης κατά το άνοιγμα του διακριτικού να χρησιμοποιεί το περιβάλλον **διεργασίας** του καλούντος, κάτι που έχει σημασία αν ο ίδιος ο σαρωτής πλαστοπροσωπεί σε επίπεδο αναγνώρισης.<sup>[[17]](#references)</sup> Αναζητήστε τον χρήστη, τον τύπο, το επίπεδο πλαστοπροσωπίας και το αναγνωριστικό σύνδεσης του διακριτικού προτού δοκιμάσετε τη ροή αντιγραφής/δημιουργίας διεργασίας που περιγράφεται παραπάνω.<sup>[[7]](#references)</sup> Ένα νήμα μπορεί να σταματήσει την πλαστοπροσωπία μεταξύ απαρίθμησης και ανοίγματος· η απουσία διακριτικού, τα ανώνυμα διακριτικά, τα προστατευμένα νήματα, οι DACL νημάτων και οι DACL διακριτικών μπορούν να εμποδίσουν τη συλλογή.<sup>[[16]](#references)[[17]](#references)</sup> Σε αντίθεση με τη σάρωση των διατηρούμενων λαβών διακριτικών μιας υπηρεσίας, αυτή ελέγχει το **διακριτικό που έχει εκχωρηθεί στο νήμα αυτήν τη στιγμή**.

Για μια διαδρομή επίθεσης που αποκτά διακριτικό νήματος κάνοντας έναν προνομιούχο πελάτη να συνδεθεί στον αγωγό σας, αντί να σαρώσετε υπάρχοντα νήματα, δείτε την [πλαστοπροσωπία πελάτη επώνυμου αγωγού](named-pipe-client-impersonation.md).

#### <span class="translation-source-anchor" id="impersonate-tokens"></span>Πλαστοπροσωπήστε διακριτικά

Χρησιμοποιώντας την ενότητα _**incognito**_ του metasploit, αν έχετε αρκετά προνόμια, μπορείτε εύκολα να **απαριθμήσετε** και να **πλαστοπροσωπήσετε** άλλα **διακριτικά**. Αυτό μπορεί να είναι χρήσιμο για την εκτέλεση **ενεργειών σαν να ήσασταν ο άλλος χρήστης**. Μπορείτε επίσης να **κλιμακώσετε τα προνόμια** με αυτήν την τεχνική.

Ορισμένες πρακτικές σημειώσεις που είναι εύκολο να ξεχαστούν κατά τη λειτουργία:<sup>[[1]](#references)</sup>

- Η **`CreateProcessWithTokenW`** απαιτεί **`SeImpersonatePrivilege`** από τον καλούντα και η νέα διεργασία θα εκτελεστεί στην **περίοδο λειτουργίας του καλούντος**.
- Η **`CreateProcessAsUserW`** αποτελεί πιθανή εναλλακτική όταν η `CreateProcessWithTokenW` αποτυγχάνει με `1314`, μόνο αν ο καλών πληροί τις απαιτήσεις προνομίων της. Είναι επίσης η σωστή επιλογή όταν η θυγατρική διεργασία πρέπει να εκτελεστεί στην **περίοδο λειτουργίας που αναφέρεται στο διακριτικό**.<sup>[[9]](#references)[[10]](#references)</sup>
- Η **`LogonUser(LOGON32_LOGON_NETWORK)`** επιστρέφει ένα **διακριτικό πλαστοπροσωπίας**. Μετατρέψτε το με **`DuplicateTokenEx(..., TokenPrimary, ...)`** πριν από τη δημιουργία της διεργασίας. Ακόμη και μετά τη μετατροπή, η διεργασία που προκύπτει δεν μπορεί να χρησιμοποιήσει αυτήν τη σύνδεση δικτύου για πρόσβαση σε απομακρυσμένα κοινόχρηστα στοιχεία ή εκτυπωτές που απαιτούν έλεγχο ταυτότητας: αυτός ο τύπος σύνδεσης δεν αποθηκεύει προσωρινά διαπιστευτήρια. Χρησιμοποιήστε διαδραστική σύνδεση ή σύνδεση δικτύου με απλό κείμενο όταν διαθέτετε διαπιστευτήρια και χρειάζεστε περαιτέρω πρόσβαση στο δίκτυο· μην το συγχέετε με το `LOGON32_LOGON_NEW_CREDENTIALS` (`runas /netonly`), το οποίο διατηρεί την τοπική ταυτότητα, ενώ παρέχει διαπιστευτήρια για εξερχόμενες συνδέσεις.<sup>[[18]](#references)</sup>
- Δεν είναι όλα τα διακριτικά πλαστοπροσωπίας εξίσου χρήσιμα: το **`SecurityIdentification`** σάς επιτρέπει να επιθεωρείτε τον χρήστη, αλλά **όχι να ενεργείτε εκ μέρους του**. Αν ένας μηχανισμός εξαναγκασμού ή ένας πελάτης pipe/RPC σάς δώσει μόνο διακριτικό επιπέδου αναγνώρισης, ελέγξτε το **`TokenImpersonationLevel`** και χρησιμοποιήστε έναν μηχανισμό που παρέχει **`SecurityImpersonation`** ή ανώτερο επίπεδο.

#### <span class="translation-source-anchor" id="token-theft-without-touching-lsass"></span>Κλοπή διακριτικών χωρίς πρόσβαση στο LSASS

Αν έχετε ήδη περιβάλλον **υπηρεσίας** ή **SYSTEM** και **ένας προνομιούχος χρήστης είναι συνδεδεμένος**, η κλοπή ή η αντιγραφή του διακριτικού αυτού του χρήστη είναι συχνά πιο διακριτική από την εξαγωγή δεδομένων από το **LSASS**. Σε πολλές πραγματικές εισβολές, αυτό αρκεί για να:<sup>[[2]](#references)</sup>

- εκτελείτε τοπικές ενέργειες ως αυτός ο χρήστης
- αποκτάτε πρόσβαση σε απομακρυσμένους πόρους ως αυτός ο χρήστης
- εκτελείτε λειτουργίες AD χωρίς να εξαγάγετε πρώτα επαναχρησιμοποιήσιμα διαπιστευτήρια

Για παραδείγματα **παραβίασης διακριτικού περιόδου λειτουργίας/χρήστη** από προνομιούχο περιβάλλον, δείτε το [**WTS Impersonator**](../stealing-credentials/wts-impersonator.md). Να θυμάστε ότι API όπως το **`WTSQueryUserToken`** προορίζονται για **υπηρεσίες υψηλού επιπέδου εμπιστοσύνης** και συνήθως απαιτούν **`LocalSystem` + `SeTcbPrivilege`**, επομένως είναι κυρίως χρήσιμα όταν ήδη ελέγχετε ένα περιβάλλον επιπέδου υπηρεσίας. Για τρόπους απόκτησης δικαιωμάτων **SYSTEM** πρώτα, δείτε τις παρακάτω σελίδες.

### <span class="translation-source-anchor" id="token-privileges"></span>Προνόμια διακριτικών

Μάθετε ποια **προνόμια διακριτικών μπορούν να αξιοποιηθούν για κλιμάκωση προνομίων:**


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

Ρίξτε μια ματιά στο [**εξωτερική αυτή σελίδα με όλα τα πιθανά προνόμια διακριτικών και ορισμένους ορισμούς**](https://github.com/gtworek/Priv2Admin).



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Κατανόηση και κατάχρηση διακριτικών πρόσβασης — Μέρος II](https://medium.com/@seemant.bisht24/understanding-and-abusing-access-tokens-part-ii-b9069f432962)
- [2] [Κατάχρηση διακριτικών των Windows για παραβίαση του Active Directory χωρίς πρόσβαση στο LSASS](https://sensepost.com/blog/2022/abusing-windows-tokens-to-compromise-active-directory-without-touching-lsass/)
- [3] [Αποσαφήνιση της εντολής «make_token» του Cobalt Strike](https://www.fox-it.com/nl-en/demystifying-cobalt-strike-s-make_token-command/)
- [4] [Διακριτικά πρόσβασης - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/access-tokens)
- [5] [Πώς λειτουργεί ο Έλεγχος λογαριασμού χρήστη - Microsoft Learn](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/how-it-works)
- [6] [Επίπεδα πλαστοπροσωπίας - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/impersonation-levels)
- [7] [Απαρίθμηση TOKEN_INFORMATION_CLASS - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winnt/ne-winnt-token_information_class)
- [8] [Περιορισμένα διακριτικά - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/secauthz/restricted-tokens)
- [9] [Συνάρτηση CreateProcessWithTokenW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-createprocesswithtokenw)
- [10] [Συνάρτηση CreateProcessAsUserW - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessasuserw)
- [11] [Συνάρτηση DuplicateHandle - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/handleapi/nf-handleapi-duplicatehandle)
- [12] [BeichenDream/SharpToken](https://github.com/BeichenDream/SharpToken)
- [13] [diversenok/TokenUniverse](https://github.com/diversenok/TokenUniverse)
- [14] [Αίτημα δυνατότητας διακριτικού νήματος στο System Informer](https://github.com/winsiderss/systeminformer/issues/1275)
- [15] [Διέλευση από τη λίστα νημάτων - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/toolhelp/traversing-the-thread-list)
- [16] [NtOpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/nf-ntifs-ntopenthreadtoken)
- [17] [OpenThreadToken - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-openthreadtoken)
- [18] [LogonUserA - Microsoft Learn](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-logonusera)
{{#include ../../banners/hacktricks-training.md}}
