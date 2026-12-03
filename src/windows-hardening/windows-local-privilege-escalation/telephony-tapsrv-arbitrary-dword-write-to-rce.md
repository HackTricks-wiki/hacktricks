# <span class="translation-source-anchor" id="telephony-tapsrv-arbitrary-dword-write-to-rce-tapi-server-mode"></span>Telephony tapsrv: αυθαίρετη εγγραφή DWORD σε RCE (λειτουργία διακομιστή TAPI)

{{#include ../../banners/hacktricks-training.md}}

Όταν η υπηρεσία Τηλεφωνίας των Windows (TapiSrv, `tapisrv.dll`) έχει ρυθμιστεί ως **διακομιστής TAPI**, εκθέτει τη διεπαφή MSRPC **`tapsrv` μέσω του επώνυμου σωλήνα `\pipe\tapsrv`** σε πιστοποιημένους πελάτες SMB. Το CVE-2026-20931 στην ασύγχρονη παράδοση συμβάντων επιτρέπει σε έναν εισβολέα να μετατρέψει έναν υποτιθέμενο χειριστή mailslot σε **ελεγχόμενη εγγραφή 4 byte σε ένα προϋπάρχον αρχείο στο οποίο έχει δικαίωμα εγγραφής ο λογαριασμός `NETWORK SERVICE`**. Η δημοσιευμένη αλυσίδα επιθέσεων αντικαθιστά τη λίστα διαχειριστών Τηλεφωνίας και κατόπιν επιτυγχάνει φόρτωση DLL που επιτρέπεται μόνο σε διαχειριστές και εκτελεί κώδικα ως `NETWORK SERVICE`.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="attack-surface"></span>Επιφάνεια επίθεσης

- **Απομακρυσμένη έκθεση μόνο όταν είναι ενεργοποιημένη**: το `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Telephony\Server\DisableSharing` πρέπει να επιτρέπει την κοινή χρήση (ή να έχει ρυθμιστεί μέσω του `TapiMgmt.msc` / `tcmsetup /c <server>`). Από προεπιλογή, το `tapsrv` είναι προσβάσιμο μόνο τοπικά.
- Διεπαφή: MS-TRP (`tapsrv`) μέσω **επώνυμου σωλήνα SMB**, επομένως ο εισβολέας χρειάζεται έγκυρα διαπιστευτήρια SMB.
- Λογαριασμός υπηρεσίας: `NETWORK SERVICE` (μη αυτόματη εκκίνηση, κατ' απαίτηση).<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="primitive-mailslot-path-confusion--arbitrary-dword-write"></span>Πρωτογενής δυνατότητα: σύγχυση διαδρομής mailslot → αυθαίρετη εγγραφή DWORD
- Η `ClientAttach(pszDomainUser, pszMachine, ...)` αρχικοποιεί την ασύγχρονη παράδοση συμβάντων. Στη λειτουργία pull, η υπηρεσία κάνει τα εξής:
  ```c
  CreateFileW(pszDomainUser, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  ```
  χωρίς να επαληθεύει ότι το `pszDomainUser` είναι διαδρομή mailslot (`\\*\MAILSLOT\...`). Γίνεται δεκτή οποιαδήποτε **υπάρχουσα διαδρομή συστήματος αρχείων** στην οποία έχει δικαίωμα εγγραφής ο λογαριασμός `NETWORK SERVICE`.
- Κάθε εγγραφή ασύγχρονου συμβάντος αποθηκεύει ένα μόνο **`DWORD` = `InitContext`** (που ελέγχεται από τον εισβολέα στο επόμενο αίτημα `Initialize`) στον ανοιχτό χειριστή, επιτρέποντας **εγγραφή οπουδήποτε/οτιδήποτε (4 byte)**.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="forcing-deterministic-writes"></span>Εξαναγκασμός ντετερμινιστικών εγγραφών
1. **Άνοιγμα αρχείου-στόχου**: `ClientAttach` με `pszDomainUser = <existing writable path>` (π.χ. `C:\Windows\TAPI\tsec.ini`).
2. Για κάθε `DWORD` που θα γραφτεί, εκτέλεσε αυτήν την ακολουθία RPC μέσω του `ClientRequest`:
   - `Initialize` (`Req_Func 47`): όρισε το `InitContext = <4-byte value>` και το `pszModuleName = DIALER.EXE` (ή άλλη καταχώριση στην κορυφή της λίστας προτεραιότητας ανά χρήστη).
   - `LRegisterRequestRecipient` (`Req_Func 61`): `dwRequestMode = LINEREQUESTMODE_MAKECALL`, `bEnable = 1` (καταχωρίζει την εφαρμογή γραμμής και επανυπολογίζει τον παραλήπτη με την υψηλότερη προτεραιότητα).
   - `TRequestMakeCall` (`Req_Func 121`): εξαναγκάζει την `NotifyHighestPriorityRequestRecipient`, δημιουργώντας το ασύγχρονο συμβάν.
   - `GetAsyncEvents` (`Req_Func 0`): αφαιρεί από την ουρά/ολοκληρώνει την εγγραφή.
   - `LRegisterRequestRecipient` ξανά με `bEnable = 0` (κατάργηση καταχώρισης).
   - `Shutdown` (`Req_Func 86`) για τον τερματισμό της εφαρμογής γραμμής.
- Έλεγχος προτεραιότητας: ο παραλήπτης με την «υψηλότερη προτεραιότητα» επιλέγεται συγκρίνοντας το `pszModuleName` με το `HKCU\Software\Microsoft\Windows\CurrentVersion\Telephony\HandoffPriorities\RequestMakeCall` (το οποίο διαβάζεται κατά την πλαστοπροσωπία του πελάτη). Αν χρειάζεται, προσθέστε το όνομα της μονάδας σας μέσω του `LSetAppPriority` (`Req_Func 69`).
- Το αρχείο **πρέπει να υπάρχει ήδη** , επειδή χρησιμοποιείται το `OPEN_EXISTING`. Συνήθεις υποψήφιες διαδρομές στις οποίες έχει δικαίωμα εγγραφής ο λογαριασμός `NETWORK SERVICE`: `C:\Windows\System32\catroot2\dberr.txt`, `C:\Windows\ServiceProfiles\NetworkService\AppData\Local\Temp\MpCmdRun.log`, `...\MpSigStub.log`.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="from-dword-write-to-rce-inside-tapisrv"></span>Από την εγγραφή DWORD στην απομακρυσμένη εκτέλεση κώδικα μέσα στο TapiSrv
1. **Αποδώστε στον εαυτό σας δικαιώματα «admin» στην Τηλεφωνία**: στοχεύστε το `C:\Windows\TAPI\tsec.ini` και προσθέστε `[TapiAdministrators]\r\n<DOMAIN\\user>=1` χρησιμοποιώντας τις παραπάνω εγγραφές των 4 byte. Ξεκινήστε μια **νέα** περίοδο λειτουργίας (`ClientAttach`), ώστε η υπηρεσία να διαβάσει ξανά το INI και να ορίσει `ptClient->dwFlags |= 9` για τον λογαριασμό σας.
2. **Φόρτωση DLL μόνο για διαχειριστές**: στείλτε `GetUIDllName` με `dwObjectType = TUISPIDLL_OBJECT_PROVIDERID` και δώστε μια διαδρομή μέσω του `dwProviderFilenameOffset`. Για τους διαχειριστές, η υπηρεσία εκτελεί `LoadLibrary(path)` και στη συνέχεια καλεί την εξαγωγή `TSPI_providerUIIdentify`:
   - Λειτουργεί με διαδρομές UNC προς ένα πραγματικό κοινόχρηστο στοιχείο SMB των Windows· ορισμένοι διακομιστές SMB που ελέγχονται από εισβολείς αποτυγχάνουν με το `ERROR_SMB_GUEST_LOGON_BLOCKED`.
   - Εναλλακτική: αποθέστε αργά ένα τοπικό DLL χρησιμοποιώντας τον ίδιο μηχανισμό εγγραφής 4 byte και, στη συνέχεια, φορτώστε το.
3. **Φορτίο**: η εξαγωγή εκτελείται στο πλαίσιο του `NETWORK SERVICE`. Ένα ελάχιστο DLL μπορεί να εκτελέσει `cmd.exe /c whoami /all > C:\Windows\Temp\poc.txt` και να επιστρέψει μη μηδενική τιμή (π.χ. `0x1337`), ώστε η υπηρεσία να αποφορτώσει το DLL, επιβεβαιώνοντας την εκτέλεση.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="hardening--detection-notes"></span>Σημειώσεις για ενίσχυση ασφάλειας / ανίχνευση
- Εγκαταστήστε την ενημέρωση ασφαλείας της Microsoft για το CVE-2026-20931. Ανεξάρτητα από αυτό, απενεργοποιήστε τη λειτουργία διακομιστή TAPI, εκτός αν είναι απαραίτητη, και αποκλείστε την απομακρυσμένη πρόσβαση στο `\pipe\tapsrv`.
- Επιβάλετε την επικύρωση του χώρου ονομάτων mailslot (`\\*\MAILSLOT\`) πριν ανοίξετε διαδρομές που παρέχονται από τον πελάτη.
- Περιορίστε τα ACL του `C:\Windows\TAPI\tsec.ini` και παρακολουθείτε τις αλλαγές· δημιουργήστε ειδοποίηση για κλήσεις `GetUIDllName` που φορτώνουν μη προεπιλεγμένες διαδρομές.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ποιος είναι στη γραμμή; Εκμετάλλευση RCE στην υπηρεσία Τηλεφωνίας των Windows (CVE-2026-20931)](https://swarm.ptsecurity.com/whos-on-the-line-exploiting-rce-in-windows-telephony-service/)
- [2] [Κέντρο απόκρισης ασφαλείας της Microsoft — CVE-2026-20931](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-20931)

{{#include ../../banners/hacktricks-training.md}}
