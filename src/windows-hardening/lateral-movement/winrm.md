# WinRM

{{#include ../../banners/hacktricks-training.md}}

Το WinRM είναι ένα από τα πιο βολικά μέσα **πλευρικής μετακίνησης** σε περιβάλλοντα Windows, επειδή παρέχει απομακρυσμένο κέλυφος μέσω **WS-Man/HTTP(S)** χωρίς να χρειάζονται τεχνάσματα δημιουργίας υπηρεσιών SMB. Αν ο στόχος εκθέτει τις θύρες **5985/5986** και η ταυτότητά σας επιτρέπεται να χρησιμοποιεί απομακρυσμένη διαχείριση, μπορείτε συχνά να περάσετε από «έγκυρα διαπιστευτήρια» σε «διαδραστικό κέλυφος» πολύ γρήγορα.

Για την **απαρίθμηση πρωτοκόλλων/υπηρεσιών**, τους ακροατές, την ενεργοποίηση του WinRM, το `Invoke-Command` και τη γενική χρήση προγραμμάτων-πελατών, δείτε:

{{#ref}}
../../network-services-pentesting/5985-5986-pentesting-winrm.md
{{#endref}}

## <span class="translation-source-anchor" id="why-operators-like-winrm"></span>Γιατί οι χειριστές προτιμούν το WinRM

- Χρησιμοποιεί **HTTP/HTTPS** αντί για SMB/RPC, οπότε συχνά λειτουργεί εκεί όπου αποκλείεται η εκτέλεση τύπου PsExec.
- Με **Kerberos**, αποφεύγει την αποστολή επαναχρησιμοποιήσιμων διαπιστευτηρίων στον στόχο.
- Λειτουργεί απρόσκοπτα με εργαλεία για **Windows**, **Linux** και **Python** (`winrs`, `evil-winrm`, `pypsrp`, `netexec`).
- Η διαδραστική διαδρομή απομακρυσμένης διαχείρισης PowerShell εκκινεί στο σύστημα-στόχο το **`wsmprovhost.exe`** στο πλαίσιο του πιστοποιημένου χρήστη, κάτι που διαφέρει επιχειρησιακά από την εκτέλεση μέσω υπηρεσίας.

## <span class="translation-source-anchor" id="access-model-and-prerequisites"></span>Μοντέλο πρόσβασης και προϋποθέσεις

Στην πράξη, η επιτυχής πλευρική μετακίνηση μέσω WinRM εξαρτάται από **τρία** πράγματα:

1. Ο στόχος διαθέτει **ακροατή WinRM** (`5985`/`5986`) και κανόνες τείχους προστασίας που επιτρέπουν την πρόσβαση.
2. Ο λογαριασμός μπορεί να **πιστοποιηθεί** στο τελικό σημείο.
3. Ο λογαριασμός έχει άδεια να **ανοίξει μια απομακρυσμένη συνεδρία**.

Συνηθισμένοι τρόποι απόκτησης αυτής της πρόσβασης:

- **Τοπικός διαχειριστής** στο σύστημα-στόχο.
- Συμμετοχή στην ομάδα **Remote Management Users** σε νεότερα συστήματα ή στην ομάδα **WinRMRemoteWMIUsers__** σε συστήματα/στοιχεία που εξακολουθούν να αναγνωρίζουν αυτή την ομάδα.
- Ρητά δικαιώματα απομακρυσμένης διαχείρισης που εκχωρούνται μέσω τοπικών περιγραφών ασφαλείας / αλλαγών στις ACL απομακρυσμένης διαχείρισης PowerShell.

Αν έχετε ήδη τον έλεγχο ενός υπολογιστή με δικαιώματα διαχειριστή, θυμηθείτε ότι μπορείτε επίσης να **εκχωρήσετε πρόσβαση WinRM χωρίς πλήρη συμμετοχή στην ομάδα διαχειριστών** χρησιμοποιώντας τις τεχνικές που περιγράφονται εδώ:

{{#ref}}
../active-directory-methodology/security-descriptors.md
{{#endref}}

### <span class="translation-source-anchor" id="authentication-gotchas-that-matter-during-lateral-movement"></span>Παγίδες ελέγχου ταυτότητας που έχουν σημασία κατά την πλευρική μετακίνηση

- Το **Kerberos απαιτεί όνομα κεντρικού υπολογιστή/FQDN**. Αν συνδεθείτε μέσω IP, το πρόγραμμα-πελάτης συνήθως επιστρέφει σε **NTLM/Negotiate**.
- Σε περιπτώσεις **ομάδας εργασίας** ή οριακών περιπτώσεων μεταξύ σχέσεων εμπιστοσύνης, το NTLM συνήθως απαιτεί είτε **HTTPS** είτε να προστεθεί ο στόχος στα **TrustedHosts** του προγράμματος-πελάτη.
- Με **τοπικούς λογαριασμούς** μέσω Negotiate σε ομάδα εργασίας, οι απομακρυσμένοι περιορισμοί UAC ενδέχεται να εμποδίσουν την πρόσβαση, εκτός αν χρησιμοποιηθεί ο ενσωματωμένος λογαριασμός Administrator ή η ρύθμιση `LocalAccountTokenFilterPolicy=1`.
- Η απομακρυσμένη διαχείριση PowerShell χρησιμοποιεί από προεπιλογή το **`HTTP/<host>` SPN**. Σε περιβάλλοντα όπου το `HTTP/<host>` είναι ήδη καταχωρισμένο σε κάποιον άλλο λογαριασμό υπηρεσίας, ο έλεγχος ταυτότητας Kerberos του WinRM μπορεί να αποτύχει με `0x80090322`; χρησιμοποιήστε ένα SPN που περιλαμβάνει τη θύρα ή μεταβείτε στο **`WSMAN/<host>`** , αν υπάρχει αυτό το SPN.<sup>[[3]](#references)</sup>

Αν αποκτήσετε έγκυρα διαπιστευτήρια μέσω password spraying, η επικύρωσή τους μέσω WinRM είναι συχνά ο ταχύτερος τρόπος να ελέγξετε αν παρέχουν πρόσβαση σε κέλυφος:

{{#ref}}
../active-directory-methodology/password-spraying.md
{{#endref}}

## <span class="translation-source-anchor" id="linux-to-windows-lateral-movement"></span>Πλευρική μετακίνηση από Linux σε Windows

### <span class="translation-source-anchor" id="netexec--crackmapexec-for-validation-and-one-shot-execution"></span>NetExec / CrackMapExec για επικύρωση και εκτέλεση μίας εντολής

```bash
# Validate creds and execute a simple command
netexec winrm <HOST_FQDN> -u <USER> -p '<PASSWORD>' -x "whoami /all"

# Pass-the-Hash
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -x "hostname"

# PowerShell command instead of cmd.exe
netexec winrm <HOST_FQDN> -u <USER> -H <NTHASH> -X '$PSVersionTable'
```

### <span class="translation-source-anchor" id="evil-winrm-for-interactive-shells"></span>Evil-WinRM για διαδραστικά κελύφη

Το `evil-winrm` παραμένει η πιο βολική διαδραστική επιλογή από Linux, επειδή υποστηρίζει **κωδικούς πρόσβασης**, **κατακερματισμούς NT**, **εισιτήρια Kerberos**, **πιστοποιητικά πελάτη**, μεταφορά αρχείων και φόρτωση PowerShell/.NET στη μνήμη.

```bash
# Password
evil-winrm -i <HOST_FQDN> -u <USER> -p '<PASSWORD>'

# Pass-the-Hash
evil-winrm -i <HOST_FQDN> -u <USER> -H <NTHASH>

# Kerberos using an existing ccache/kirbi
export KRB5CCNAME=./user.ccache
evil-winrm -i <HOST_FQDN> -r <REALM.LOCAL>
```

### <span class="translation-source-anchor" id="kerberos-spn-edge-case-http-vs-wsman"></span>Ειδική περίπτωση SPN του Kerberos: `HTTP` έναντι `WSMAN`

Όταν το προεπιλεγμένο SPN **`HTTP/<host>`** προκαλεί αποτυχίες Kerberos, δοκιμάστε να ζητήσετε/χρησιμοποιήσετε αντί αυτού ένα εισιτήριο **`WSMAN/<host>`** . Αυτό συμβαίνει σε ενισχυμένα ή ασυνήθιστα εταιρικά περιβάλλοντα, όπου το `HTTP/<host>` είναι ήδη συσχετισμένο με άλλον λογαριασμό υπηρεσίας.<sup>[[3]](#references)</sup>

```bash
# Example: use a WSMAN ticket instead of the default HTTP SPN
export KRB5CCNAME=administrator@WSMAN_srv01.domain.local@DOMAIN.LOCAL.ccache
evil-winrm -i srv01.domain.local -r DOMAIN.LOCAL --spn WSMAN
```

Αυτό είναι επίσης χρήσιμο μετά από κατάχρηση **RBCD / S4U** , όταν έχετε σφυρηλατήσει ή ζητήσει συγκεκριμένα ένα εισιτήριο υπηρεσίας **WSMAN** αντί για ένα γενικό εισιτήριο `HTTP`.

### <span class="translation-source-anchor" id="certificate-based-authentication"></span>Έλεγχος ταυτότητας βάσει πιστοποιητικού

Το WinRM υποστηρίζει επίσης **έλεγχο ταυτότητας με πιστοποιητικό πελάτη**, αλλά το πιστοποιητικό πρέπει να αντιστοιχιστεί στον προορισμό με έναν **τοπικό λογαριασμό**. Από επιθετική σκοπιά, αυτό έχει σημασία όταν:

- έχετε υποκλέψει/εξαγάγει ένα έγκυρο πιστοποιητικό πελάτη και το ιδιωτικό του κλειδί, ήδη αντιστοιχισμένα για WinRM·
- έχετε καταχραστεί το **AD CS / Pass-the-Certificate** για να αποκτήσετε πιστοποιητικό για μια κύρια οντότητα και, στη συνέχεια, να μεταβείτε σε άλλη διαδρομή ελέγχου ταυτότητας·
- εργάζεστε σε περιβάλλοντα που αποφεύγουν σκόπιμα την απομακρυσμένη πρόσβαση βάσει κωδικού πρόσβασης.

```bash
evil-winrm -i <HOST_FQDN> -S -c user.crt -k user.key
```

Ο έλεγχος ταυτότητας WinRM με πιστοποιητικό πελάτη είναι πολύ λιγότερο συνηθισμένος από τον έλεγχο ταυτότητας με κωδικό πρόσβασης/κατακερματισμό/Kerberos, αλλά όταν υπάρχει, μπορεί να προσφέρει μια διαδρομή **πλευρικής μετακίνησης χωρίς κωδικό πρόσβασης** που παραμένει διαθέσιμη μετά την αλλαγή κωδικών πρόσβασης.

### <span class="translation-source-anchor" id="python--automation-with-pypsrp"></span>Python / αυτοματοποίηση με `pypsrp`

Αν χρειάζεστε αυτοματοποίηση αντί για κέλυφος χειριστή, το `pypsrp` παρέχει WinRM/PSRP από Python, με υποστήριξη για **NTLM**, **έλεγχο ταυτότητας μέσω πιστοποιητικού**, **Kerberos** και **CredSSP** .<sup>[[2]](#references)</sup>

```python
from pypsrp.client import Client

client = Client(
    "srv01.domain.local",
    username="DOMAIN\\user",
    password="Password123!",
    ssl=False,
)
stdout, stderr, rc = client.execute_cmd("whoami /all")
print(stdout, stderr, rc)
```


Αν χρειάζεστε πιο λεπτομερή έλεγχο από αυτόν που παρέχει το υψηλού επιπέδου περιτύλιγμα `Client`, τα API χαμηλότερου επιπέδου `WSMan` + `RunspacePool` είναι χρήσιμα για δύο συνηθισμένα προβλήματα χειριστών:

- επιβολή του **`WSMAN`** ως υπηρεσίας/SPN του Kerberos, αντί της προεπιλεγμένης προσδοκίας `HTTP` που χρησιμοποιούν πολλοί πελάτες PowerShell·
- σύνδεση σε ένα **μη προεπιλεγμένο τελικό σημείο PSRP** , όπως μια **JEA** / προσαρμοσμένη διαμόρφωση συνεδρίας, αντί για το `Microsoft.PowerShell`.

```python
from pypsrp.wsman import WSMan
from pypsrp.powershell import PowerShell, RunspacePool

wsman = WSMan(
    "srv01.domain.local",
    auth="kerberos",
    ssl=False,
    negotiate_service="WSMAN",
)

with wsman, RunspacePool(wsman, configuration_name="MyJEAEndpoint") as pool, PowerShell(pool) as ps:
    ps.add_script("whoami; Get-Command")
    output = ps.invoke()
    print(output)
```

### <span class="translation-source-anchor" id="custom-psrp-endpoints-and-jea-matter-during-lateral-movement"></span>Τα προσαρμοσμένα τελικά σημεία PSRP και το JEA έχουν σημασία κατά την πλευρική μετακίνηση

Η επιτυχής πιστοποίηση μέσω WinRM **δεν** σημαίνει πάντα ότι θα καταλήξετε στο προεπιλεγμένο, απεριόριστο τελικό σημείο `Microsoft.PowerShell`. Τα ώριμα περιβάλλοντα ενδέχεται να διαθέτουν **προσαρμοσμένες διαμορφώσεις συνεδριών** ή τελικά σημεία **JEA** με δικές τους ACL και συμπεριφορά εκτέλεσης ως.<sup>[[1]](#references)</sup>

Αν έχετε ήδη εκτέλεση κώδικα σε έναν κεντρικό υπολογιστή Windows και θέλετε να μάθετε ποιες επιφάνειες απομακρυσμένης πρόσβασης υπάρχουν, απαριθμήστε τα καταχωρισμένα τελικά σημεία:

```powershell
Get-PSSessionConfiguration | Select-Object Name, Permission
```

Όταν υπάρχει χρήσιμο τελικό σημείο, καθορίστε το ρητά αντί να χρησιμοποιήσετε το προεπιλεγμένο κέλυφος:

```powershell
Enter-PSSession -ComputerName srv01.domain.local -ConfigurationName MyJEAEndpoint
```

Πρακτικές επιθετικές επιπτώσεις:

- Ένα **περιορισμένο** endpoint μπορεί και πάλι να αρκεί για πλευρική μετακίνηση, αν εκθέτει ακριβώς τα κατάλληλα cmdlet/συναρτήσεις για έλεγχο υπηρεσιών, πρόσβαση σε αρχεία, δημιουργία διεργασιών ή αυθαίρετη εκτέλεση εντολών .NET / εξωτερικών εντολών.
- Ένας **εσφαλμένα ρυθμισμένος JEA** ρόλος είναι ιδιαίτερα πολύτιμος όταν εκθέτει επικίνδυνες εντολές όπως `Start-Process`, ευρέα μπαλαντέρ, εγγράψιμους παρόχους ή προσαρμοσμένες συναρτήσεις διακομιστή μεσολάβησης που σας επιτρέπουν να παρακάμψετε τους προβλεπόμενους περιορισμούς.
- Τα endpoints που βασίζονται σε **εικονικούς λογαριασμούς RunAs** ή **gMSA** αλλάζουν το ενεργό περιβάλλον ασφαλείας των εντολών που εκτελείτε. Ειδικότερα, ένα endpoint που βασίζεται σε gMSA μπορεί να παρέχει **ταυτότητα δικτύου στο δεύτερο άλμα** , ακόμη κι όταν μια συνηθισμένη περίοδος λειτουργίας WinRM αντιμετωπίζει το κλασικό πρόβλημα ανάθεσης.

Για ένα προσαρμοσμένο περιορισμένο endpoint, ελέγξτε ξεχωριστά τα ενεργά δικαιώματα εντολών και σεναρίων: μια σύντομη λίστα `Get-Command` από μόνη της δεν αποδεικνύει ότι δεν μπορεί να εκτελεστεί ένα υπάρχον `.ps1`. Οι [δυνατότητες ρόλων JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) καθορίζουν ρητά ποιες διαδρομές σεναρίων μπορούν να κληθούν· άλλα προσαρμοσμένα endpoints ενδέχεται να εφαρμόζουν διαφορετικούς κανόνες περιόδου λειτουργίας. Αν ένα επιτρεπόμενο σενάριο χρησιμοποιεί αποθηκευμένο `SecureString` για να δημιουργήσει διαπιστευτήρια για έναν άλλο κεντρικό υπολογιστή, ένα blob που δημιουργήθηκε χωρίς ρητό κλειδί χρησιμοποιεί το [Windows DPAPI](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) και συνήθως χρειάζεται το περιβάλλον του χρήστη και του υπολογιστή που το προστάτευσαν για την αποκρυπτογράφηση. Ελέγξτε τη λίστα ελέγχου πρόσβασης (ACL) του σεναρίου, την επιτρεπόμενη κλήση του, την ταυτότητα εκτέλεσης και τα δικαιώματα των διαπιστευτηρίων στα επόμενα συστήματα, πριν θεωρήσετε ότι η εγγράψιμη πηγή ή ένα αντιγραμμένο blob συνιστά διαδρομή κλιμάκωσης μεταξύ κεντρικών υπολογιστών. Μην εκτυπώνετε την προστατευμένη τιμή κατά την παθητική απαρίθμηση.

Για μια προσαρμοσμένη συνάρτηση JEA που δέχεται διαδρομή αρχείου, εξετάστε από κοινού την ACL του καταχωρισμένου endpoint, την αντιστοιχισμένη δυνατότητα ρόλου και την ενεργή ταυτότητα εκτέλεσης. Ο καλών μπορεί να έχει `NoLanguage`, ενώ το σώμα της συνάρτησης εκτελείται στην προεπιλεγμένη λειτουργία γλώσσας του συστήματος· ένας εικονικός λογαριασμός μπορεί επίσης να διαθέτει δικαιώματα τοπικού διαχειριστή. Αν η συνάρτηση ελέγχει έναν επιτρεπόμενο κατάλογο με μη επεξεργασμένο πρόθεμα συμβολοσειράς και στη συνέχεια διαβάζει την παρεχόμενη διαδρομή, τα στοιχεία `..` μπορεί να οδηγήσουν εκτός αυτού του καταλόγου. Το όριο είναι η επιλυμένη διαδρομή υπό την ταυτότητα της συνάρτησης, όχι η λειτουργία γλώσσας του καλούντος ή το φαινομενικό πρόθεμα. Επιβεβαιώστε την προσβάσιμη συνάρτηση και την επικύρωση της τελικής διαδρομής της, πριν θεωρήσετε ότι ένα αναγνώσιμο αρχείο `.psrc` ή `.pssc` τεκμηριώνει εύρημα ανάγνωσης προνομιούχου αρχείου. Δείτε τις οδηγίες της Microsoft για τις [δυνατότητες ρόλων JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/role-capabilities) και τις [ζητήσεις ασφαλείας](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations).

## <span class="translation-source-anchor" id="windows-native-winrm-lateral-movement"></span>Πλευρική μετακίνηση μέσω εγγενών λειτουργιών WinRM των Windows

### `winrs.exe`

Το `winrs.exe` είναι ενσωματωμένο και χρήσιμο όταν θέλετε **εγγενή εκτέλεση εντολών WinRM** χωρίς να ανοίξετε διαδραστική περίοδο λειτουργίας απομακρυσμένης εκτέλεσης PowerShell:

```cmd
winrs -r:srv01.domain.local cmd /c whoami
winrs -r:https://srv01.domain.local:5986 -u:DOMAIN\\user -p:Password123! hostname
```

Δύο σημαίες ξεχνιούνται εύκολα και έχουν πρακτική σημασία:

- Το `/noprofile` απαιτείται συχνά όταν η απομακρυσμένη αρχή ασφαλείας **δεν** είναι τοπικός διαχειριστής.
- Το `/allowdelegate` επιτρέπει στο απομακρυσμένο κέλυφος να χρησιμοποιήσει τα διαπιστευτήριά σας σε έναν **τρίτο κεντρικό υπολογιστή** (για παράδειγμα, όταν η εντολή χρειάζεται το `\\fileserver\share`).

```cmd
winrs -r:srv01.domain.local /noprofile cmd /c set
winrs -r:srv01.domain.local /allowdelegate cmd /c dir \\fileserver.domain.local\share
```

Λειτουργικά, το `winrs.exe` συνήθως έχει ως αποτέλεσμα μια απομακρυσμένη αλυσίδα διεργασιών παρόμοια με την εξής:

```text
svchost.exe (DcomLaunch) -> winrshost.exe -> cmd.exe /c <command>
```

Αξίζει να το θυμάστε, επειδή διαφέρει από την εκτέλεση μέσω υπηρεσίας και από τις διαδραστικές περιόδους λειτουργίας PSRP.

### <span class="translation-source-anchor" id="winrmcmd--ws-man-com-instead-of-powershell-remoting"></span>`winrm.cmd` / WS-Man COM αντί για απομακρυσμένη εκτέλεση PowerShell

Μπορείτε επίσης να εκτελέσετε εντολές μέσω της **μεταφοράς WinRM** χωρίς `Enter-PSSession`, καλώντας κλάσεις WMI μέσω WS-Man. Έτσι, η μεταφορά παραμένει WinRM, ενώ ο μηχανισμός απομακρυσμένης εκτέλεσης γίνεται **WMI `Win32_Process.Create`**:

```cmd
winrm invoke Create wmicimv2/Win32_Process @{CommandLine="cmd.exe /c whoami > C:\\Windows\\Temp\\who.txt"} -r:srv01.domain.local
```

Αυτή η προσέγγιση είναι χρήσιμη όταν:

- Η καταγραφή του PowerShell παρακολουθείται στενά.
- Θέλετε **μεταφορά WinRM** , αλλά όχι μια κλασική ροή εργασιών απομακρυσμένης διαχείρισης PS.
- Δημιουργείτε ή χρησιμοποιείτε προσαρμοσμένα εργαλεία γύρω από το αντικείμενο COM **`WSMan.Automation`** .

## <span class="translation-source-anchor" id="ntlm-relay-to-winrm-ws-man"></span>Αναμετάδοση NTLM στο WinRM (WS-Man)

Όταν η αναμετάδοση SMB αποκλείεται μέσω υπογραφής και η αναμετάδοση LDAP είναι περιορισμένη, το **WS-Man/WinRM** μπορεί να παραμένει ελκυστικός στόχος αναμετάδοσης. Οι σύγχρονες εκδόσεις του `ntlmrelayx.py` περιλαμβάνουν **διακομιστές αναμετάδοσης WinRM** και μπορούν να αναμεταδίδουν σε στόχους **`wsman://`** ή **`winrms://`** .

```bash
# Relay to HTTP WinRM
ntlmrelayx.py -t wsman://srv01.domain.local --no-smb-server -smb2support

# Relay to HTTPS WinRM
ntlmrelayx.py -t winrms://srv01.domain.local --no-smb-server -smb2support
```

Δύο πρακτικές επισημάνσεις:

- Η αναμετάδοση είναι πιο χρήσιμη όταν ο στόχος δέχεται **NTLM** και η αναμεταδιδόμενη αρχή επιτρέπεται να χρησιμοποιεί WinRM.
- Ο πρόσφατος κώδικας του Impacket χειρίζεται ειδικά αιτήματα **`WSMANIDENTIFY: unauthenticated`** , ώστε οι ανιχνεύσεις τύπου `Test-WSMan` να μη διακόπτουν τη ροή αναμετάδοσης.

Για περιορισμούς πολλαπλών αναπηδήσεων αφού αποκτήσετε την πρώτη συνεδρία WinRM, ανατρέξτε στα εξής:

{{#ref}}
../active-directory-methodology/kerberos-double-hop-problem.md
{{#endref}}

## <span class="translation-source-anchor" id="opsec-and-detection-notes"></span>Σημειώσεις για το OPSEC και τον εντοπισμό

- Η **διαδραστική απομακρυσμένη διαχείριση PowerShell** συνήθως δημιουργεί το **`wsmprovhost.exe`** στον στόχο.
- Το **`winrs.exe`** συνήθως δημιουργεί το **`winrshost.exe`** και στη συνέχεια την ζητούμενη θυγατρική διεργασία.
- Τα προσαρμοσμένα τελικά σημεία **JEA** ενδέχεται να εκτελούν ενέργειες ως εικονικοί λογαριασμοί **`WinRM_VA_*`** ή ως διαμορφωμένος **gMSA**, γεγονός που αλλάζει τόσο τα δεδομένα τηλεμετρίας όσο και τη συμπεριφορά δεύτερης αναπήδησης σε σύγκριση με ένα κέλυφος στο περιβάλλον ενός κανονικού χρήστη.<sup>[[1]](#references)</sup>
- Αναμένετε τηλεμετρία **σύνδεσης δικτύου** , συμβάντα υπηρεσίας WinRM και καταγραφή λειτουργιών/μπλοκ σεναρίων του PowerShell, αν χρησιμοποιείτε PSRP αντί για απλό `cmd.exe`.
- Αν χρειάζεστε μόνο μία εντολή, το `winrs.exe` ή η εκτέλεση WinRM μίας εντολής ενδέχεται να είναι πιο διακριτικά από μια διαδραστική συνεδρία απομακρυσμένης διαχείρισης μεγάλης διάρκειας.
- Αν είναι διαθέσιμο το Kerberos, προτιμήστε **FQDN + Kerberos** αντί για IP + NTLM, για να μειώσετε τόσο τα προβλήματα εμπιστοσύνης όσο και τις άβολες αλλαγές του `TrustedHosts` στην πλευρά του προγράμματος-πελάτη.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Microsoft: Ζητήματα ασφάλειας του JEA](https://learn.microsoft.com/en-us/powershell/scripting/security/remoting/jea/security-considerations?view=powershell-7.6)
- [2] [Αρχείο README του pypsrp](https://github.com/jborean93/pypsrp)
- [3] [Microsoft: Σφάλμα `0x80090322` κατά τη σύνδεση του PowerShell σε απομακρυσμένο διακομιστή μέσω WinRM](https://learn.microsoft.com/en-us/troubleshoot/windows-server/system-management-components/error-0x80090322-when-connecting-powershell-to-remote-server-via-winrm)


{{#include ../../banners/hacktricks-training.md}}
