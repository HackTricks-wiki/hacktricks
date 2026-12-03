# <span class="translation-source-anchor" id="checklist---local-windows-privilege-escalation"></span>Λίστα ελέγχου - Κλιμάκωση προνομίων σε τοπικά Windows

{{#include ../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="best-tool-to-look-for-windows-local-privilege-escalation-vectors-winpeas"></span>**Καλύτερο εργαλείο για την αναζήτηση διανυσμάτων τοπικής κλιμάκωσης προνομίων στα Windows:** [**WinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/winPEAS)

### <span class="translation-source-anchor" id="system-info"></span>[Πληροφορίες συστήματος](windows-local-privilege-escalation/index.html#system-info)

- [ ] Λήψη [**πληροφοριών συστήματος**](windows-local-privilege-escalation/index.html#system-info)
- [ ] Αναζήτηση για **ευπάθειες πυρήνα** [**με χρήση σεναρίων**](windows-local-privilege-escalation/index.html#version-exploits)
- [ ] Χρήση του **Google για αναζήτηση** ευπαθειών **πυρήνα**
- [ ] Χρήση του **searchsploit για αναζήτηση** ευπαθειών **πυρήνα**
- [ ] Υπάρχουν ενδιαφέρουσες πληροφορίες στις [**μεταβλητές περιβάλλοντος**](windows-local-privilege-escalation/index.html#environment);
- [ ] Υπάρχουν κωδικοί πρόσβασης στο [**ιστορικό του PowerShell**](windows-local-privilege-escalation/index.html#powershell-history);
- [ ] Υπάρχουν ενδιαφέρουσες πληροφορίες στις [**ρυθμίσεις Internet**](windows-local-privilege-escalation/index.html#internet-settings);
- [ ] [**Μονάδες δίσκου**](windows-local-privilege-escalation/index.html#drives);
- [ ] [**Εκμετάλλευση WSUS**](windows-local-privilege-escalation/index.html#wsus);
- [ ] [**Αυτόματοι ενημερωτές τρίτων πρακτόρων / κατάχρηση IPC**](windows-local-privilege-escalation/abusing-auto-updaters-and-ipc.md)
- [ ] [**AlwaysInstallElevated**](windows-local-privilege-escalation/index.html#alwaysinstallelevated);

### <span class="translation-source-anchor" id="loggingav-enumeration"></span>[Έλεγχος καταγραφής/AV](windows-local-privilege-escalation/index.html#enumeration)

- [ ] Έλεγχος των ρυθμίσεων [**ελέγχου** ](windows-local-privilege-escalation/index.html#audit-settings)και [**WEF** ](windows-local-privilege-escalation/index.html#wef)
- [ ] Έλεγχος του [**LAPS**](windows-local-privilege-escalation/index.html#laps)
- [ ] Έλεγχος αν το [**WDigest** ](windows-local-privilege-escalation/index.html#wdigest)είναι ενεργό
- [ ] [**Προστασία LSA**](windows-local-privilege-escalation/index.html#lsa-protection);
- [ ] [**Φύλαξη διαπιστευτηρίων**](windows-local-privilege-escalation/index.html#credentials-guard)[;](windows-local-privilege-escalation/index.html#cached-credentials)
- [ ] [**Αποθηκευμένα διαπιστευτήρια**](windows-local-privilege-escalation/index.html#cached-credentials);
- [ ] Έλεγχος αν υπάρχει κάποιο [**AV**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/windows-av-bypass/README.md)
- [ ] [**Πολιτική AppLocker**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/README.md#applocker-policy);
- [ ] [**UAC**](https://github.com/carlospolop/hacktricks/blob/master/windows-hardening/authentication-credentials-uac-and-efs/uac-user-account-control/README.md)
- [ ] [**Προστασία διαχειριστή / αθόρυβη ανύψωση μέσω UIAccess**](windows-local-privilege-escalation/uiaccess-admin-protection-bypass.md)?<sup>[[1]](#references)</sup>
- [ ] [**Διάδοση μητρώου προσβασιμότητας Secure Desktop (RegPwn)**](windows-local-privilege-escalation/secure-desktop-accessibility-registry-propagation-regpwn.md)?<sup>[[2]](#references)</sup>
- [ ] [**Προνόμια χρήστη**](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Έλεγχος [**των τρεχόντων** **προνομίων** χρήστη](windows-local-privilege-escalation/index.html#users-and-groups)
- [ ] Είστε [**μέλος κάποιας προνομιούχας ομάδας**](windows-local-privilege-escalation/index.html#privileged-groups);
- [ ] Ελέγξτε αν αυτά τα [προνόμια υπάρχουν στο τρέχον διακριτικό πρόσβασης](windows-local-privilege-escalation/access-tokens.md), ακόμη κι αν εμφανίζονται ως **Απενεργοποιημένα**: **SeImpersonatePrivilege, SeAssignPrimaryPrivilege, SeTcbPrivilege, SeBackupPrivilege, SeRestorePrivilege, SeCreateTokenPrivilege, SeLoadDriverPrivilege, SeTakeOwnershipPrivilege, SeDebugPrivilege**. Ένα απενεργοποιημένο προνόμιο μπορεί να ενεργοποιηθεί μόνο αν υπάρχει ήδη στο διακριτικό πρόσβασης.<sup>[[3]](#references)[[4]](#references)</sup>
- [ ] Ελέγξτε για το [**SeManageVolumePrivilege**](windows-local-privilege-escalation/semanagevolume-perform-volume-maintenance-tasks.md) ως δικαίωμα συντήρησης τόμου. Από μόνο του δεν παρέχει πρόσβαση ανάγνωσης ακατέργαστου τόμου· το άνοιγμα ενός δίσκου ή τόμου έχει επίσης ξεχωριστές απαιτήσεις πρόσβασης.<sup>[[5]](#references)[[6]](#references)</sup>
- [ ] [**Συνεδρίες χρηστών**](windows-local-privilege-escalation/index.html#logged-users-sessions);
- [ ] Έλεγχος[ **των αρχικών καταλόγων χρηστών**](windows-local-privilege-escalation/index.html#home-folders) (πρόσβαση;)
- [ ] Έλεγχος [**πολιτικής κωδικών πρόσβασης**](windows-local-privilege-escalation/index.html#password-policy)
- [ ] Τι υπάρχει[ **στο πρόχειρο**](windows-local-privilege-escalation/index.html#get-the-content-of-the-clipboard);

### <span class="translation-source-anchor" id="network"></span>[Δίκτυο](windows-local-privilege-escalation/index.html#network)

- [ ] Έλεγχος **των τρεχουσών** [**πληροφοριών** **δικτύου**](windows-local-privilege-escalation/index.html#network)
- [ ] Έλεγχος **κρυφών τοπικών υπηρεσιών** στις οποίες δεν επιτρέπεται πρόσβαση από έξω

### <span class="translation-source-anchor" id="running-processes"></span>[Εκτελούμενες διεργασίες](windows-local-privilege-escalation/index.html#running-processes)

- [ ] Δικαιώματα [**αρχείων και φακέλων**](windows-local-privilege-escalation/index.html#file-and-folder-permissions) για τα δυαδικά αρχεία διεργασιών
- [ ] [**Ανάκτηση κωδικών πρόσβασης από τη μνήμη**](windows-local-privilege-escalation/index.html#memory-password-mining)
- [ ] [**Μη ασφαλείς εφαρμογές γραφικού περιβάλλοντος**](windows-local-privilege-escalation/index.html#insecure-gui-apps)
- [ ] Υποκλοπή διαπιστευτηρίων με **ενδιαφέρουσες διεργασίες** μέσω του `ProcDump.exe`; (firefox, chrome κ.λπ.)

### <span class="translation-source-anchor" id="services"></span>[Υπηρεσίες](windows-local-privilege-escalation/index.html#services)

- [ ] [Μπορείτε να **τροποποιήσετε κάποια υπηρεσία**;](windows-local-privilege-escalation/index.html#permissions)
- [ ] [Μπορείτε να **τροποποιήσετε** το **δυαδικό αρχείο** που **εκτελείται** από οποιαδήποτε **υπηρεσία**;](windows-local-privilege-escalation/index.html#modify-service-binary-path)
- [ ] [Μπορείτε να **τροποποιήσετε** το **μητρώο** οποιασδήποτε **υπηρεσίας**;](windows-local-privilege-escalation/index.html#services-registry-modify-permissions)
- [ ] [Μπορείτε να εκμεταλλευτείτε τη **διαδρομή** οποιουδήποτε **δυαδικού αρχείου υπηρεσίας χωρίς εισαγωγικά**;](windows-local-privilege-escalation/index.html#unquoted-service-paths)
- [ ] [Ενεργοποιητές υπηρεσιών: απαριθμήστε και ενεργοποιήστε προνομιούχες υπηρεσίες](windows-local-privilege-escalation/service-triggers.md)

### <span class="translation-source-anchor" id="applications"></span>[**Εφαρμογές**](windows-local-privilege-escalation/index.html#applications)

- [ ] **Δικαιώματα εγγραφής** [**σε εγκατεστημένες εφαρμογές**](windows-local-privilege-escalation/index.html#write-permissions)
- [ ] [**Εφαρμογές εκκίνησης**](windows-local-privilege-escalation/index.html#run-at-startup)
- [ ] **Ευάλωτα** [**προγράμματα οδήγησης**](windows-local-privilege-escalation/index.html#drivers)

### <span class="translation-source-anchor" id="dll-hijacking"></span>[Παραβίαση φόρτωσης DLL](windows-local-privilege-escalation/index.html#path-dll-hijacking)

- [ ] Μπορείτε να **εγγράψετε αρχεία σε οποιονδήποτε φάκελο μέσα στο PATH**;
- [ ] Υπάρχει κάποιο γνωστό δυαδικό αρχείο υπηρεσίας που **προσπαθεί να φορτώσει κάποιο ανύπαρκτο DLL**;
- [ ] Μπορείτε να **εγγράψετε αρχεία** σε οποιονδήποτε **φάκελο δυαδικών αρχείων**;

### <span class="translation-source-anchor" id="network-1"></span>[Δίκτυο](windows-local-privilege-escalation/index.html#network)

- [ ] Απαριθμήστε το δίκτυο (κοινόχρηστους πόρους, διεπαφές, διαδρομές, γειτονικούς κόμβους, ...)
- [ ] Εξετάστε ιδιαίτερα τις υπηρεσίες δικτύου που ακούν σε τοπικό υπολογιστή (127.0.0.1)

### <span class="translation-source-anchor" id="windows-credentials"></span>[Διαπιστευτήρια Windows](windows-local-privilege-escalation/index.html#windows-credentials)

- [ ] [**Winlogon** ](windows-local-privilege-escalation/index.html#winlogon-credentials)διαπιστευτήρια
- [ ] Διαπιστευτήρια [**Windows Vault**](windows-local-privilege-escalation/index.html#credentials-manager-windows-vault) που θα μπορούσατε να χρησιμοποιήσετε;
- [ ] Ενδιαφέροντα [**διαπιστευτήρια DPAPI**](windows-local-privilege-escalation/index.html#dpapi);
- [ ] Κωδικοί πρόσβασης αποθηκευμένων [**δικτύων Wi‑Fi**](windows-local-privilege-escalation/index.html#wifi);
- [ ] Ενδιαφέρουσες πληροφορίες σε [**αποθηκευμένες συνδέσεις RDP**](windows-local-privilege-escalation/index.html#saved-rdp-connections);
- [ ] Κωδικοί πρόσβασης σε [**εντολές που εκτελέστηκαν πρόσφατα**](windows-local-privilege-escalation/index.html#recently-run-commands);
- [ ] Κωδικοί πρόσβασης στο [**Διαχειριστή διαπιστευτηρίων Απομακρυσμένης επιφάνειας εργασίας**](windows-local-privilege-escalation/index.html#remote-desktop-credential-manager);
- [ ] Υπάρχει το [**AppCmd.exe** ;](windows-local-privilege-escalation/index.html#appcmd-exe) Διαπιστευτήρια;
- [ ] [**SCClient.exe**](windows-local-privilege-escalation/index.html#scclient-sccm); φόρτωση DLL μέσω πλευρικής φόρτωσης;

### <span class="translation-source-anchor" id="files-and-registry-credentials"></span>[Αρχεία και μητρώο (διαπιστευτήρια)](windows-local-privilege-escalation/index.html#files-and-registry-credentials)

- [ ] **Putty:** [**διαπιστευτήρια**](windows-local-privilege-escalation/index.html#putty-creds) **και** [**κλειδιά κεντρικών υπολογιστών SSH**](windows-local-privilege-escalation/index.html#putty-ssh-host-keys)
- [ ] [**Κλειδιά SSH στο μητρώο**](windows-local-privilege-escalation/index.html#ssh-keys-in-registry);
- [ ] Κωδικοί πρόσβασης σε [**αρχεία αυτόματης εγκατάστασης**](windows-local-privilege-escalation/index.html#unattended-files);
- [ ] Υπάρχει αντίγραφο ασφαλείας των [**SAM & SYSTEM**](windows-local-privilege-escalation/index.html#sam-and-system-backups);
- [ ] Εάν επιτρέπεται ανεξάρτητα η πρόσβαση σε λαβή ακατέργαστου τόμου με δικαίωμα ανάγνωσης, αξιολογήστε την πιθανή έκθεση των `SAM`, `SYSTEM`, υλικού DPAPI και `MachineKeys`· μην συμπεραίνετε ότι υπάρχει αυτή η πρόσβαση μόνο από το **SeManageVolumePrivilege** .<sup>[[5]](#references)</sup>
- [ ] [**Διαπιστευτήρια cloud**](windows-local-privilege-escalation/index.html#cloud-credentials);
- [ ] Αρχείο [**McAfee SiteList.xml**](windows-local-privilege-escalation/index.html#mcafee-sitelist.xml);
- [ ] [**Αποθηκευμένος προσωρινά κωδικός GPP**](windows-local-privilege-escalation/index.html#cached-gpp-pasword);
- [ ] Κωδικός πρόσβασης στο [**αρχείο ρυθμίσεων Web του IIS**](windows-local-privilege-escalation/index.html#iis-web-config);
- [ ] Ενδιαφέρουσες πληροφορίες στα [**αρχεία καταγραφής** **ιστού**](windows-local-privilege-escalation/index.html#logs);
- [ ] Θέλετε να [**ζητήσετε διαπιστευτήρια**](windows-local-privilege-escalation/index.html#ask-for-credentials) από τον χρήστη;
- [ ] Ενδιαφέροντα [**αρχεία στον Κάδο Ανακύκλωσης**](windows-local-privilege-escalation/index.html#credentials-in-the-recyclebin);
- [ ] Άλλο [**μητρώο που περιέχει διαπιστευτήρια**](windows-local-privilege-escalation/index.html#inside-the-registry);
- [ ] Μέσα στα [**δεδομένα του προγράμματος περιήγησης**](windows-local-privilege-escalation/index.html#browsers-history) (βάσεις δεδομένων, ιστορικό, σελιδοδείκτες, ...);
- [ ] [**Γενική αναζήτηση κωδικών πρόσβασης**](windows-local-privilege-escalation/index.html#generic-password-search-in-files-and-registry) σε αρχεία και στο μητρώο
- [ ] [**Εργαλεία**](windows-local-privilege-escalation/index.html#tools-that-search-for-passwords) για αυτόματη αναζήτηση κωδικών πρόσβασης

### <span class="translation-source-anchor" id="leaked-handlers"></span>[Διαρροές λαβών](windows-local-privilege-escalation/index.html#leaked-handlers)

- [ ] Έχετε πρόσβαση σε κάποια λαβή διεργασίας που εκτελείται από διαχειριστή;

### <span class="translation-source-anchor" id="pipe-client-impersonation"></span>[Πλαστοπροσωπία πελάτη διοχέτευσης](windows-local-privilege-escalation/index.html#named-pipe-client-impersonation)

- [ ] Ελέγξτε αν μπορείτε να το εκμεταλλευτείτε



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Project Zero - Παράκαμψη της προστασίας διαχειριστή μέσω κατάχρησης της πρόσβασης UI](https://projectzero.google/2026/02/windows-administrator-protection.html)
- [2] [MDSec - RIP RegPwn](https://www.mdsec.co.uk/2026/03/rip-regpwn/)
- [3] [Microsoft - Δικαιώματα](https://learn.microsoft.com/en-us/windows/win32/secauthz/privileges)
- [4] [Microsoft - Αλλαγή δικαιωμάτων σε ένα διακριτικό πρόσβασης](https://learn.microsoft.com/en-us/windows/win32/secbp/changing-privileges-in-a-token)
- [5] [Microsoft - CreateFile για φυσικούς δίσκους και τόμους](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilea#physical-disks-and-volumes)
- [6] [Microsoft - Διαχείριση δικαιωμάτων σε ένα σύστημα αρχείων](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/privileges)
{{#include ../banners/hacktricks-training.md}}
