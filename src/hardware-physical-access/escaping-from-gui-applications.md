# <span class="translation-source-anchor" id="escaping-from-kiosks"></span>Διαφυγή από KIOSKs

{{#include ../banners/hacktricks-training.md}}

---

## <span class="translation-source-anchor" id="check-physical-device"></span>Έλεγχος φυσικής συσκευής

| Στοιχείο     | Ενέργεια                                                           |
| ------------ | ------------------------------------------------------------------ |
| Κουμπί λειτουργίας | Η απενεργοποίηση και η εκ νέου ενεργοποίηση της συσκευής μπορεί να εμφανίσει την οθόνη εκκίνησης |
| Καλώδιο τροφοδοσίας  | Ελέγξτε αν η συσκευή επανεκκινείται όταν διακοπεί στιγμιαία η τροφοδοσία |
| Θύρες USB    | Συνδέστε φυσικό πληκτρολόγιο με περισσότερες συντομεύσεις          |
| Ethernet     | Η σάρωση δικτύου ή η υποκλοπή κίνησης μπορεί να επιτρέψει περαιτέρω εκμετάλλευση |

## <span class="translation-source-anchor" id="check-for-possible-actions-inside-the-gui-application"></span>Έλεγχος πιθανών ενεργειών μέσα στην εφαρμογή GUI

Οι **Κοινές επιλογές διαλόγου** είναι επιλογές όπως **αποθήκευση αρχείου**, **άνοιγμα αρχείου**, επιλογή γραμματοσειράς, χρώματος... Οι περισσότερες από αυτές **προσφέρουν πλήρη λειτουργικότητα του Explorer**. Αυτό σημαίνει ότι θα μπορείτε να αποκτήσετε πρόσβαση στις λειτουργίες του Explorer, αν μπορείτε να αποκτήσετε πρόσβαση σε αυτές τις επιλογές:

- Κλείσιμο/Κλείσιμο ως
- Άνοιγμα/Άνοιγμα με
- Εκτύπωση
- Εξαγωγή/Εισαγωγή
- Αναζήτηση
- Σάρωση

Θα πρέπει να ελέγξετε αν μπορείτε να:

- Τροποποιήσετε ή να δημιουργήσετε νέα αρχεία
- Δημιουργήσετε συμβολικούς συνδέσμους
- Αποκτήσετε πρόσβαση σε περιορισμένες περιοχές
- Εκτελέσετε άλλες εφαρμογές

### <span class="translation-source-anchor" id="command-execution"></span>Εκτέλεση εντολών

Ίσως **χρησιμοποιώντας μια επιλογή `Open with`** να μπορείτε να ανοίξετε/εκτελέσετε κάποιο είδος κελύφους.

#### Windows

Για παράδειγμα _cmd.exe, command.com, Powershell/Powershell ISE, mmc.exe, at.exe, taskschd.msc..._ βρείτε περισσότερα εκτελέσιμα αρχεία που μπορούν να χρησιμοποιηθούν για την εκτέλεση εντολών (και την εκτέλεση απροσδόκητων ενεργειών) εδώ: [https://lolbas-project.github.io/](https://lolbas-project.github.io)

#### \*NIX \_\_

_bash, sh, zsh..._ Περισσότερα εδώ: [https://gtfobins.github.io/](https://gtfobins.github.io)

## Windows

### <span class="translation-source-anchor" id="bypassing-path-restrictions"></span>Παράκαμψη περιορισμών διαδρομών

- **Μεταβλητές περιβάλλοντος**: Υπάρχουν πολλές μεταβλητές περιβάλλοντος που δείχνουν σε κάποια διαδρομή
- **Άλλα πρωτόκολλα**: _about:, data:, ftp:, file:, mailto:, news:, res:, telnet:, view-source:_
- **Συμβολικοί σύνδεσμοι**
- **Συντομεύσεις**: CTRL+N (άνοιγμα νέας συνεδρίας), CTRL+R (Εκτέλεση εντολών), CTRL+SHIFT+ESC (Διαχείριση εργασιών), Windows+E (άνοιγμα του Explorer), CTRL-B, CTRL-I (Αγαπημένα), CTRL-H (Ιστορικό), CTRL-L, CTRL-O (Διάλογος Αρχείου/Άνοιγμα), CTRL-P (Διάλογος Εκτύπωσης), CTRL-S (Αποθήκευση ως)
  - Κρυφό μενού διαχείρισης: CTRL-ALT-F8, CTRL-ESC-F9
- **URI κελύφους**: _shell:Administrative Tools, shell:DocumentsLibrary, shell:Librariesshell:UserProfiles, shell:Personal, shell:SearchHomeFolder, shell:Systemshell:NetworkPlacesFolder, shell:SendTo, shell:UsersProfiles, shell:Common Administrative Tools, shell:MyComputerFolder, shell:InternetFolder_
- **Διαδρομές UNC**: Διαδρομές για σύνδεση σε κοινόχρηστους φακέλους. Θα πρέπει να προσπαθήσετε να συνδεθείτε στο C$ του τοπικού μηχανήματος ("\\\127.0.0.1\c$\Windows\System32")
  - **Περισσότερες διαδρομές UNC:**

| UNC                       | UNC            | UNC                  |
| ------------------------- | -------------- | -------------------- |
| %ALLUSERSPROFILE%         | %APPDATA%      | %CommonProgramFiles% |
| %COMMONPROGRAMFILES(x86)% | %COMPUTERNAME% | %COMSPEC%            |
| %HOMEDRIVE%               | %HOMEPATH%     | %LOCALAPPDATA%       |
| %LOGONSERVER%             | %PATH%         | %PATHEXT%            |
| %ProgramData%             | %ProgramFiles% | %ProgramFiles(x86)%  |
| %PROMPT%                  | %PSModulePath% | %Public%             |
| %SYSTEMDRIVE%             | %SYSTEMROOT%   | %TEMP%               |
| %TMP%                     | %USERDOMAIN%   | %USERNAME%           |
| %USERPROFILE%             | %WINDIR%       |                      |

### <span class="translation-source-anchor" id="restricted-desktop-breakouts-citrixrdsvdi"></span>Διαφυγές από περιορισμένη επιφάνεια εργασίας (Citrix/RDS/VDI)

- **Μετάβαση μέσω πλαισίων διαλόγου**: Χρησιμοποιήστε τα πλαίσια διαλόγου *Άνοιγμα/Αποθήκευση/Εκτύπωση σε αρχείο* ως μια ελαφριά έκδοση του Explorer. Δοκιμάστε `*.*` / `*.exe` στο πεδίο ονόματος αρχείου, κάντε δεξί κλικ σε φακέλους για **Άνοιγμα σε νέο παράθυρο** και χρησιμοποιήστε **Ιδιότητες → Άνοιγμα θέσης αρχείου** για να διευρύνετε την πλοήγηση.<sup>[[1]](#references)</sup>
- **Δημιουργία διαδρομών εκτέλεσης από πλαίσια διαλόγου**: Δημιουργήστε ένα νέο αρχείο και μετονομάστε το σε `.CMD` ή `.BAT`, ή δημιουργήστε μια συντόμευση που δείχνει στο `%WINDIR%\System32` (ή σε ένα συγκεκριμένο εκτελέσιμο αρχείο όπως το `%WINDIR%\System32\cmd.exe`).
- **Μεταβάσεις για την εκκίνηση κελύφους**: Αν μπορείτε να περιηγηθείτε στο `cmd.exe`, δοκιμάστε να **σύρετε και να αποθέσετε** οποιοδήποτε αρχείο επάνω του για να εκκινήσετε μια γραμμή εντολών. Αν είναι προσβάσιμη η Διαχείριση εργασιών (`CTRL+SHIFT+ESC`), χρησιμοποιήστε την επιλογή **Εκτέλεση νέας εργασίας**.
- **Παράκαμψη του Task Scheduler**: Αν τα διαδραστικά κελύφη είναι αποκλεισμένα, αλλά επιτρέπεται ο προγραμματισμός εργασιών, δημιουργήστε μια εργασία για την εκτέλεση του `cmd.exe` (GUI `taskschd.msc` ή `schtasks.exe`).
- **Αδύναμες λίστες επιτρεπόμενων**: Αν η εκτέλεση επιτρέπεται βάσει **ονόματος αρχείου/επέκτασης**, μετονομάστε το payload σε επιτρεπόμενο όνομα. Αν επιτρέπεται βάσει **καταλόγου**, αντιγράψτε το payload σε έναν επιτρεπόμενο φάκελο προγραμμάτων και εκτελέστε το από εκεί.
- **Εύρεση διαδρομών εγγραφής για προσωρινή αποθήκευση**: Ξεκινήστε από το `%TEMP%` και απαριθμήστε φακέλους στους οποίους επιτρέπεται η εγγραφή με το Sysinternals AccessChk.

```cmd
echo %TEMP%
accesschk.exe -uwdqs Users c:\
accesschk.exe -uwdqs "Authenticated Users" c:\
```

- **Επόμενο βήμα**: Αν αποκτήσετε ένα shell, συνεχίστε με τη λίστα ελέγχου Windows LPE:
{{#ref}}
../windows-hardening/checklist-windows-privilege-escalation.md
{{#endref}}

### <span class="translation-source-anchor" id="download-your-binaries"></span>Κατεβάστε τα δυαδικά αρχεία σας

Console: [https://sourceforge.net/projects/console/](https://sourceforge.net/projects/console/)\
Explorer: [https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/](https://sourceforge.net/projects/explorerplus/files/Explorer%2B%2B/)\
Επεξεργαστής μητρώου: [https://sourceforge.net/projects/uberregedit/](https://sourceforge.net/projects/uberregedit/)

### <span class="translation-source-anchor" id="accessing-filesystem-from-the-browser"></span>Πρόσβαση στο σύστημα αρχείων από το πρόγραμμα περιήγησης

| PATH                | PATH              | PATH               | PATH                |
| ------------------- | ----------------- | ------------------ | ------------------- |
| File:/C:/windows    | File:/C:/windows/ | File:/C:/windows\\ | File:/C:\windows    |
| File:/C:\windows\\  | File:/C:\windows/ | File://C:/windows  | File://C:/windows/  |
| File://C:/windows\\ | File://C:\windows | File://C:\windows/ | File://C:\windows\\ |
| C:/windows          | C:/windows/       | C:/windows\\       | C:\windows          |
| C:\windows\\        | C:\windows/       | %WINDIR%           | %TMP%               |
| %TEMP%              | %SYSTEMDRIVE%     | %SYSTEMROOT%       | %APPDATA%           |
| %HOMEDRIVE%         | %HOMESHARE        |                    | <p><br></p>         |

### <span class="translation-source-anchor" id="shortcuts"></span>Συντομεύσεις

- Sticky Keys – Πατήστε SHIFT 5 φορές
- Mouse Keys – SHIFT+ALT+NUMLOCK
- Υψηλή αντίθεση – SHIFT+ALT+PRINTSCN
- Toggle Keys – Κρατήστε πατημένο το NUMLOCK για 5 δευτερόλεπτα
- Filter Keys – Κρατήστε πατημένο το δεξί SHIFT για 12 δευτερόλεπτα
- WINDOWS+F1 – Αναζήτηση Windows
- WINDOWS+D – Εμφάνιση επιφάνειας εργασίας
- WINDOWS+E – Εκκίνηση της Εξερεύνησης των Windows
- WINDOWS+R – Εκτέλεση
- WINDOWS+U – Κέντρο διευκόλυνσης πρόσβασης
- WINDOWS+F – Αναζήτηση
- SHIFT+F10 – Μενού περιβάλλοντος
- CTRL+SHIFT+ESC – Διαχείριση εργασιών
- CTRL+ALT+DEL – Οθόνη εκκίνησης σε νεότερες εκδόσεις των Windows
- F1 – Βοήθεια F3 – Αναζήτηση
- F6 – Γραμμή διευθύνσεων
- F11 – Εναλλαγή πλήρους οθόνης στον Internet Explorer
- CTRL+H – Ιστορικό του Internet Explorer
- CTRL+T – Internet Explorer – Νέα καρτέλα
- CTRL+N – Internet Explorer – Νέα σελίδα
- CTRL+O – Άνοιγμα αρχείου
- CTRL+S – Αποθήκευση CTRL+N – Νέα σύνδεση RDP / Citrix

### <span class="translation-source-anchor" id="swipes"></span>Σαρώσεις

- Σύρετε από την αριστερή πλευρά προς τα δεξιά για να δείτε όλα τα ανοιχτά παράθυρα, ελαχιστοποιώντας την εφαρμογή KIOSK και αποκτώντας απευθείας πρόσβαση σε ολόκληρο το λειτουργικό σύστημα·
- Σύρετε από τη δεξιά πλευρά προς τα αριστερά για να ανοίξετε το Κέντρο ενεργειών, ελαχιστοποιώντας την εφαρμογή KIOSK και αποκτώντας απευθείας πρόσβαση σε ολόκληρο το λειτουργικό σύστημα·
- Σύρετε από το επάνω άκρο για να εμφανιστεί η γραμμή τίτλου μιας εφαρμογής που έχει ανοίξει σε λειτουργία πλήρους οθόνης·
- Σύρετε προς τα πάνω από το κάτω μέρος για να εμφανιστεί η γραμμή εργασιών σε μια εφαρμογή πλήρους οθόνης.

### <span class="translation-source-anchor" id="internet-explorer-tricks"></span>Κόλπα του Internet Explorer

#### <span class="translation-source-anchor" id="image-toolbar"></span>«Γραμμή εργαλείων εικόνας»

Είναι μια γραμμή εργαλείων που εμφανίζεται επάνω αριστερά σε μια εικόνα όταν κάνετε κλικ σε αυτήν. Θα μπορείτε να αποθηκεύσετε, να εκτυπώσετε, να στείλετε με email και να ανοίξετε τον φάκελο «Οι εικόνες μου» στην Εξερεύνηση. Το Kiosk πρέπει να χρησιμοποιεί τον Internet Explorer.

#### <span class="translation-source-anchor" id="shell-protocol"></span>Πρωτόκολλο Shell

Πληκτρολογήστε αυτές τις διευθύνσεις URL για να εμφανιστεί μια προβολή της Εξερεύνησης:

- `shell:Administrative Tools`
- `shell:DocumentsLibrary`
- `shell:Libraries`
- `shell:UserProfiles`
- `shell:Personal`
- `shell:SearchHomeFolder`
- `shell:NetworkPlacesFolder`
- `shell:SendTo`
- `shell:UserProfiles`
- `shell:Common Administrative Tools`
- `shell:MyComputerFolder`
- `shell:InternetFolder`
- `Shell:Profile`
- `Shell:ProgramFiles`
- `Shell:System`
- `Shell:ControlPanelFolder`
- `Shell:Windows`
- `shell:::{21EC2020-3AEA-1069-A2DD-08002B30309D}` --> Πίνακας Ελέγχου
- `shell:::{20D04FE0-3AEA-1069-A2D8-08002B30309D}` --> Ο Υπολογιστής μου
- `shell:::{{208D2C60-3AEA-1069-A2D7-08002B30309D}}` --> Οι θέσεις δικτύου μου
- `shell:::{871C5380-42A0-1069-A2EA-08002B30309D}` --> Internet Explorer

### <span class="translation-source-anchor" id="show-file-extensions"></span>Εμφάνιση επεκτάσεων αρχείων

Δείτε αυτήν τη σελίδα για περισσότερες πληροφορίες: [https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)<sup>[[7]](#references)</sup>

## <span class="translation-source-anchor" id="browsers-tricks"></span>Κόλπα προγραμμάτων περιήγησης

Αντίγραφα ασφαλείας εκδόσεων iKat:

[http://swin.es/k/](http://swin.es/k/)\
[http://www.ikat.kronicd.net/](http://www.ikat.kronicd.net)

Δημιουργήστε ένα κοινό παράθυρο διαλόγου με JavaScript και αποκτήστε πρόσβαση στην Εξερεύνηση αρχείων: `document.write('<input/type=file>')`<sup>[[2]](#references)</sup>\
Πηγή: https://medium.com/@Rend\_/give-me-a-browser-ill-give-you-a-shell-de19811defa0

## iPad

### <span class="translation-source-anchor" id="gestures-and-bottoms"></span>Χειρονομίες και κουμπιά

- Σύρετε προς τα πάνω με τέσσερα (ή πέντε) δάχτυλα / Πατήστε δύο φορές το κουμπί Home: Για να δείτε την προβολή πολλαπλών εργασιών και να αλλάξετε εφαρμογή
- Σύρετε προς τη μία ή την άλλη κατεύθυνση με τέσσερα ή πέντε δάχτυλα: Για να μεταβείτε στην επόμενη/προηγούμενη εφαρμογή
- Κάντε σύμπτυξη της οθόνης με πέντε δάχτυλα / Πατήστε το κουμπί Home / Σύρετε γρήγορα προς τα πάνω με 1 δάχτυλο από το κάτω μέρος της οθόνης: Για να μεταβείτε στην Αρχική οθόνη
- Σύρετε προς τα πάνω με ένα δάχτυλο από το κάτω μέρος της οθόνης κατά 1-2 ίντσες (αργά): Θα εμφανιστεί το Dock
- Σύρετε προς τα κάτω με 1 δάχτυλο από το επάνω μέρος της οθόνης: Για να δείτε τις ειδοποιήσεις σας
- Σύρετε προς τα κάτω με 1 δάχτυλο από την επάνω δεξιά γωνία της οθόνης: Για να δείτε το κέντρο ελέγχου του iPad Pro
- Σύρετε με 1 δάχτυλο από την αριστερή πλευρά της οθόνης κατά 1-2 ίντσες: Για να δείτε την προβολή «Σήμερα»
- Σύρετε γρήγορα με 1 δάχτυλο από το κέντρο της οθόνης προς τα δεξιά ή τα αριστερά: Για να μεταβείτε στην επόμενη/προηγούμενη εφαρμογή
- Πατήστε παρατεταμένα το κουμπί On/**Off**/Sleep στην επάνω δεξιά γωνία του **iPad +** Μετακινήστε το ρυθμιστικό Slide to **power off** εντελώς προς τα δεξιά: Για να απενεργοποιήσετε τη συσκευή
- Πατήστε το κουμπί On/**Off**/Sleep στην επάνω δεξιά γωνία του **iPad και το κουμπί Home για λίγα δευτερόλεπτα**: Για να επιβάλετε την πλήρη απενεργοποίηση
- Πατήστε γρήγορα το κουμπί On/**Off**/Sleep στην επάνω δεξιά γωνία του **iPad και το κουμπί Home**: Για να τραβήξετε ένα στιγμιότυπο οθόνης, το οποίο θα εμφανιστεί κάτω αριστερά στην οθόνη. Πατήστε και τα δύο κουμπιά ταυτόχρονα για πολύ σύντομο χρονικό διάστημα, καθώς αν τα κρατήσετε πατημένα για λίγα δευτερόλεπτα, θα πραγματοποιηθεί πλήρης απενεργοποίηση.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="shortcuts-1"></span>Συντομεύσεις

Θα χρειαστείτε πληκτρολόγιο iPad ή προσαρμογέα πληκτρολογίου USB. Εδώ εμφανίζονται μόνο οι συντομεύσεις που θα μπορούσαν να βοηθήσουν στην έξοδο από την εφαρμογή.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

| Πλήκτρο | Όνομα          |
| --- | ------------ |
| ⌘   | Command      |
| ⌥   | Option (Alt) |
| ⇧   | Shift        |
| ↩   | Return       |
| ⇥   | Tab          |
| ^   | Control      |
| ←   | Αριστερό βέλος   |
| →   | Δεξί βέλος  |
| ↑   | Πάνω βέλος     |
| ↓   | Κάτω βέλος   |

#### <span class="translation-source-anchor" id="system-shortcuts"></span>Συντομεύσεις συστήματος

Αυτές οι συντομεύσεις αφορούν τις οπτικές ρυθμίσεις και τις ρυθμίσεις ήχου, ανάλογα με τη χρήση του iPad.

| Συντόμευση | Ενέργεια                                                                         |
| -------- | ------------------------------------------------------------------------------ |
| F1       | Μείωση φωτεινότητας οθόνης                                                                    |
| F2       | Αύξηση φωτεινότητας οθόνης                                                                |
| F7       | Μετάβαση στο προηγούμενο τραγούδι                                                                  |
| F8       | Αναπαραγωγή/παύση                                                                     |
| F9       | Παράλειψη τραγουδιού                                                                      |
| F10      | Σίγαση                                                                           |
| F11      | Μείωση έντασης ήχου                                                                |
| F12      | Αύξηση έντασης ήχου                                                                |
| ⌘ Space  | Εμφανίζει μια λίστα με τις διαθέσιμες γλώσσες· για να επιλέξετε μία, πατήστε ξανά το πλήκτρο διαστήματος. |

#### <span class="translation-source-anchor" id="ipad-navigation"></span>Πλοήγηση στο iPad

| Συντόμευση                                           | Ενέργεια                                                  |
| -------------------------------------------------- | ------------------------------------------------------- |
| ⌘H                                                 | Μετάβαση στην Αρχική οθόνη                                              |
| ⌘⇧H (Command-Shift-H)                              | Μετάβαση στην Αρχική οθόνη                                              |
| ⌘ (Space)                                          | Άνοιγμα του Spotlight                                          |
| ⌘⇥ (Command-Tab)                                   | Εμφάνιση των δέκα εφαρμογών που χρησιμοποιήθηκαν πιο πρόσφατα                                 |
| ⌘\~                                                | Μετάβαση στην τελευταία εφαρμογή                                       |
| ⌘⇧3 (Command-Shift-3)                              | Στιγμιότυπο οθόνης (εμφανίζεται κάτω αριστερά για αποθήκευση ή άλλη ενέργεια) |
| ⌘⇧4                                                | Στιγμιότυπο οθόνης και άνοιγμα στο πρόγραμμα επεξεργασίας                    |
| Πατήστε παρατεταμένα το ⌘                                   | Λίστα συντομεύσεων που είναι διαθέσιμες για την εφαρμογή                 |
| ⌘⌥D (Command-Option/Alt-D)                         | Εμφανίζει το Dock                                      |
| ^⌥H (Control-Option-H)                             | Κουμπί Home                                             |
| ^⌥H H (Control-Option-H-H)                         | Εμφάνιση της γραμμής πολλαπλών εργασιών                                      |
| ^⌥I (Control-Option-i)                             | Επιλογέας στοιχείων                                            |
| Escape                                             | Κουμπί επιστροφής                                             |
| → (Δεξί βέλος)                                    | Επόμενο στοιχείο                                               |
| ← (Αριστερό βέλος)                                     | Προηγούμενο στοιχείο                                           |
| ↑↓ (Πάνω βέλος, Κάτω βέλος)                          | Πατήστε ταυτόχρονα το επιλεγμένο στοιχείο                        |
| ⌥ ↓ (Option-Κάτω βέλος)                            | Κύλιση προς τα κάτω                                             |
| ⌥↑ (Option-Πάνω βέλος)                               | Κύλιση προς τα πάνω                                               |
| ⌥← or ⌥→ (Option-Αριστερό βέλος or Option-Δεξί βέλος) | Κύλιση προς τα αριστερά ή τα δεξιά                                    |
| ^⌥S (Control-Option-S)                             | Ενεργοποίηση ή απενεργοποίηση της εκφώνησης VoiceOver                         |
| ⌘⇧⇥ (Command-Shift-Tab)                            | Μετάβαση στην προηγούμενη εφαρμογή                              |
| ⌘⇥ (Command-Tab)                                   | Επιστροφή στην αρχική εφαρμογή                         |
| ←+→, then Option + ← or Option+→                   | Πλοήγηση στο Dock                                   |

#### <span class="translation-source-anchor" id="safari-shortcuts"></span>Συντομεύσεις Safari

| Συντόμευση                | Ενέργεια                                           |
| ----------------------- | ------------------------------------------------ |
| ⌘L (Command-L)          | Άνοιγμα τοποθεσίας                                    |
| ⌘T                      | Άνοιγμα νέας καρτέλας                                   |
| ⌘W                      | Κλείσιμο της τρέχουσας καρτέλας                            |
| ⌘R                      | Ανανέωση της τρέχουσας καρτέλας                          |
| ⌘.                      | Διακοπή φόρτωσης της τρέχουσας καρτέλας                     |
| ^⇥                      | Μετάβαση στην επόμενη καρτέλα                           |
| ^⇧⇥ (Control-Shift-Tab) | Μετάβαση στην προηγούμενη καρτέλα                         |
| ⌘L                      | Επιλογή του πεδίου εισαγωγής κειμένου/URL για τροποποίηση     |
| ⌘⇧T (Command-Shift-T)   | Άνοιγμα της τελευταίας κλειστής καρτέλας (μπορεί να χρησιμοποιηθεί πολλές φορές) |
| ⌘\[                     | Μετάβαση μία σελίδα πίσω στο ιστορικό περιήγησης      |
| ⌘]                      | Μετάβαση μία σελίδα μπροστά στο ιστορικό περιήγησης   |
| ⌘⇧R                     | Ενεργοποίηση της λειτουργίας ανάγνωσης                             |

#### <span class="translation-source-anchor" id="mail-shortcuts"></span>Συντομεύσεις Mail

| Συντόμευση                   | Ενέργεια                       |
| -------------------------- | ---------------------------- |
| ⌘L                         | Άνοιγμα τοποθεσίας                |
| ⌘T                         | Άνοιγμα νέας καρτέλας               |
| ⌘W                         | Κλείσιμο της τρέχουσας καρτέλας        |
| ⌘R                         | Ανανέωση της τρέχουσας καρτέλας      |
| ⌘.                         | Διακοπή φόρτωσης της τρέχουσας καρτέλας |
| ⌘⌥F (Command-Option/Alt-F) | Αναζήτηση στο γραμματοκιβώτιό σας       |

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Διαφυγή από το Citrix και άλλα περιορισμένα περιβάλλοντα επιφάνειας εργασίας](https://www.pentestpartners.com/security-blog/breaking-out-of-citrix-and-other-restricted-desktop-environments/)
- [2] [Δώσε μου ένα πρόγραμμα περιήγησης και θα σου δώσω ένα shell](https://medium.com/@Rend_/give-me-a-browser-ill-give-you-a-shell-de19811defa0)
- [3] [6 χειρονομίες αποκλειστικά για iPad που πρέπει να γνωρίζετε](https://www.macworld.com/article/2975857/6-only-for-ipad-gestures-you-need-to-know.html)
- [4] [Οδηγός συντομεύσεων iPad](https://www.tomsguide.com/us/ipad-shortcuts,news-18205.html)
- [5] [Οι καλύτερες συντομεύσεις πληκτρολογίου για iPad](https://thesweetsetup.com/best-ipad-keyboard-shortcuts/)
- [6] [Συντομεύσεις πληκτρολογίου iPad](http://www.iphonehacks.com/2018/03/ipad-keyboard-shortcuts.html)
- [7] [howtohaven.com - Εμφάνιση επεκτάσεων αρχείων στην Εξερεύνηση των Windows](https://www.howtohaven.com/system/show-file-extensions-in-windows-explorer.shtml)

{{#include ../banners/hacktricks-training.md}}
