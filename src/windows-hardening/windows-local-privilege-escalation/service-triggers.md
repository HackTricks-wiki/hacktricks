# <span class="translation-source-anchor" id="windows-service-triggers-enumeration-and-abuse"></span>Triggers υπηρεσιών Windows: απαρίθμηση και κατάχρηση

{{#include ../../banners/hacktricks-training.md}}

Τα Service Triggers των Windows επιτρέπουν στο Service Control Manager (SCM) να εκκινεί/διακόπτει μια υπηρεσία όταν προκύπτει μια συνθήκη (π.χ., γίνεται διαθέσιμη μια διεύθυνση IP, επιχειρείται σύνδεση σε έναν επώνυμο σωλήνα ή δημοσιεύεται ένα συμβάν ETW). Ακόμη κι αν δεν έχετε δικαιώματα SERVICE_START σε μια υπηρεσία-στόχο, ενδέχεται να μπορείτε να την εκκινήσετε προκαλώντας την ενεργοποίηση του trigger της.<sup>[[1]](#references)</sup>

Αυτή η σελίδα εστιάζει στην απαρίθμηση που διευκολύνει τους επιτιθέμενους και σε εύκολους τρόπους ενεργοποίησης κοινών triggers.

> Συμβουλή: Η εκκίνηση μιας προνομιούχας ενσωματωμένης υπηρεσίας (π.χ., RemoteRegistry, WebClient/WebDAV, EFS) μπορεί να εκθέσει νέους ακροατές RPC/επώνυμων σωλήνων και να ξεκλειδώσει περαιτέρω αλυσίδες κατάχρησης.

## <span class="translation-source-anchor" id="enumerating-service-triggers"></span>Απαρίθμηση Service Triggers

- sc.exe (τοπικά)
  - Εμφάνιση των triggers μιας υπηρεσίας: `sc.exe qtriggerinfo <ServiceName>`
- Μητρώο (τοπικά)
  - Τα triggers βρίσκονται στο: `HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo`
  - Αναδρομική εξαγωγή: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<ServiceName>\TriggerInfo /s`
- Win32 API (τοπικά)
  - Καλέστε το QueryServiceConfig2 με SERVICE_CONFIG_TRIGGER_INFO (8) για να ανακτήσετε το SERVICE_TRIGGER_INFO.
    - Τεκμηρίωση: QueryServiceConfig2[W/A] και SERVICE_TRIGGER/SERVICE_TRIGGER_SPECIFIC_DATA<sup>[[2]](#references)</sup>
- RPC μέσω MS‑SCMR (απομακρυσμένα)
  - Μπορείτε να ζητήσετε πληροφορίες trigger από το SCM απομακρυσμένα μέσω MS‑SCMR. Το Titanis της TrustedSec παρέχει αυτή τη δυνατότητα: `Scm.exe qtriggers`.
  - Το Impacket ορίζει τις δομές στο msrpc MS-SCMR· μπορείτε να υλοποιήσετε ένα απομακρυσμένο ερώτημα χρησιμοποιώντας αυτές.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>
- PowerShell (μαζική απαρίθμηση)
  - Εμφανίστε γρήγορα όλες τις υπηρεσίες που έχουν ένα κλειδί `TriggerInfo`:
    ```powershell
    Get-ChildItem 'HKLM:\SYSTEM\CurrentControlSet\Services' |
      Where-Object { Test-Path "$($_.PSPath)\TriggerInfo" } |
      ForEach-Object { sc.exe qtriggerinfo $_.PSChildName }
    ```
- PowerShell (προγραμματιστικά)
  - Η μονάδα `NtObjectManager` του James Forshaw εκθέτει την `Get-Win32ServiceTrigger` για την ανάλυση μεταδεδομένων ενεργοποίησης χωρίς απόξεση της εξόδου του `sc.exe`.

## <span class="translation-source-anchor" id="high-value-trigger-types-and-how-to-activate-them"></span>Τύποι ενεργοποίησης υψηλής αξίας και τρόπος ενεργοποίησής τους

### <span class="translation-source-anchor" id="network-endpoint-triggers"></span>Ενεργοποιήσεις τελικών σημείων δικτύου

Αυτές εκκινούν μια υπηρεσία όταν ένας client επιχειρεί να επικοινωνήσει με ένα τελικό σημείο IPC. Είναι χρήσιμες για χρήστες με χαμηλά δικαιώματα, επειδή το SCM θα εκκινήσει αυτόματα την υπηρεσία προτού ο client σας μπορέσει πράγματι να συνδεθεί.<sup>[[1]](#references)</sup>

- Ενεργοποίηση μέσω named pipe
  - Συμπεριφορά: Μια απόπειρα σύνδεσης client στο \\.\pipe\<PipeName> προκαλεί την εκκίνηση της υπηρεσίας από το SCM, ώστε να αρχίσει να ακούει.
  - Ενεργοποίηση (PowerShell):
    ```powershell
    $pipe = new-object System.IO.Pipes.NamedPipeClientStream('.', 'PipeNameFromTrigger', [System.IO.Pipes.PipeDirection]::InOut)
    try { $pipe.Connect(1000) } catch {}
    $pipe.Dispose()
    ```
  - Σημείωση για τα εσωτερικά: τα triggers named pipe βασίζονται στο `npsvctrig.sys`, ένα minifilter συστήματος αρχείων που παρακολουθεί τα αιτήματα ανοίγματος για καταχωρισμένα ονόματα pipe-trigger. Γι’ αυτό η απόπειρα ανοίγματος μπορεί να εκκινήσει την υπηρεσία ακόμη και πριν η ίδια η υπηρεσία δημιουργήσει/αρχίσει να ακούει στο pipe.<sup>[[5]](#references)</sup>
  - Δείτε επίσης: Προσωποποίηση πελάτη Named Pipe για κατάχρηση μετά την εκκίνηση.

- Trigger τελικού σημείου RPC (Endpoint Mapper)
  - Συμπεριφορά: Η αναζήτηση στο Endpoint Mapper (EPM, TCP/135) για ένα UUID διεπαφής που σχετίζεται με μια υπηρεσία προκαλεί την εκκίνηση της από το SCM, ώστε να μπορέσει να καταχωρίσει το τελικό σημείο της.
  - Ενεργοποίηση (Impacket):
    ```bash
    # Queries local EPM; replace UUID with the service interface GUID
    python3 rpcdump.py @127.0.0.1 -uuid <INTERFACE-UUID>
    ```

### <span class="translation-source-anchor" id="custom-etw-triggers"></span>Προσαρμοσμένες ενεργοποιήσεις (ETW)

Μια υπηρεσία μπορεί να καταχωρίσει μια ενεργοποίηση συνδεδεμένη με έναν πάροχο/συμβάν ETW. Αν δεν έχουν διαμορφωθεί πρόσθετα φίλτρα (keyword/level/binary/string), οποιοδήποτε συμβάν από αυτόν τον πάροχο θα εκκινήσει την υπηρεσία.<sup>[[1]](#references)</sup>

- Παράδειγμα (WebClient/WebDAV): πάροχος {22B6D684-FA63-4578-87C9-EFFCBE6643C7}<sup>[[6]](#references)</sup>
  - Καταχώριση ενεργοποίησης: `sc.exe qtriggerinfo webclient`
  - Επαλήθευση ότι ο πάροχος είναι καταχωρισμένος: `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`
  - Η εκπομπή αντιστοιχιζόμενων συμβάντων συνήθως απαιτεί κώδικα που καταγράφει συμβάντα σε αυτόν τον πάροχο· αν δεν υπάρχουν φίλτρα, αρκεί οποιοδήποτε συμβάν.
  - Ελάχιστη μορφή C για την ενεργοποίηση του παρόχου (όταν δεν έχουν διαμορφωθεί πρόσθετα φίλτρα ETW):
    ```c
    GUID g = {0x22B6D684,0xFA63,0x4578,{0x87,0xC9,0xEF,0xFC,0xBE,0x66,0x43,0xC7}};
    REGHANDLE h; EVENT_DESCRIPTOR d;
    EventRegister(&g, NULL, NULL, &h);
    EventDescCreate(&d, 1, 0, 0, 4, 0, 0, 0);
    EventWrite(h, &d, 0, NULL);
    EventUnregister(h);
    ```

### <span class="translation-source-anchor" id="group-policy-triggers"></span>Εναύσματα πολιτικής ομάδας

Υποτύποι: Μηχανή/Χρήστης. Σε κεντρικούς υπολογιστές συνδεδεμένους σε τομέα όπου υπάρχει η αντίστοιχη πολιτική, το έναυσμα εκτελείται κατά την εκκίνηση. Το `gpupdate` από μόνο του δεν θα ενεργοποιήσει το έναυσμα αν δεν υπάρχουν αλλαγές, αλλά:<sup>[[1]](#references)</sup>

- Ενεργοποίηση: `gpupdate /force`
  - Αν υπάρχει ο σχετικός τύπος πολιτικής, αυτό προκαλεί αξιόπιστα την ενεργοποίηση του εναύσματος και την εκκίνηση της υπηρεσίας.

### <span class="translation-source-anchor" id="ip-address-available"></span>Διαθέσιμη διεύθυνση IP

Ενεργοποιείται όταν αποκτάται η πρώτη IP (ή χάνεται η τελευταία). Συχνά ενεργοποιείται κατά την εκκίνηση.<sup>[[1]](#references)</sup>

- Ενεργοποίηση: Εναλλαγή της συνδεσιμότητας για επανενεργοποίηση, π.χ.:
  ```cmd
  netsh interface set interface name="Ethernet" admin=disabled
  netsh interface set interface name="Ethernet" admin=enabled
  ```

### <span class="translation-source-anchor" id="device-interface-arrival"></span>Άφιξη διασύνδεσης συσκευής

Εκκινεί μια υπηρεσία όταν φτάσει μια διασύνδεση συσκευής που ταιριάζει. Αν δεν έχει καθοριστεί στοιχείο δεδομένων, οποιαδήποτε συσκευή που ταιριάζει με το GUID του υποτύπου της ενεργοποίησης θα ενεργοποιήσει την ενεργοποίηση. Ελέγχεται κατά την εκκίνηση και κατά τη σύνδεση συσκευής εν θερμώ (hot-plug).<sup>[[1]](#references)</sup>

- Ενεργοποίηση: Συνδέστε/εισαγάγετε μια συσκευή (φυσική ή εικονική) που ταιριάζει με το αναγνωριστικό κλάσης/υλικού που καθορίζεται από τον υποτύπο της ενεργοποίησης.

### <span class="translation-source-anchor" id="domain-join-state"></span>Κατάσταση σύνδεσης σε τομέα

Παρά τη συγκεχυμένη διατύπωση του MSDN, αυτό ελέγχει την κατάσταση του τομέα κατά την εκκίνηση:<sup>[[1]](#references)</sup>
- DOMAIN_JOIN_GUID → εκκίνηση της υπηρεσίας αν είναι συνδεδεμένη σε τομέα
- DOMAIN_LEAVE_GUID → εκκίνηση της υπηρεσίας μόνο αν ΔΕΝ είναι συνδεδεμένη σε τομέα

### <span class="translation-source-anchor" id="system-state-change--wnf-undocumented"></span>Αλλαγή κατάστασης συστήματος – WNF (μη τεκμηριωμένο)

Ορισμένες υπηρεσίες χρησιμοποιούν ενεργοποιήσεις βασισμένες σε WNF, οι οποίες δεν είναι τεκμηριωμένες (SERVICE_TRIGGER_TYPE 0x7). Για την ενεργοποίησή τους απαιτείται η δημοσίευση της σχετικής κατάστασης WNF· οι λεπτομέρειες εξαρτώνται από το όνομα της κατάστασης. Υπόβαθρο έρευνας: εσωτερικά στοιχεία του Windows Notification Facility.

### <span class="translation-source-anchor" id="aggregate-service-triggers-undocumented"></span>Συγκεντρωτικές ενεργοποιήσεις υπηρεσιών (μη τεκμηριωμένες)

Έχουν παρατηρηθεί σε ορισμένες υπηρεσίες των Windows 11 (π.χ., CDPSvc). Η συγκεντρωτική διαμόρφωση αποθηκεύεται στο:

- HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents

Η τιμή Trigger μιας υπηρεσίας είναι ένα GUID· το δευτερεύον κλειδί με αυτό το GUID ορίζει το συγκεντρωτικό συμβάν. Η ενεργοποίηση οποιουδήποτε συμβάντος που συμμετέχει στη συγκέντρωση εκκινεί την υπηρεσία.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="firewall-port-event-quirks-and-dos-risk"></span>Συμβάν θύρας τείχους προστασίας (ιδιομορφίες και κίνδυνος DoS)

Έχει παρατηρηθεί ότι μια ενεργοποίηση που αφορά συγκεκριμένη θύρα/πρωτόκολλο εκκινείται σε οποιαδήποτε αλλαγή κανόνα του τείχους προστασίας (απενεργοποίηση/διαγραφή/προσθήκη), όχι μόνο για την καθορισμένη θύρα. Ακόμη χειρότερα, η διαμόρφωση μιας θύρας χωρίς πρωτόκολλο μπορεί να αλλοιώσει την εκκίνηση του BFE σε διαδοχικές επανεκκινήσεις, προκαλώντας αλυσιδωτά αποτυχίες πολλών υπηρεσιών και διακόπτοντας τη διαχείριση του τείχους προστασίας. Αντιμετωπίστε το με εξαιρετική προσοχή.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-workflow"></span>Πρακτική ροή εργασίας

1) Καταγράψτε τις ενεργοποιήσεις σε υπηρεσίες ενδιαφέροντος (RemoteRegistry, WebClient, EFS, …):
- `sc.exe qtriggerinfo <Service>`
- `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`

2) Αν υπάρχει ενεργοποίηση Network Endpoint:
- Επώνυμος σωλήνας → δοκιμάστε να ανοίξετε μια σύνδεση πελάτη στο \\.\pipe\<PipeName>
- Τελικό σημείο RPC → εκτελέστε αναζήτηση στο Endpoint Mapper για το UUID της διασύνδεσης

3) Αν υπάρχει ενεργοποίηση ETW:
- Ελέγξτε τον πάροχο και τα φίλτρα με `sc.exe qtriggerinfo`· αν δεν υπάρχουν φίλτρα, οποιοδήποτε συμβάν από αυτόν τον πάροχο θα εκκινήσει την υπηρεσία

4) Για ενεργοποιήσεις Group Policy/IP/Device/Domain:
- Χρησιμοποιήστε περιβαλλοντικούς μοχλούς: `gpupdate /force`, εναλλαγή κατάστασης των NIC, σύνδεση συσκευών εν θερμώ κ.λπ.

## <span class="translation-source-anchor" id="related"></span>Σχετικά

- Αφού εκκινήσετε μια προνομιούχα υπηρεσία μέσω ενεργοποίησης Named Pipe, ίσως μπορέσετε να την υποδυθείτε:

{{#ref}}
named-pipe-client-impersonation.md
{{#endref}}

## <span class="translation-source-anchor" id="quick-command-recap"></span>Γρήγορη ανακεφαλαίωση εντολών

- Λίστα ενεργοποιήσεων (τοπικά): `sc.exe qtriggerinfo <Service>`
- Προβολή μητρώου: `reg query HKLM\SYSTEM\CurrentControlSet\Services\<Service>\TriggerInfo /s`
- Win32 API: `QueryServiceConfig2(..., SERVICE_CONFIG_TRIGGER_INFO, ...)`
- Απομακρυσμένο RPC (Titanis): `Scm.exe qtriggers`
- Έλεγχος παρόχου ETW (WebClient): `logman query providers | findstr /I 22b6d684-fa63-4578-87c9-effcbe6643c7`

## <span class="translation-source-anchor" id="gotchas--operator-notes"></span>Παγίδες / Σημειώσεις χειριστή

- Ελέγξτε πρώτα τον τύπο εκκίνησης της υπηρεσίας με `sc.exe qc <Service>`. Αν είναι `DISABLED`, η ενεργοποίηση της ενεργοποίησης δεν αρκεί· πρέπει πρώτα να βρείτε τρόπο να αλλάξετε τη διαμόρφωση.
- Οι υπηρεσίες που εκκινούν μέσω ενεργοποίησης μπορεί να σταματήσουν ξανά αφού μείνουν αδρανείς. Αν η επόμενη ενέργειά σας εξαρτάται από έναν ακροατή βραχύβιας διάρκειας (RPC/επώνυμος σωλήνας/WebDAV), ενεργοποιήστε τον και χρησιμοποιήστε τον αμέσως.
- Το `sc.exe qtriggerinfo` δεν αναγνωρίζει πλήρως κάθε μη τεκμηριωμένο τύπο ενεργοποίησης. Για συγκεντρωτικές ενεργοποιήσεις σε νεότερες εκδόσεις των Windows, επιβεβαιώστε το υποκείμενο GUID και τα συμβάντα που συμμετέχουν στη συγκέντρωση στο `HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents`.

## <span class="translation-source-anchor" id="detection-and-hardening-notes"></span>Σημειώσεις εντοπισμού και ενίσχυσης ασφάλειας

- Καταγράψτε μια γραμμή βάσης και ελέγξτε το TriggerInfo σε όλες τις υπηρεσίες. Ελέγξτε επίσης το HKLM\SYSTEM\CurrentControlSet\Control\ServiceAggregatedEvents για συγκεντρωτικές ενεργοποιήσεις.
- Παρακολουθείτε για ύποπτες αναζητήσεις EPM για UUID προνομιούχων υπηρεσιών και απόπειρες σύνδεσης σε επώνυμους σωλήνες που προηγούνται της εκκίνησης υπηρεσιών.
- Περιορίστε όσους μπορούν να τροποποιούν τις ενεργοποιήσεις υπηρεσιών· αντιμετωπίστε ως ύποπτες τις μη αναμενόμενες αποτυχίες BFE μετά από αλλαγές στις ενεργοποιήσεις.

## <span class="translation-source-anchor" id="references"></span>Πηγές
- [1] [Υπάρχουν περισσότεροι από ένας τρόποι ενεργοποίησης μιας υπηρεσίας των Windows (TrustedSec)](https://trustedsec.com/blog/theres-more-than-one-way-to-trigger-a-windows-service)
- [2] [Συνάρτηση QueryServiceConfig2 (Win32 API)](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-queryserviceconfig2a)
- [3] [MS-SCMR: Απομακρυσμένο πρωτόκολλο Service Control Manager – QueryServiceConfig2](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-scmr/705b624a-13de-43cc-b8a2-99573da3635f)
- [4] [TrustedSec Titanis (απαρίθμηση ενεργοποιήσεων SCM)](https://github.com/trustedsec/Titanis)
- [5] [Αντίστροφη μηχανική του npsvctrig.sys - Ενεργοποιήσεις υπηρεσιών Named Pipe (Inbits)](https://inbits-sec.com/posts/npsvctrig-notes/)
- [6] [Προγραμματιστική εκκίνηση της υπηρεσίας WebClient (Tyranid)](https://www.tiraniddo.dev/2015/03/starting-webclient-service.html)

{{#include ../../banners/hacktricks-training.md}}
