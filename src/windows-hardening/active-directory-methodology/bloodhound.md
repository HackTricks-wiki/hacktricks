# <span class="translation-source-anchor" id="bloodhound--other-active-directory-enumeration-tools"></span>BloodHound και άλλα εργαλεία απαρίθμησης του Active Directory

{{#include ../../banners/hacktricks-training.md}}

{{#ref}}
adws-enumeration.md
{{#endref}}

> ΣΗΜΕΙΩΣΗ: Αυτή η σελίδα συγκεντρώνει μερικά από τα πιο χρήσιμα βοηθητικά προγράμματα για την **απαρίθμηση** και την **οπτικοποίηση** των σχέσεων του Active Directory. Για συλλογή μέσω του πιο διακριτικού καναλιού **Active Directory Web Services (ADWS)** , ανατρέξτε στην παραπάνω αναφορά.

---

## AD Explorer

Το [AD Explorer](https://docs.microsoft.com/en-us/sysinternals/downloads/adexplorer) (Sysinternals) είναι ένα προηγμένο **πρόγραμμα προβολής και επεξεργασίας του AD** που επιτρέπει:

* Περιήγηση στο δέντρο καταλόγου μέσω γραφικού περιβάλλοντος
* Επεξεργασία χαρακτηριστικών αντικειμένων και περιγραφέων ασφαλείας
* Δημιουργία και σύγκριση στιγμιότυπων για ανάλυση εκτός σύνδεσης

### <span class="translation-source-anchor" id="quick-usage"></span>Γρήγορη χρήση

1. Εκκινήστε το εργαλείο και συνδεθείτε στο `dc01.corp.local` με οποιαδήποτε διαπιστευτήρια τομέα.
2. Δημιουργήστε ένα στιγμιότυπο εκτός σύνδεσης μέσω του `File ➜ Create Snapshot`.
3. Συγκρίνετε δύο στιγμιότυπα με το `File ➜ Compare` για να εντοπίσετε αποκλίσεις στα δικαιώματα.

---

## ADRecon

Το [ADRecon](https://github.com/adrecon/ADRecon) εξάγει ένα μεγάλο σύνολο τεχνουργημάτων από έναν τομέα (ACL, GPO, σχέσεις εμπιστοσύνης, πρότυπα CA …) και δημιουργεί μια **αναφορά Excel**.

```powershell
# On a Windows host in the domain
PS C:\> .\ADRecon.ps1 -OutputDir C:\Temp\ADRecon
```

---

## <span class="translation-source-anchor" id="bloodhound-graph-visualisation"></span>BloodHound (οπτικοποίηση γραφημάτων)

Το [BloodHound](https://github.com/SpecterOps/BloodHound) χρησιμοποιεί τη θεωρία γραφημάτων για να αποκαλύψει κρυφές σχέσεις προνομίων σε τοπικές εγκαταστάσεις AD, στο Entra ID και σε πρόσθετα δεδομένα επιφάνειας επίθεσης που εισάγετε μέσω του OpenGraph.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="deployment-docker-ce"></span>Ανάπτυξη (Docker CE)

```bash
curl -L https://ghst.ly/getbhce | docker compose -f - up
# Web UI ➜ http://localhost:8080  (user: admin / password from logs)
```

### <span class="translation-source-anchor" id="collectors"></span>Συλλέκτες

* `SharpHound.exe` / `Invoke-BloodHound` – εγγενής ή παραλλαγή PowerShell
* `RustHound-CE` – συλλέκτης CE πολλαπλών πλατφορμών για Linux, macOS και Windows
* `NetExec --bloodhound` – γρήγορη συλλογή μέσω LDAP από Linux
* `AzureHound` – απαρίθμηση του Entra ID
* **SoaPy + BOFHound** – συλλογή μέσω ADWS (δείτε τον σύνδεσμο στην κορυφή)

> Το BloodHound CE `v8+` άλλαξε τη μορφή εξόδου των συλλεκτών με την προσθήκη του OpenGraph. Μετά την αναβάθμιση από παλαιότερο BloodHound ή παλαιότερες εγκαταστάσεις CE, εκτελέστε ξανά την ανακάλυψη με τους τρέχοντες συλλέκτες πριν εισαγάγετε τα δεδομένα.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="common-sharphound-modes"></span>Συνήθεις λειτουργίες του SharpHound

```powershell
SharpHound.exe --CollectionMethods All               # Full sweep (noisy)
SharpHound.exe --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
SharpHound.exe --Stealth --LDAP                      # Low noise LDAP only
SharpHound.exe --CollectionMethods Session --Loop --Loopduration 03:09:41
```

Οι συλλέκτες δημιουργούν JSON, το οποίο εισάγεται μέσω του GUI του BloodHound.

#### <span class="translation-source-anchor" id="sharphound-from-a-non-domain-joined-windows-host"></span>SharpHound από υπολογιστή Windows που δεν είναι συνδεδεμένος σε domain

Αν το VM του χειριστή σας δεν είναι συνδεδεμένο στο domain-στόχο, ορίστε ως DNS έναν DC, εκκινήστε ένα κέλυφος **μόνο για το δίκτυο** , επαληθεύστε ότι μπορείτε να δείτε τα `SYSVOL`/`NETLOGON` σε έναν DC και, στη συνέχεια, συλλέξτε δεδομένα από το απομακρυσμένο domain:

```cmd
runas /netonly /user:CORP\svc_bh cmd.exe
net view \\dc01.corp.local
SharpHound.exe -d corp.local --CollectionMethods Group,LocalAdmin,Session,Trusts,ACL
```

Αυτό είναι χρήσιμο για προσωρινά jump box ή σταθμούς εργασίας χειριστών που δεν πρέπει να είναι συνδεδεμένοι σε domain.

#### <span class="translation-source-anchor" id="cross-platform-collection-from-linuxmacos"></span>Συλλογή δεδομένων μεταξύ πλατφορμών από Linux/macOS

```bash
# CE-compatible ZIP from Linux/macOS/Windows
rusthound-ce -d corp.local -u svc.collector@corp.local -p 'Passw0rd!' -z

# Quick LDAP-driven BloodHound dump from Linux
nxc ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --bloodhound --collection All
```

Το `RustHound-CE` είναι μια καλή προεπιλογή όταν θέλετε έξοδο συμβατή με CE από υπολογιστή που δεν εκτελεί Windows.<sup>[[2]](#references)</sup> Το `NetExec` είναι βολικό όταν το χρησιμοποιείτε ήδη για επικύρωση LDAP ή επιθέσεις password spraying και θέλετε να εισαγάγετε γρήγορα ένα γράφημα. Για σύνολα δεδομένων που δεν αφορούν το AD, το BloodHound OpenGraph μπορεί να επεκταθεί με συλλέκτες όπως το [ShareHound](../../network-services-pentesting/pentesting-smb/README.md).<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="adpathfinder-opengraph-path-prioritisation"></span>ADPathFinder (ιεράρχηση διαδρομών OpenGraph)

Το [ADPathFinder](https://github.com/NetSPI/AD-PathFinder) λειτουργεί πάνω από το BloodHound CE/OpenGraph όταν το γράφημα είναι υπερβολικά μεγάλο για χειροκίνητη διερεύνηση. Αντί να εξετάζει μόνο αν μια αρχή μπορεί να φτάσει σε έναν στόχο, υπολογίζει τις συντομότερες διαδρομές από πολλούς χρήστες και υπολογιστές με χαμηλά προνόμια προς αντικείμενα υψηλής αξίας, ομαδοποιεί τις διαδρομές που χρησιμοποιούν ξανά τις ίδιες ακμές, και εντοπίζει το κοινό σημείο συμφόρησης που πρέπει να αντιμετωπιστεί πρώτο.<sup>[[4]](#references)</sup>

```bash
adpathfinder --setup-bloodhound-api
adpathfinder -i SharpHound.zip --ad
adpathfinder -i SharpHound.zip MSSQLHound.zip ConfigManBearPig.zip --ad --pwd Contoso,ContosoIT --ntds ntds.txt -p hashcat.potfile
```

Με εισαγμένα δεδομένα από τα `MSSQLHound` και `ConfigManBearPig`, ένα εύρημα μπορεί να συνδέει τα [AD CS](ad-certificates.md), [κατάχρηση AD μέσω MSSQL](abusing-ad-mssql.md), και [διαδρομές επίθεσης SCCM](sccm-management-point-relay-sql-policy-secrets.md), αντί να παραμένουν ως ξεχωριστές ενδείξεις.<sup>[[4]](#references)</sup> Παράδειγμα κοινής διαδρομής:

```text
J.REPORTER > MSSQL_HasLogin > j.reporter > MSSQL_ExecuteAs > ReportSvc >
MSSQL_Connect > lab-sql01.training.local > MSSQL_LinkedAsAdmin > sccmdb.training.local >
MSSQL_ExecuteOnHost (as DA@TRAINING.LOCAL) > SCCMDB.TRAINING.LOCAL >
SCCM_AssignAllPermissions > SCCM_Site(TRN)
```

- Παρακολουθήστε το **αποτελεσματικό περιβάλλον ασφαλείας** σε κάθε ακμή. Μια διαδρομή γίνεται κρίσιμη για το domain μόλις κάποια μετάβαση εκτελεστεί ως προνομιούχος ταυτότητα domain, ακόμη κι αν ξεκίνησε από έναν απλό χρήστη.
- Τα ομαδοποιημένα ευρήματα είναι ιδανικά για **αντιμετώπιση σημείων συμφόρησης**: η κατάργηση ενός δικαιώματος πλαστοπροσωπίας SQL, μιας εμπιστοσύνης συνδεδεμένου διακομιστή, μιας διαδρομής κατάχρησης προτύπου πιστοποιητικού ή μιας ανάθεσης SCCM μπορεί να καταργήσει πολλές συντομότερες διαδρομές ταυτόχρονα.
- Ιεραρχήστε ξανά τα ευρήματα «μεσαίας» σοβαρότητας με βάση το **πλαίσιο του γράφου**. Η απενεργοποίηση της υπογραφής SMB, η έκθεση του WebClient, τα λάθη ανάθεσης ή οι διακομιστές SQL που είναι ευάλωτοι σε αναμετάδοση NTLM αξίζουν υψηλότερη προτεραιότητα όταν ο παραβιασμένος κόμβος διαθέτει επόμενες διαδρομές προς διαχειριστές τομέα, ελεγκτές τομέα, αρχές πιστοποίησης ή διακομιστές τοποθεσίας SCCM.
- Αν έχετε επίσης έξοδο `NTDS.dit` και αρχείο potfile του hashcat, το `--pwd` συσχετίζει τους κωδικούς πρόσβασης που ανακτήθηκαν με ιδιότητες του BloodHound, ώστε να μπορείτε γρήγορα να διακρίνετε τη συνήθη επαναχρησιμοποίηση κωδικών από διαπιστευτήρια που ανακτήθηκαν από προνομιούχους λογαριασμούς, λογαριασμούς ευάλωτους σε Kerberoasting ή AS-REP roasting, ή λογαριασμούς σχετικούς με διαδρομές.

### <span class="translation-source-anchor" id="privilege--logon-right-collection"></span>Συλλογή προνομίων και δικαιωμάτων σύνδεσης

Τα **προνόμια διακριτικού** των Windows (π.χ. `SeBackupPrivilege`, `SeDebugPrivilege`, `SeImpersonatePrivilege`, `SeAssignPrimaryTokenPrivilege`) μπορούν να παρακάμψουν τους ελέγχους DACL, οπότε η χαρτογράφησή τους σε ολόκληρο το domain αποκαλύπτει τοπικές ακμές LPE που δεν εμφανίζονται σε γραφήματα βασισμένα μόνο σε ACL. Τα **δικαιώματα σύνδεσης** (`SeInteractiveLogonRight`, `SeRemoteInteractiveLogonRight`, `SeNetworkLogonRight`, `SeServiceLogonRight`, `SeBatchLogonRight` και τα αντίστοιχα `SeDeny*`) επιβάλλονται από το LSA πριν καν υπάρξει διακριτικό, και οι αρνήσεις υπερισχύουν, επομένως περιορίζουν ουσιαστικά την πλευρική μετακίνηση (σύνδεση μέσω RDP/SMB, προγραμματισμένης εργασίας ή υπηρεσίας).<sup>[[3]](#references)</sup>

**Εκτελείτε τους συλλέκτες με αυξημένα προνόμια** όταν είναι δυνατό: το UAC δημιουργεί ένα φιλτραρισμένο διακριτικό για διαχειριστές που συνδέονται διαδραστικά (μέσω του `NtFilterToken`), αφαιρώντας ευαίσθητα προνόμια και επισημαίνοντας τα SID διαχειριστή ως deny-only. Αν απαριθμήσετε προνόμια από κέλυφος χωρίς αυξημένα δικαιώματα, τα προνόμια υψηλής αξίας δεν θα είναι ορατά και το BloodHound δεν θα εισαγάγει τις ακμές.<sup>[[3]](#references)</sup>

Υπάρχουν πλέον δύο συμπληρωματικές στρατηγικές συλλογής δεδομένων με το SharpHound:<sup>[[3]](#references)</sup>

- **Ανάλυση GPO/SYSVOL (διακριτική, με χαμηλά προνόμια):**
  1. Απαριθμήστε τα GPO μέσω LDAP (`(objectCategory=groupPolicyContainer)`) και διαβάστε το `gPCFileSysPath` κάθε GPO.
  2. Ανακτήστε το `MACHINE\Microsoft\Windows NT\SecEdit\GptTmpl.inf` από το SYSVOL και αναλύστε την ενότητα `[Privilege Rights]`, η οποία αντιστοιχίζει ονόματα προνομίων/δικαιωμάτων σύνδεσης σε SID.
  3. Επιλύστε τους συνδέσμους GPO μέσω του `gPLink` σε OU/τοποθεσίες/τομείς, καταγράψτε τους υπολογιστές στα συνδεδεμένα κοντέινερ και αποδώστε τα δικαιώματα σε αυτά τα μηχανήματα.
  4. Πλεονέκτημα: λειτουργεί με έναν κανονικό χρήστη και είναι διακριτικό· μειονέκτημα: εντοπίζει μόνο δικαιώματα που εφαρμόζονται μέσω GPO (οι τοπικές αλλαγές δεν εντοπίζονται).

- **Απαρίθμηση μέσω LSA RPC (θορυβώδης, ακριβής):**
  - Από περιβάλλον με δικαιώματα τοπικού διαχειριστή στον στόχο, ανοίξτε την Πολιτική τοπικής ασφάλειας και καλέστε τη `LsaEnumerateAccountsWithUserRight` για κάθε προνόμιο/δικαίωμα σύνδεσης, ώστε να απαριθμήσετε μέσω RPC τις οντότητες στις οποίες έχουν εκχωρηθεί.
  - Πλεονέκτημα: καταγράφει δικαιώματα που ορίστηκαν τοπικά ή εκτός GPO· μειονέκτημα: προκαλεί θορυβώδη κίνηση δικτύου και απαιτεί δικαιώματα διαχειριστή σε κάθε κεντρικό υπολογιστή.

**Παράδειγμα διαδρομής κατάχρησης που αποκαλύπτεται από αυτές τις ακμές:** `CanRDP` ➜ κεντρικός υπολογιστής όπου ο χρήστης σας έχει επίσης `SeBackupPrivilege` ➜ εκκινήστε ένα κέλυφος με αυξημένα δικαιώματα για να αποφύγετε τα φιλτραρισμένα διακριτικά ➜ χρησιμοποιήστε τη σημασιολογία αντιγράφων ασφαλείας για να διαβάσετε τις κυψέλες `SAM` και `SYSTEM` παρά τους περιοριστικούς DACL ➜ εξαγάγετέ τες και εκτελέστε εκτός σύνδεσης το `secretsdump.py` για να ανακτήσετε το NT hash του τοπικού Administrator, για πλευρική μετακίνηση/κλιμάκωση προνομίων.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="prioritising-kerberoasting-with-bloodhound"></span>Ιεράρχηση προτεραιοτήτων για Kerberoasting με το BloodHound

Χρησιμοποιήστε το πλαίσιο του γράφου για να στοχεύσετε το roasting:

1. Κάντε μία συλλογή με συλλέκτη συμβατό με ADWS και συνεχίστε την εργασία εκτός σύνδεσης:
   ```bash
   rusthound-ce -d corp.local -u svc.collector -p 'Passw0rd!' -c All -z
   ```
2. Εισαγάγετε το ZIP, επισημάνετε την παραβιασμένη οντότητα ως υπό τον έλεγχό σας και εκτελέστε τα ενσωματωμένα ερωτήματα (*Χρήστες ευάλωτοι σε Kerberoasting*, *Συντομότερες διαδρομές προς διαχειριστές τομέα*) για να εντοπίσετε λογαριασμούς SPN με δικαιώματα διαχειριστή/υποδομής.
3. Ιεραρχήστε τα SPN με βάση την έκταση της επίδρασης· ελέγξτε τα `pwdLastSet`, `lastLogon` και τους επιτρεπόμενους τύπους κρυπτογράφησης πριν από το cracking.
4. Ζητήστε μόνο επιλεγμένα εισιτήρια, κάντε cracking εκτός σύνδεσης και, στη συνέχεια, εκτελέστε ξανά ερωτήματα στο BloodHound με τη νέα πρόσβαση:
   ```bash
   netexec ldap dc01.corp.local -u svc.collector -p 'Passw0rd!' --kerberoasting kerberoast.txt --spn svc-sql
   ```

## Group3r

Το [Group3r](https://github.com/Group3r/Group3r) απαριθμεί τα **Αντικείμενα πολιτικής ομάδας** και επισημαίνει εσφαλμένες ρυθμίσεις.

```bash
# Execute inside the domain
Group3r.exe -f gpo.log   # -s to stdout
```

---

## PingCastle

Το [PingCastle](https://www.pingcastle.com/documentation/) εκτελεί **έλεγχο εύρυθμης λειτουργίας** του Active Directory και δημιουργεί αναφορά HTML με βαθμολόγηση κινδύνου.

```powershell
PingCastle.exe --healthcheck --server corp.local --user bob --password "P@ssw0rd!"
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Κυκλοφορεί το BloodHound Community Edition v8 με το OpenGraph: Διαδρομές επιθέσεων ταυτότητας πέρα από το Active Directory και το Entra ID](https://specterops.io/blog/2025/07/29/bloodhound-community-edition-v8-launches-with-opengraph-identity-attack-paths-beyond-active-directory-entra-id/)
- [2] [RustHound-CE](https://github.com/g0h4n/RustHound-CE)
- [3] [Πέρα από τα ACL: χαρτογράφηση διαδρομών κλιμάκωσης προνομίων στα Windows με το BloodHound](https://www.synacktiv.com/en/publications/beyond-acls-mapping-windows-privilege-escalation-paths-with-bloodhound.html)
- [4] [ADPathFinder: χαρτογράφηση διαδρομών επιθέσεων OpenGraph στο BloodHound CE](https://www.netspi.com/blog/technical-blog/network-pentesting/adpathfinder-opengraph-attack-path-mapping-in-bloodhound-ce/)

{{#include ../../banners/hacktricks-training.md}}
