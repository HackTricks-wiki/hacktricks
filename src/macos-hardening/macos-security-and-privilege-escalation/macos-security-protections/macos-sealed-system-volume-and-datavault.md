# <span class="translation-source-anchor" id="macos-sealed-system-volume--datavault"></span>Τόμος σφραγισμένου συστήματος macOS και DataVault

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="sealed-system-volume-ssv"></span>Τόμος σφραγισμένου συστήματος (SSV)

### <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Από το **macOS Big Sur (11.0)** και μετά, ο τόμος συστήματος σφραγίζεται κρυπτογραφικά με τη χρήση ενός **δέντρου κατακερματισμού στιγμιότυπου APFS**. Αυτό ονομάζεται **Τόμος σφραγισμένου συστήματος (SSV)**. Το διαμέρισμα συστήματος προσαρτάται ως **μόνο για ανάγνωση** και οποιαδήποτε τροποποίηση σπάει τη σφραγίδα, η οποία επαληθεύεται κατά την εκκίνηση.<sup>[[11]](#references)</sup>

Το SSV παρέχει:
- **Ανίχνευση παραποίησης** — οποιαδήποτε τροποποίηση σε δυαδικά αρχεία ή πλαίσια συστήματος αλλάζει τη ρίζα του δέντρου Merkle και ακυρώνει τη σφραγίδα που έχει υπογράψει η Apple
- **Έλεγχο ταυτότητας κατά την εκκίνηση** — η αλυσίδα εκκίνησης επαληθεύει το επιλεγμένο στιγμιότυπο συστήματος προτού αυτό γίνει το ριζικό σύστημα αρχείων
- **Ανθεκτικότητα σε rootkit** — ακόμη και ο χρήστης root δεν μπορεί να αντικαθιστά μόνιμα αρχεία στο πιστοποιημένο στιγμιότυπο συστήματος χωρίς να απενεργοποιήσει το authenticated root ή να παραβιάσει μια εξουσιοδοτημένη διαδρομή ενημέρωσης

Το SSV προστατεύει τον τόμο **System** , όχι τον εγγράψιμο τόμο **Data** που είναι συνδεδεμένος με αυτόν. Οι firmlinks συγχωνεύουν τους δύο τόμους στον χώρο ονομάτων που είναι ορατός στο `/`, επομένως μια διαδρομή που φαίνεται εγγράψιμη δεν αποδεικνύει ότι το υποκείμενο αντικείμενο ανήκει στο σφραγισμένο στιγμιότυπο. Το FileVault και το Data Protection καλύπτουν την εμπιστευτικότητα των δεδομένων σε κατάσταση αδράνειας· είναι ξεχωριστά από την ακεραιότητα του SSV.<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="checking-ssv-status"></span>Έλεγχος κατάστασης SSV

```bash
# Check if authenticated root is enabled (SSV seal verification)
csrutil authenticated-root status

# List APFS snapshots (the sealed snapshot is the boot volume)
diskutil apfs listSnapshots disk3s1

# Check mount status (should show read-only)
mount | grep " / " 

# Show the volume group and the current Sealed field
diskutil apfs listVolumeGroups
diskutil apfs list | grep -B 8 -A 8 'Sealed:'
```

### <span class="translation-source-anchor" id="effective-system-view-ssv--cryptex-grafts"></span>Ενεργή όψη συστήματος: SSV + προσαρτήσεις Cryptex

Στις πρόσφατες εκδόσεις του macOS, δεν προέρχεται απαραίτητα κάθε εκτελέσιμο αρχείο που είναι ορατό κάτω από το `/System` από το στιγμιότυπο SSV που έχει εκκινηθεί. Οι **Cryptexes** είναι ξεχωριστά πιστοποιημένες εικόνες δίσκου APFS, των οποίων το περιεχόμενο προσαρτάται πάνω σε επιλεγμένους καταλόγους· Επομένως, οι Ταχείες αποκρίσεις ασφαλείας μπορούν να αντικαθιστούν ευαίσθητα για την ασφάλεια στοιχεία χωρίς να χρειάζεται ανακατασκευή του βασικού SSV. Κατά τη διερεύνηση μηχανισμών παραμονής ή τη σύγκριση κώδικα συστήματος, καταγράψτε τις ενεργές προσαρτήσεις και το αποθετήριο Preboot Cryptex αντί να υπολογίζετε κατακερματισμούς μόνο για το βασικό στιγμιότυπο:

```bash
mount | grep -Ei 'cryptex|graft'
find /System/Volumes/Preboot/Cryptexes -maxdepth 4 -type d 2>/dev/null
```

Οι λεπτομέρειες της αλυσίδας εκκίνησης και των Ταχειών αποκρίσεων ασφαλείας καλύπτονται στην ενότητα [Αρχιτεκτονική macOS — Cryptexes](../mac-os-architecture/README.md#cryptexes-and-rapid-security-responses)· αυτή η ενότητα εστιάζει στα όρια του ίδιου του SSV.

### <span class="translation-source-anchor" id="ssv-writer-entitlements"></span>Δικαιώματα εγγραφής SSV

Ορισμένα δυαδικά αρχεία συστήματος της Apple διαθέτουν δικαιώματα που τους επιτρέπουν να τροποποιούν ή να διαχειρίζονται τον τόμο σφραγισμένου συστήματος:

| Δικαίωμα | Σκοπός |
|---|---|
| `com.apple.private.apfs.revert-to-snapshot` | Επαναφορά του τόμου συστήματος σε προηγούμενο στιγμιότυπο |
| `com.apple.private.apfs.create-sealed-snapshot` | Δημιουργία νέου σφραγισμένου στιγμιότυπου μετά τις ενημερώσεις συστήματος |
| `com.apple.rootless.install.heritable` | Εγγραφή σε διαδρομές που προστατεύονται από το SIP (κληρονομείται από θυγατρικές διεργασίες) |
| `com.apple.rootless.install` | Εγγραφή σε διαδρομές που προστατεύονται από το SIP |

### <span class="translation-source-anchor" id="finding-ssv-writers"></span>Εντοπισμός εγγραφέων SSV

```bash
# Search for binaries with SSV-related entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "apfs.revert-to-snapshot\|apfs.create-sealed-snapshot\|rootless.install" && echo "{}"
' \; 2>/dev/null

# Using the scanner database
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'ssv_writer';"
```

### <span class="translation-source-anchor" id="attack-scenarios"></span>Σενάρια επίθεσης

#### <span class="translation-source-anchor" id="snapshot-rollback-attack"></span>Επίθεση επαναφοράς στιγμιότυπου

Αν ένας εισβολέας παραβιάσει ένα δυαδικό αρχείο με το `com.apple.private.apfs.revert-to-snapshot`, μπορεί να **επαναφέρει τον τόμο συστήματος σε κατάσταση πριν από την ενημέρωση**, αποκαθιστώντας γνωστά ευπαθή σημεία:

```bash
# Conceptual — the snapshot revert operation would:
# 1. List available snapshots
diskutil apfs listSnapshots disk3s1

# 2. Revert to an older snapshot (requires the entitlement)
# This restores the system to a state with known, patched vulnerabilities
```

> [!WARNING]
> Η επαναφορά στιγμιότυπου ουσιαστικά **αναιρεί τις ενημερώσεις ασφαλείας**, αποκαθιστώντας ευπάθειες του πυρήνα και του συστήματος που είχαν ήδη διορθωθεί. Πρόκειται για μία από τις πιο επικίνδυνες ενέργειες που είναι δυνατές σε σύγχρονο macOS.

#### <span class="translation-source-anchor" id="system-binary-replacement"></span>Αντικατάσταση δυαδικών αρχείων συστήματος

Με παράκαμψη του SIP και δυνατότητα εγγραφής στο SSV, ένας εισβολέας μπορεί να:

1. Προσαρτήσει τον τόμο συστήματος με δικαιώματα ανάγνωσης-εγγραφής
2. Αντικαταστήσει έναν δαίμονα συστήματος ή μια βιβλιοθήκη πλαισίου με μια μολυσμένη έκδοση
3. Επανασφραγίσει το στιγμιότυπο (ή να αποδεχτεί την κατεστραμμένη σφραγίδα αν το SIP έχει ήδη υποβαθμιστεί)
4. Το rootkit παραμένει μετά από επανεκκινήσεις και δεν εντοπίζεται από εργαλεία ανίχνευσης στο επίπεδο χρήστη

### <span class="translation-source-anchor" id="real-world-cves"></span>Πραγματικά CVE

| CVE | Περιγραφή |
|---|---|
| CVE-2021-30892 | **Shrootless** — παράκαμψη SIP που εκμεταλλεύεται το δικαίωμα `system_installd` του `com.apple.rootless.install.heritable` για την εκτέλεση αυθαίρετων σεναρίων μετά την εγκατάσταση ([Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/))<sup>[[1]](#references)</sup> |
| CVE-2022-22583 | Παράκαμψη SIP: το `system_installd` τοποθέτησε το σενάριο μετά την εγκατάσταση σε έναν φάκελο προστατευμένο από το SIP, κάτω από το `/tmp`, αλλά το ίδιο το `/tmp` δεν προστατεύεται από το SIP, οπότε ο φάκελος μπορούσε να αντικατασταθεί με προσάρτηση ενός ειδώλου πάνω του ([Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html))<sup>[[2]](#references)</sup> |
| CVE-2022-46689 | **MacDirtyCow** — συνθήκη ανταγωνισμού copy-on-write στο XNU που επιτρέπει εγγραφές σε αρχεία μόνο για ανάγνωση, ιδιοκτησίας root ([Worth Doing Badly](https://worthdoingbadly.com/macdirtycow/))<sup>[[3]](#references)</sup> |

---

## DataVault

### <span class="translation-source-anchor" id="basic-information-1"></span>Βασικές πληροφορίες

Το **DataVault** είναι ένα σύστημα προστασίας συστήματος αρχείων για ευαίσθητα αρχεία και καταλόγους, η πρόσβαση στο οποίο ελέγχεται μέσω entitlement. Η σημαία BSD `UF_DATAVAULT` (`0x00000080`) επισημαίνει ένα αντικείμενο ως τέτοιο που απαιτεί entitlement τόσο για ανάγνωση όσο και για εγγραφή· σε αντίθεση με το κανονικό DAC, το να γίνει κανείς απλώς **root** ή να αποκτήσει πλήρη πρόσβαση στον δίσκο δεν ικανοποιεί αυτόν τον έλεγχο όσο εφαρμόζεται η προστασία.<sup>[[4]](#references)[[13]](#references)</sup>

Μη χρησιμοποιείτε τον όρο «DataVault» ως συνώνυμο για κάθε προστατευμένη βάση δεδομένων. Οι βάσεις δεδομένων TCC διέπονται από πολιτικές ειδικές για το TCC/FDA και το SIP (δείτε το [macOS TCC](macos-tcc/README.md)), ενώ η πρόσβαση σε στοιχεία κλειδοθήκης εξαρτάται επίσης από τις ACL της Κλειδοθήκης και την κρυπτογραφική προστασία (δείτε το [macOS Keychain](../../macos-red-teaming/macos-keychain.md)). Συνήθη παραδείγματα πραγματικών DataVault είναι χώροι αποθήκευσης που ανήκουν σε υπηρεσίες, κάτω από το `/private/var/folders/.../0/`, όπως ο χώρος αποθήκευσης του Screen Time· η σημαία εμφανίζεται ως `datavault` στις σημαίες αρχείων BSD όταν είναι δυνατή η εκτέλεση της stat στον γονικό κατάλογο.

### <span class="translation-source-anchor" id="datavault-controller-entitlements"></span>Entitlements ελεγκτών DataVault

| Δικαίωμα πρόσβασης | Όριο |
|---|---|
| `com.apple.rootless.datavault.controller` | Πρόσβαση/διαχείριση αντικειμένων `UF_DATAVAULT`<sup>[[13]](#references)</sup> |
| `com.apple.private.tcc.manager` | Διαχείριση αποφάσεων TCC· πρόκειται για σχετικό, αλλά ξεχωριστό όριο απορρήτου |
| `com.apple.private.tcc.allow` | Παράκαμψη επιλεγμένων υπηρεσιών TCC που αναφέρονται στην τιμή του entitlement |
| `com.apple.rootless.storage.TCC` | Εγγραφή στον χώρο αποθήκευσης TCC που προστατεύεται από το SIP |

Μια διεργασία που συνδυάζει entitlement ελεγκτή DataVault με λειτουργίες FDA, δημιουργίας αντιγράφων ασφαλείας, ευρετηρίασης ή IPC είναι ιδιαίτερα ενδιαφέρουσα: αναζητήστε ένα primitive σύγχυσης ρόλων που αντιγράφει ένα προστατευμένο αντικείμενο σε μια συνηθισμένη διαδρομή, αντί να προσπαθεί να ανοίξει απευθείας το vault.<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="finding-datavault-controllers"></span>Εύρεση ελεγκτών DataVault

```bash
# BSD flags: a protected object is printed with the `datavault` keyword
ls -ldeO@ /private/var/folders/*/*/0/com.apple.ScreenTimeAgent 2>/dev/null
sudo find /private/var/folders -flags +datavault -print 2>/dev/null

# Find Apple binaries carrying DataVault/TCC controller entitlements
find /System /usr -type f -perm +111 -exec sh -c '
  ents=$(codesign -d --entitlements - "{}" 2>&1)
  echo "$ents" | grep -q "datavault.controller\|private.tcc\|rootless.storage.TCC" && echo "{}"
' \; 2>/dev/null

# Using the scanner
sqlite3 /tmp/executables.db "
SELECT e.path, c.name
FROM executables e
JOIN executable_capabilities ec ON e.id = ec.executable_id
JOIN capabilities c ON ec.capability_id = c.id
WHERE c.name = 'datavault_controller';"
```

### <span class="translation-source-anchor" id="attack-scenarios-1"></span>Σενάρια επίθεσης

#### <span class="translation-source-anchor" id="direct-tcc-database-modification-separate-tcc-boundary"></span>Άμεση τροποποίηση βάσης δεδομένων TCC (ξεχωριστό όριο TCC)

Αν ένας εισβολέας παραβιάσει μια διεργασία διαχείρισης TCC (π.χ. μέσω εισαγωγής κώδικα σε μια διεργασία που διαθέτει το `com.apple.private.tcc.manager`), μπορεί να **τροποποιήσει απευθείας τη βάση δεδομένων TCC** ώστε να εκχωρήσει οποιαδήποτε άδεια TCC σε οποιαδήποτε εφαρμογή:<sup>[[12]](#references)</sup>

```sql
-- Grant Full Disk Access to a malicious binary (conceptual)
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceSystemPolicyAllFiles', 'com.attacker.malware', 0, 2, 4, 1);

-- Grant camera access without a prompt
INSERT INTO access (service, client, client_type, auth_value, auth_reason, auth_version)
VALUES ('kTCCServiceCamera', 'com.attacker.malware', 0, 2, 4, 1);
```

> [!CAUTION]
> Η τροποποίηση της βάσης δεδομένων TCC είναι η **απόλυτη παράκαμψη απορρήτου** — εκχωρεί σιωπηρά οποιαδήποτε άδεια, χωρίς προτροπή στον χρήστη ή ορατή ένδειξη. Ιστορικά, πολλές αλυσίδες κλιμάκωσης προνομίων του macOS κατέληξαν σε εγγραφές στη βάση δεδομένων TCC ως τελικό φορτίο.

#### <span class="translation-source-anchor" id="keychain-database-access"></span>Πρόσβαση στη βάση δεδομένων της Κλειδοθήκης

Η άμεση πρόσβαση σε μια βάση δεδομένων που χρησιμοποιείται για την αποθήκευση μιας κλειδοθήκης δεν ισοδυναμεί με πρόσβαση στα μυστικά σε μορφή απλού κειμένου. Αν ένα άλλο όριο προνομίων επιτρέψει σε έναν εισβολέα να αντιγράψει τη βάση δεδομένων, πρέπει και πάλι να επιτεθεί στα κλειδιά κρυπτογράφησης και στις ACL των στοιχείων· δείτε την ειδική σελίδα [macOS Keychain](../../macos-red-teaming/macos-keychain.md) αντί να θεωρήσετε ότι αρκεί ένα entitlement ελεγκτή DataVault.

#### <span class="translation-source-anchor" id="backup-copy-boundary-time-machine"></span>Όριο αντιγράφου ασφαλείας: Time Machine

Μια ανάλυση του 2026 ανέδειξε ένα χρήσιμο γενικό μοτίβο: το `backupd` διαθέτει τόσο το `com.apple.rootless.datavault.controller` όσο και πλήρη πρόσβαση στον δίσκο, ώστε να μπορεί να αντιγράφει προστατευμένους χώρους αποθήκευσης. Στη διαμόρφωση που δοκιμάστηκε, το `/private/var/folders` συμπεριλαμβανόταν στο Time Machine και το προσαρτημένο αντίγραφο ασφαλείας δεν εφάρμοζε το ενεργό όριο του DataVault. Ο ερευνητής χρησιμοποίησε αυτό το στοιχείο για να εντοπίσει τη βάση δεδομένων SQLite του Χρόνου επί οθόνης και να διαβάσει το PIN περιορισμών σε απλό κείμενο, χωρίς να ανοίξει το ενεργό θησαυροφυλάκιο. Αντιμετωπίστε το ως **επίθεση μέσω ορίου αντιγράφου**: εξετάστε βοηθητικές διεργασίες δημιουργίας αντιγράφων ασφαλείας, εξαγωγής, μετεγκατάστασης, ευρετηρίασης και διαγνωστικών, οι οποίες μπορούν να δημιουργήσουν υλοποιημένα δεδομένα του θησαυροφυλακίου σε σημείο προσάρτησης ή διαδρομή με ασθενέστερη προστασία.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
# Confirm the deputy's privileges and whether the source tree is included
codesign -d --entitlements - /System/Library/CoreServices/TimeMachine/backupd 2>&1
tmutil isexcluded /private/var/folders

# Inspect the newest mounted backup; paths vary per host
backup="$(tmutil latestbackup)"
db="$(find "$backup/Data/private/var/folders" -path '*/com.apple.ScreenTimeAgent/Store/RMAdminStore-Local.sqlite' -print -quit 2>/dev/null)"
sqlite3 "$db" 'SELECT ZPASSCODE1 FROM ZCOREORGANIZATIONSETTINGS WHERE ZPASSCODE1 IS NOT NULL LIMIT 1;'
```

Αυτή η συμπεριφορά εξαρτάται από την έκδοση και τη διάταξη του αντιγράφου ασφαλείας. Επαληθεύστε την στην έκδοση-στόχο και έχετε υπόψη ότι ένας κρυπτογραφημένος προορισμός Time Machine προστατεύει το αντίγραφο μόνο όσο είναι κλειδωμένο· μόλις προσαρτηθεί, τα στοιχεία ελέγχου πρόσβασής του αποτελούν μέρος της επιφάνειας επίθεσης.

### <span class="translation-source-anchor" id="real-world-cves-involving-datavaulttcc-bypass"></span>Πραγματικές ευπάθειες CVE που αφορούν παράκαμψη του DataVault/TCC

| CVE | Περιγραφή |
|---|---|
| CVE-2024-44131 | Συνθήκη ανταγωνισμού symlink στο FileProvider που επιτρέπει σε προνομιούχο βοηθητικό πρόγραμμα να αποκτήσει πρόσβαση σε δεδομένα που προστατεύονται από το TCC ([Jamf](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/))<sup>[[5]](#references)</sup> |
| CVE-2023-40424 | Ως root, **δημιουργήστε έναν νέο χρήστη του οποίου το `NFSHomeDirectory` δείχνει σε ένα `TCC.db` που ελέγχεται από τον εισβολέα**· κατά τη σύνδεση, το `tccd` το χρησιμοποιεί και οι εκχωρήσεις δικαιωμάτων τίθενται σε ισχύ, επιτρέποντας πρόσβαση στα δεδομένα άλλων χρηστών ([Kandji](https://blog.kandji.io/malware-bypass-tcc))<sup>[[6]](#references)</sup> |
| CVE-2021-30970 | «powerdir»: αλλαγή του αρχικού καταλόγου του χρήστη για την τοποθέτηση ενός TCC.db που ελέγχεται από τον εισβολέα ([Microsoft](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/))<sup>[[7]](#references)</sup> |
| CVE-2021-30713 | Ελάττωμα στη σύγκριση πακέτων που επιτρέπει σε μια εφαρμογή να **κληρονομήσει τις εκχωρήσεις δικαιωμάτων TCC ενός πακέτου-δότη** χωρίς προτροπή· το **XCSSET** το εκμεταλλεύτηκε ευρέως για τη λήψη στιγμιότυπων οθόνης της επιφάνειας εργασίας ([Jamf](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/))<sup>[[8]](#references)</sup> |
| CVE-2020-9934 | Το `tccd` κατασκεύαζε τη διαδρομή της βάσης δεδομένων από το `$HOME`, οπότε η εντολή `launchctl setenv HOME` την ανακατεύθυνε σε ένα `TCC.db` που ελεγχόταν από τον εισβολέα ([Matt Shockley](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8))<sup>[[9]](#references)</sup> |
| CVE-2020-29621 | Το `coreaudiod` διέθετε το `com.apple.private.tcc.manager` **και** είχε απενεργοποιημένη την επικύρωση βιβλιοθηκών, οπότε μια πρόσθετη μονάδα HAL που τοποθετούνταν στο `/Library/Audio/Plug-Ins/HAL` μπορούσε να εκχωρήσει αυθαίρετα δικαιώματα TCC ([Wojciech Reguła](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/))<sup>[[10]](#references)</sup> |



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Η Microsoft εντοπίζει νέα ευπάθεια στο macOS, το Shrootless, που θα μπορούσε να παρακάμψει την Προστασία ακεραιότητας συστήματος](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)
- [2] [Τεχνική ανάλυση: CVE-2022-22583 - Trend Micro](https://www.trendmicro.com/en_us/research/22/l/a-technical-analysis-of-cve-2022-22583-and-cve-2022-32800.html)
- [3] [MacDirtyCow - Αξίζει να το κάνεις με κακό τρόπο](https://worthdoingbadly.com/macdirtycow/)
- [4] [Ασφάλεια πλατφορμών Apple — Προστασία δεδομένων](https://support.apple.com/guide/security/data-protection-overview-sece3bee0835/web)
- [5] [Jamf Threat Labs - CVE-2024-44131: Παράκαμψη του TCC υποκλέπτει δεδομένα από το iCloud](https://www.jamf.com/blog/tcc-bypass-steals-data-from-icloud/)
- [6] [Kandji - Αποκάλυψη κακόβουλου λογισμικού στο macOS: Παράκαμψη του TCC](https://blog.kandji.io/malware-bypass-tcc)
- [7] [Νέα ευπάθεια στο macOS, το «powerdir», θα μπορούσε να επιτρέψει μη εξουσιοδοτημένη πρόσβαση σε δεδομένα χρηστών](https://www.microsoft.com/en-us/security/blog/2022/01/10/new-macos-vulnerability-powerdir-could-lead-to-unauthorized-user-data-access/)
- [8] [Εντοπίστηκε παράκαμψη TCC zero-day στο κακόβουλο λογισμικό XCSSET](https://www.jamf.com/blog/zero-day-tcc-bypass-discovered-in-xcsset-malware/)
- [9] [CVE-2020–9934: Παράκαμψη του πλαισίου Transparency, Consent, and Control (TCC) του macOS](https://medium.com/@mattshockl/cve-2020-9934-bypassing-the-os-x-transparency-consent-and-control-tcc-framework-for-4e14806f1de8)
- [10] [Αναπαραγωγή μουσικής και παράκαμψη του TCC, γνωστό και ως CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [11] [Ο εφιάλτης των ενημερώσεων OTA της Apple (στιγμιότυπα APFS)](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [12] [Objective-See — Εκμετάλλευση του TCC](https://objective-see.org/blog/blog_0x4C.html)
- [13] [XNU `stat.h` — `UF_DATAVAULT`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/stat.h)
- [14] [Πώς να παρακάμψετε τον δικό σας κωδικό Χρόνου επί οθόνης — ανάλυση πηγαίου κώδικα και Time Machine/DataVault](https://tangled.org/dunkirk.sh/zera/commit/e6b6236c395e5c9ec1a27ad2a76217d8cc2b4312)
{{#include ../../../banners/hacktricks-training.md}}
