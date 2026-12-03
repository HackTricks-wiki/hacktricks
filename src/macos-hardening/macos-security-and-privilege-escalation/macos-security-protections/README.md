# <span class="translation-source-anchor" id="macos-security-protections"></span>Προστασίες ασφαλείας του macOS

{{#include ../../../banners/hacktricks-training.md}}

## Gatekeeper

Ο όρος Gatekeeper χρησιμοποιείται συνήθως για να αναφερθεί στον συνδυασμό των **Quarantine + Gatekeeper + XProtect**, τριών μονάδων ασφαλείας του macOS που επιχειρούν να **αποτρέψουν τους χρήστες από την εκτέλεση δυνητικά κακόβουλου λογισμικού που έχουν κατεβάσει**.

Περισσότερες πληροφορίες:


{{#ref}}
macos-gatekeeper.md
{{#endref}}

## <span class="translation-source-anchor" id="processes-limitants"></span>Περιορισμοί διεργασιών

### MACF

### <span class="translation-source-anchor" id="sip---system-integrity-protection"></span>SIP - Προστασία ακεραιότητας συστήματος


{{#ref}}
macos-sip.md
{{#endref}}

### Sandbox

Το Sandbox του macOS **περιορίζει τις εφαρμογές** που εκτελούνται μέσα στο sandbox στις **επιτρεπόμενες ενέργειες που καθορίζονται στο προφίλ Sandbox** με το οποίο εκτελείται η εφαρμογή. Αυτό βοηθά να διασφαλιστεί ότι **η εφαρμογή θα έχει πρόσβαση μόνο στους αναμενόμενους πόρους**.


{{#ref}}
macos-sandbox/
{{#endref}}

### <span class="translation-source-anchor" id="tcc---transparency-consent-and-control"></span>TCC - **Διαφάνεια, Συναίνεση και Έλεγχος**

Το **TCC (Διαφάνεια, Συναίνεση και Έλεγχος)** είναι ένα πλαίσιο ασφαλείας. Έχει σχεδιαστεί για να **διαχειρίζεται τα δικαιώματα** των εφαρμογών, ρυθμίζοντας ειδικά την πρόσβασή τους σε ευαίσθητες λειτουργίες. Σε αυτές περιλαμβάνονται στοιχεία όπως οι **υπηρεσίες τοποθεσίας, οι επαφές, οι φωτογραφίες, το μικρόφωνο, η κάμερα, οι δυνατότητες προσβασιμότητας και η πλήρης πρόσβαση στον δίσκο**. Το TCC διασφαλίζει ότι οι εφαρμογές μπορούν να έχουν πρόσβαση σε αυτές τις λειτουργίες μόνο αφού λάβουν τη ρητή συγκατάθεση του χρήστη, ενισχύοντας έτσι την ιδιωτικότητα και τον έλεγχο των προσωπικών δεδομένων.


{{#ref}}
macos-tcc/
{{#endref}}

### <span class="translation-source-anchor" id="launchenvironment-constraints--trust-cache"></span>Περιορισμοί εκκίνησης/περιβάλλοντος και Trust Cache

Οι περιορισμοί εκκίνησης στο macOS είναι μια λειτουργία ασφαλείας που **ρυθμίζει την έναρξη διεργασιών** , καθορίζοντας **ποιος μπορεί να εκκινήσει** μια διεργασία, **πώς** και **από πού**. Παρουσιάστηκαν στο macOS Ventura και κατατάσσουν τα δυαδικά αρχεία του συστήματος σε κατηγορίες περιορισμών μέσα σε μια **cache εμπιστοσύνης**. Κάθε εκτελέσιμο δυαδικό αρχείο έχει καθορισμένους **κανόνες** για την **εκκίνησή** του, συμπεριλαμβανομένων των περιορισμών **του ίδιου**, του **γονικού** και του **υπεύθυνου** . Επεκτάθηκαν σε εφαρμογές τρίτων ως περιορισμοί **περιβάλλοντος** στο macOS Sonoma. Αυτές οι λειτουργίες συμβάλλουν στον μετριασμό πιθανών εκμεταλλεύσεων του συστήματος, ρυθμίζοντας τις συνθήκες εκκίνησης διεργασιών.


{{#ref}}
macos-launch-environment-constraints.md
{{#endref}}

## <span class="translation-source-anchor" id="mrt---malware-removal-tool"></span>MRT - Εργαλείο αφαίρεσης κακόβουλου λογισμικού

Το Εργαλείο αφαίρεσης κακόβουλου λογισμικού (MRT) είναι ένα ακόμη μέρος της υποδομής ασφαλείας του macOS. Όπως υποδηλώνει το όνομά του, η κύρια λειτουργία του MRT είναι να **αφαιρεί γνωστό κακόβουλο λογισμικό από μολυσμένα συστήματα**.

Μόλις εντοπιστεί κακόβουλο λογισμικό σε Mac (είτε από το XProtect είτε με κάποιον άλλο τρόπο), το MRT μπορεί να χρησιμοποιηθεί για να **αφαιρέσει αυτόματα το κακόβουλο λογισμικό**. Το MRT λειτουργεί αθόρυβα στο παρασκήνιο και συνήθως εκτελείται κάθε φορά που ενημερώνεται το σύστημα ή όταν γίνεται λήψη ενός νέου ορισμού κακόβουλου λογισμικού (φαίνεται πως οι κανόνες που χρησιμοποιεί το MRT για τον εντοπισμό κακόβουλου λογισμικού βρίσκονται μέσα στο δυαδικό αρχείο).

Αν και το XProtect και το MRT αποτελούν μέρος των μέτρων ασφαλείας του macOS, επιτελούν διαφορετικές λειτουργίες:

- Το **XProtect** είναι ένα προληπτικό εργαλείο. **Ελέγχει τα αρχεία καθώς λαμβάνονται** (μέσω ορισμένων εφαρμογών) και, αν εντοπίσει γνωστούς τύπους κακόβουλου λογισμικού, **εμποδίζει το άνοιγμα του αρχείου**, αποτρέποντας έτσι εξαρχής τη μόλυνση του συστήματός σας από το κακόβουλο λογισμικό.
- Το **MRT**, από την άλλη πλευρά, είναι ένα **αντιδραστικό εργαλείο**. Λειτουργεί αφού εντοπιστεί κακόβουλο λογισμικό σε ένα σύστημα, με στόχο την αφαίρεση του επιβλαβούς λογισμικού και τον καθαρισμό του συστήματος.

Η εφαρμογή MRT βρίσκεται στη διεύθυνση **`/Library/Apple/System/Library/CoreServices/MRT.app`**

## <span class="translation-source-anchor" id="background-tasks-management"></span>Διαχείριση εργασιών παρασκηνίου

Το **macOS** πλέον **ειδοποιεί** κάθε φορά που ένα εργαλείο χρησιμοποιεί μια ευρέως γνωστή **τεχνική για τη διατήρηση της εκτέλεσης κώδικα** (όπως στοιχεία σύνδεσης, δαίμονες...), ώστε ο χρήστης να γνωρίζει καλύτερα **ποιο λογισμικό διατηρείται σε λειτουργία**.<sup>[[3]](#references)</sup>

<figure><img src="../../../images/image (1183).png" alt=""><figcaption></figcaption></figure>

Αυτό εκτελείται μέσω ενός **δαίμονα** που βρίσκεται στο `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/backgroundtaskmanagementd` και του **πράκτορα** στο `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Support/BackgroundTaskManagementAgent.app`<sup>[[1]](#references)</sup>

Ο τρόπος με τον οποίο το **`backgroundtaskmanagementd`** γνωρίζει ότι κάτι έχει εγκατασταθεί σε έναν φάκελο μόνιμης εκκίνησης είναι **λαμβάνοντας τα FSEvents** και δημιουργώντας ορισμένους **χειριστές** για αυτά.<sup>[[1]](#references)</sup>

Επιπλέον, υπάρχει ένα αρχείο plist που περιέχει **ευρέως γνωστές εφαρμογές** οι οποίες διατηρούνται συχνά σε λειτουργία και συντηρείται από την Apple. Βρίσκεται στη διεύθυνση: `/System/Library/PrivateFrameworks/BackgroundTaskManagement.framework/Versions/A/Resources/attributions.plist`<sup>[[3]](#references)</sup>

```json
[...]
"us.zoom.ZoomDaemon" => {
    "AssociatedBundleIdentifiers" => [
      0 => "us.zoom.xos"
    ]
    "Attribution" => "Zoom"
    "Program" => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    "ProgramArguments" => [
      0 => "/Library/PrivilegedHelperTools/us.zoom.ZoomDaemon"
    ]
    "TeamIdentifier" => "BJ4HAAB9B3"
  }
[...]
```

### <span class="translation-source-anchor" id="enumeration"></span>Καταμέτρηση

Είναι δυνατό να **απαριθμήσετε όλα** τα διαμορφωμένα στοιχεία παρασκηνίου εκτελώντας το εργαλείο CLI της Apple:<sup>[[3]](#references)</sup>

```bash
# The tool will always ask for the users password
sfltool dumpbtm
```

Επιπλέον, μπορείτε επίσης να εμφανίσετε αυτές τις πληροφορίες με το [**DumpBTM**](https://github.com/objective-see/DumpBTM).<sup>[[2]](#references)</sup>

```bash
# You need to grant the Terminal Full Disk Access for this to work
chmod +x dumpBTM
xattr -rc dumpBTM # Remove quarantine attr
./dumpBTM
```

Αυτές οι πληροφορίες αποθηκεύονται στο **`/private/var/db/com.apple.backgroundtaskmanagement/BackgroundItems-v4.btm`** και το Terminal χρειάζεται FDA.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="messing-with-btm"></span>Παρεμβάσεις στο BTM

Όταν εντοπίζεται μια νέα μέθοδος μόνιμης εκκίνησης, δημιουργείται ένα συμβάν τύπου **`ES_EVENT_TYPE_NOTIFY_BTM_LAUNCH_ITEM_ADD`**. Επομένως, οποιοσδήποτε τρόπος **αποτροπής** της αποστολής αυτού του **συμβάντος** ή της **ειδοποίησης του χρήστη από τον πράκτορα** θα βοηθήσει έναν εισβολέα να _**παρακάμψει**_ το BTM.<sup>[[1]](#references)</sup>

- **Επαναφορά της βάσης δεδομένων**: Η εκτέλεση της ακόλουθης εντολής επαναφέρει τη βάση δεδομένων (η οποία θα πρέπει να αναδημιουργηθεί από την αρχή). Ωστόσο, μετά από αυτό, **δεν εμφανίζονται νέες ειδοποιήσεις για μόνιμες εκκινήσεις μέχρι να γίνει επανεκκίνηση του συστήματος**.<sup>[[1]](#references)</sup>
  - Απαιτούνται δικαιώματα **root** .

```bash
# Reset the database
sfltool resettbtm
```

- **Διακοπή του πράκτορα**: Είναι δυνατό να σταλεί σήμα διακοπής στον πράκτορα, ώστε **να μην ειδοποιεί τον χρήστη** όταν εντοπίζονται νέα στοιχεία.<sup>[[1]](#references)</sup>

```bash
# Get PID
pgrep BackgroundTaskManagementAgent
1011

# Stop it
kill -SIGSTOP 1011

# Check it's stopped (a T means it's stopped)
ps -o state 1011
T
```

- **Σφάλμα**: Αν η **διεργασία που δημιούργησε τη μόνιμη εκκίνηση τερματιστεί αμέσως μετά**, ο δαίμονας προσπαθεί να **λάβει πληροφορίες** γι' αυτήν, **αποτυγχάνει**, και **δεν μπορεί να στείλει το συμβάν** που υποδεικνύει ότι ένα νέο στοιχείο διατηρείται σε λειτουργία.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [OBTS v6.0: «Απομυθοποιώντας (και παρακάμπτοντας) τη Διαχείριση εργασιών παρασκηνίου του macOS» - Patrick Wardle και Chris Lopez](https://youtu.be/9hjUmT031tc?t=26481)
- [2] [Νέο εργαλείο για προγραμματιστές: «DumpBTM» - Patrick Wardle (Patreon)](https://www.patreon.com/posts/new-developer-77420730?l=fr)
- [3] [Διαχείριση στοιχείων σύνδεσης και εργασιών παρασκηνίου σε Mac - Ανάπτυξη πλατφορμών Apple](https://support.apple.com/en-gb/guide/deployment/depdca572563/web)

{{#include ../../../banners/hacktricks-training.md}}
