# <span class="translation-source-anchor" id="macos-memory-dumping"></span>Απόκτηση αποτυπώματος μνήμης στο macOS

{{#include ../../../banners/hacktricks-training.md}}

Για εικόνες μνήμης συστήματος που αποκτήθηκαν ή μικρά αρχεία αποτύπωσης σφάλματος, χρησιμοποιήστε το [ευρετήριο ανάλυσης μνήμης πολλαπλών πλατφορμών](../../../generic-methodologies-and-resources/basic-forensic-methodology/memory-dump-analysis/README.md#choose-by-evidence-or-task). Αυτή η σελίδα συγκεντρώνει την απόκτηση δεδομένων στο macOS και την επιθεώρηση διεργασιών/σωρού.

## <span class="translation-source-anchor" id="memory-artifacts"></span>Τεχνουργήματα μνήμης

### <span class="translation-source-anchor" id="swap-files"></span>Αρχεία swap

Τα αρχεία swap, όπως το `/private/var/vm/swapfile0`, χρησιμεύουν ως **προσωρινή μνήμη όταν εξαντλείται η φυσική μνήμη**. Όταν δεν υπάρχει πλέον διαθέσιμος χώρος στη φυσική μνήμη, τα δεδομένα της μεταφέρονται σε ένα αρχείο swap και, όταν χρειάζεται, επανέρχονται στη φυσική μνήμη. Μπορεί να υπάρχουν πολλά αρχεία swap, με ονόματα όπως swapfile0, swapfile1 κ.ο.κ.

### <span class="translation-source-anchor" id="hibernate-image"></span>Εικόνα αδρανοποίησης

Το αρχείο στη διαδρομή `/private/var/vm/sleepimage` είναι καθοριστικό κατά τη **λειτουργία αδρανοποίησης**. **Όταν το OS X μπαίνει σε αδρανοποίηση, τα δεδομένα της μνήμης αποθηκεύονται σε αυτό το αρχείο**. Όταν ο υπολογιστής ενεργοποιηθεί ξανά, το σύστημα ανακτά τα δεδομένα μνήμης από αυτό το αρχείο, επιτρέποντας στον χρήστη να συνεχίσει από εκεί που σταμάτησε.

Στα σύγχρονα συστήματα macOS, αυτό το αρχείο είναι συνήθως κρυπτογραφημένο, γεγονός που δυσκολεύει την ανάκτηση.

- Για να ελέγξετε αν είναι ενεργοποιημένη η κρυπτογράφηση του sleepimage, μπορείτε να εκτελέσετε την εντολή `sysctl vm.swapusage`. Έτσι θα διαπιστώσετε αν το αρχείο είναι κρυπτογραφημένο.

### <span class="translation-source-anchor" id="memory-pressure-logs"></span>Αρχεία καταγραφής πίεσης μνήμης

Ένα ακόμη τεχνούργημα στο macOS που σχετίζεται με τη μνήμη είναι το **αρχείο καταγραφής πίεσης μνήμης**. Αυτά τα αρχεία καταγραφής περιέχουν πληροφορίες σχετικά με τη χρήση της μνήμης και τα συμβάντα πίεσης μνήμης και μπορούν να βοηθήσουν στην εξήγηση του τρόπου με τον οποίο το σύστημα διαχειριζόταν τη μνήμη με την πάροδο του χρόνου. Σε παλαιότερες εκδόσεις, τα σχετικά αρχεία μπορεί να βρίσκονται στον κατάλογο `/var/log`· στις τρέχουσες εκδόσεις, οι πληροφορίες για την πίεση μνήμης είναι επίσης διαθέσιμες μέσω του ενοποιημένου αρχείου καταγραφής και των διαγνωστικών αναφορών.

## <span class="translation-source-anchor" id="dumping-memory-with-osxpmem"></span>Απόκτηση αποτυπώματος μνήμης με το osxpmem

Για να αποκτήσετε αποτύπωμα της φυσικής μνήμης σε υποστηριζόμενες παλαιότερες εκδόσεις macOS, μπορείτε να χρησιμοποιήσετε το [**osxpmem**](https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip).

**Σημείωση**: Πρόκειται πλέον κυρίως για μια **παρωχημένη διαδικασία** . Το `osxpmem` απαιτεί τη φόρτωση μιας επέκτασης πυρήνα, το έργο [Rekall](https://github.com/google/rekall) έχει αρχειοθετηθεί, η τελευταία έκδοση κυκλοφόρησε το **2017** και το διαθέσιμο εκτελέσιμο αρχείο προορίζεται για **Mac με επεξεργαστή Intel**. Στις τρέχουσες εκδόσεις του macOS, ειδικά σε συσκευές με **Apple Silicon**, η απόκτηση αποτυπώματος ολόκληρης της μνήμης RAM με χρήση kext συνήθως αποκλείεται από τους σύγχρονους περιορισμούς των επεκτάσεων πυρήνα, το SIP και τις απαιτήσεις υπογραφής της πλατφόρμας. Στην πράξη, σε σύγχρονα συστήματα είναι πιθανότερο να καταλήξετε να δημιουργήσετε ένα **αποτύπωμα μνήμης συγκεκριμένης διεργασίας** αντί για εικόνα ολόκληρης της μνήμης RAM.

```bash
#Dump raw format
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem

#Dump aff4 format
sudo osxpmem.app/osxpmem -o /tmp/dump_mem.aff4
```

Αν εμφανιστεί αυτό το σφάλμα: `osxpmem.app/MacPmem.kext failed to load - (libkern/kext) authentication failure (file ownership/permissions); check the system/kernel logs for errors or try kextutil(8)` Μπορείτε να το διορθώσετε ως εξής:

```bash
sudo cp -r osxpmem.app/MacPmem.kext "/tmp/"
sudo kextutil "/tmp/MacPmem.kext"
#Allow the kext in "Security & Privacy --> General"
sudo osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

Τα **άλλα σφάλματα** μπορεί να διορθωθούν αν **επιτρέψετε τη φόρτωση της kext** στην ενότητα «Ασφάλεια και απόρρητο --> Γενικά»· απλώς **επιτρέψτε** τη.

Μπορείτε επίσης να χρησιμοποιήσετε αυτήν τη **μονογραμμική εντολή** για να κατεβάσετε την εφαρμογή, να φορτώσετε την kext και να αποκτήσετε αποτύπωμα της μνήμης:

```bash
sudo su
cd /tmp; wget https://github.com/google/rekall/releases/download/v1.5.1/osxpmem-2.1.post4.zip; unzip osxpmem-2.1.post4.zip; chown -R root:wheel osxpmem.app/MacPmem.kext; kextload osxpmem.app/MacPmem.kext; osxpmem.app/osxpmem --format raw -o /tmp/dump_mem
```

## <span class="translation-source-anchor" id="live-process-dumping-with-lldb"></span>Απόκτηση αποτυπώματος ενεργών διεργασιών με το LLDB

Για τις **πρόσφατες εκδόσεις macOS**, η πιο πρακτική προσέγγιση είναι συνήθως η αποτύπωση της μνήμης μιας **συγκεκριμένης διεργασίας** , αντί να προσπαθήσετε να αποτυπώσετε όλη τη φυσική μνήμη.

Το LLDB μπορεί να αποθηκεύσει ένα αρχείο core Mach-O από έναν ενεργό στόχο:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target.core
```

Από προεπιλογή, αυτό συνήθως δημιουργεί ένα **skinny core**. Για να αναγκάσετε το LLDB να συμπεριλάβει όλη τη χαρτογραφημένη μνήμη της διεργασίας:

```bash
sudo lldb --attach-pid <pid>
(lldb) process save-core /tmp/target-full.core --style full
```

Χρήσιμες εντολές για περαιτέρω έλεγχο πριν από την αποτύπωση:

```bash
# Show loaded images and main binary
(lldb) image list

# Inspect mapped regions and permissions
(lldb) memory region --all

# Dump only one interesting range
(lldb) memory read --force --outfile /tmp/region.bin --binary <start> <end>
```

Αυτό συνήθως αρκεί όταν ο στόχος είναι η ανάκτηση:

- Αποκρυπτογραφημένων blob ρυθμίσεων
- Διακριτικών, cookie ή διαπιστευτηρίων στη μνήμη
- Μυστικών σε μορφή απλού κειμένου που προστατεύονται μόνο όταν βρίσκονται αποθηκευμένα
- Αποκρυπτογραφημένων σελίδων Mach-O μετά από αποσυσκευασία / JIT / επιδιόρθωση κατά τον χρόνο εκτέλεσης

Αν ο στόχος προστατεύεται από το **hardened runtime** ή αν το `taskgated` απορρίπτει την προσάρτηση, συνήθως χρειάζεται να ισχύει μία από τις εξής προϋποθέσεις:

- Ο στόχος διαθέτει **`get-task-allow`**
- Το πρόγραμμα εντοπισμού σφαλμάτων σας είναι υπογεγραμμένο με το κατάλληλο **δικαίωμα εντοπισμού σφαλμάτων**
- Είστε **root** και ο στόχος είναι διεργασία τρίτου μέρους χωρίς hardened runtime

Για περισσότερες πληροφορίες σχετικά με την απόκτηση μιας θύρας εργασίας και τις δυνατότητές της:

{{#ref}}
../macos-proces-abuse/macos-ipc-inter-process-communication/macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="fast-pre-attach-checks"></span>Γρήγοροι έλεγχοι πριν από την προσάρτηση

Πριν αφιερώσετε χρόνο στο LLDB/Frida, επαληθεύστε γρήγορα αν είναι ρεαλιστικά δυνατή η **αποτύπωση** του στόχου:

```bash
# Check entitlements that commonly decide whether an attach will work
codesign -d --entitlements - /Applications/Target.app 2>/dev/null | \
  egrep -A1 'get-task-allow|com.apple.security.cs.debugger'

# Quick view of hardened runtime / code-signing flags
codesign -dvvv /Applications/Target.app 2>&1 | egrep 'Runtime Version|flags='

# Inspect memory layout before deciding between a full core and a selective dump
vmmap <pid>
```

Στην πράξη, αυτό συνήθως σημαίνει:

- Μια εφαρμογή τρίτου μέρους που διατίθεται με **`get-task-allow`** μπορεί συχνά να αποτυπωθεί απευθείας με το LLDB, και η αποτύπωση που προκύπτει ενδέχεται να αποκαλύψει δεδομένα προστατευμένα από το TCC στα οποία έχει ήδη αποκτήσει πρόσβαση η εφαρμογή.<sup>[[1]](#references)</sup>
- Ένας **hardened** στόχος χωρίς `get-task-allow` συνήθως απορρίπτει τις προσπάθειες προσάρτησης, ακόμη και ως `root`, εκτός αν ελέγχετε τα σχετικά δικαιώματα του προγράμματος εντοπισμού σφαλμάτων ή τη διαδρομή πολιτικής.
- Οι διεργασίες τρίτων μερών χωρίς hardened runtime εξακολουθούν να είναι οι ευκολότερες για χρήση των `lldb`, `vmmap`, Frida ή προσαρμοσμένων εργαλείων ανάγνωσης `task_for_pid`/`vm_read`.

### <span class="translation-source-anchor" id="hunt-dumpable-nested-helpers"></span>Αναζητήστε αποτυπώσιμα ένθετα βοηθητικά προγράμματα

Πρόσφατες έρευνες γύρω από εφαρμογές macOS με συμβολαιογραφική επικύρωση εξακολουθούν να εντοπίζουν το **`get-task-allow` σε ένθετα βοηθητικά προγράμματα** αντί στο κύριο δυαδικό αρχείο του γραφικού περιβάλλοντος. Όταν μια εφαρμογή ανώτατου επιπέδου φαίνεται hardened, απαριθμήστε τις **υπηρεσίες XPC**, τα **στοιχεία σύνδεσης**, τα **βοηθητικά εργαλεία** και τα CLI που περιλαμβάνονται στο πακέτο προτού εγκαταλείψετε την προσπάθεια:

```bash
find /Applications/Target.app -type f -perm -111 -print0 | while IFS= read -r -d '' bin; do
  codesign -d --entitlements - "$bin" 2>/dev/null | grep -q 'get-task-allow' && echo "$bin"
done
```

Ένα ένθετο εκτελέσιμο αρχείο με `get-task-allow` είναι συχνά το ευκολότερο σημείο για να προσαρτήσετε το `lldb`, να αποτυπώσετε ένα αρχείο core ή να αντλήσετε μνήμη με ένα προσαρμοσμένο πρόγραμμα-πελάτη `task_for_pid`, ακόμη κι όταν η κύρια εφαρμογή έχει ισχυρότερη προστασία.

## <span class="translation-source-anchor" id="selective-dumps-with-frida-or-userland-readers"></span>Επιλεκτικά dumps με Frida ή εργαλεία ανάγνωσης σε userland

Όταν ένα πλήρες core περιέχει υπερβολικό θόρυβο, συχνά είναι ταχύτερο να κάνετε dump μόνο των **ενδιαφερουσών αναγνώσιμων περιοχών** . Η Frida είναι ιδιαίτερα χρήσιμη, επειδή υποστηρίζει καλά την **στοχευμένη εξαγωγή** μόλις μπορέσετε να συνδεθείτε στη διεργασία.

Ενδεικτική προσέγγιση:

1. Απαριθμήστε τις περιοχές με δικαιώματα ανάγνωσης/εγγραφής
2. Φιλτράρετε ανά μονάδα, heap, στοίβα ή ανώνυμη μνήμη
3. Κάντε dump μόνο των περιοχών που περιέχουν υποψήφιες συμβολοσειρές, κλειδιά, protobuf, blob plist/XML ή αποκρυπτογραφημένο κώδικα/δεδομένα

Ελάχιστο παράδειγμα Frida για dump όλων των αναγνώσιμων ανώνυμων περιοχών:

```javascript
Process.enumerateRanges({ protection: 'rw-', coalesce: true }).forEach(function (range) {
  try {
    if (range.file) return;
    var dump = range.base.readByteArray(range.size);
    var f = new File('/tmp/' + range.base + '.bin', 'wb');
    f.write(dump);
    f.close();
  } catch (e) {}
});
```

Αυτό είναι χρήσιμο όταν θέλετε να αποφύγετε τεράστια αρχεία core και να συλλέξετε μόνο:

- Τμήματα του heap της εφαρμογής που περιέχουν μυστικά
- Ανώνυμες περιοχές που δημιουργούνται από προσαρμοσμένους packer ή loader
- Σελίδες κώδικα JIT / αποσυσκευασμένου κώδικα μετά την αλλαγή των δικαιωμάτων

Όταν ο στόχος συνεχίζει να **δεσμεύει / αποδεσμεύει μνήμη** ενώ κάνετε dump, προτιμήστε την πρωτόγονη λειτουργία **`readVolatile()`** της Frida αντί για την `readByteArray()` για ασταθείς περιοχές. Είναι πιο αργή, αλλά αποτρέπει τον τερματισμό του στόχου αν μια σελίδα καταστεί μη αναγνώσιμη στη μέση της ανάγνωσης. Για μεγαλύτερες αποκτήσεις, μπορεί επίσης να είναι πιο καθαρό να στέλνετε τμήματα μέσω ροής με `send(..., data)` και να τα συμπιέζετε στην πλευρά του controller, αντί να δημιουργείτε χιλιάδες μικρά αρχεία μέσα στον στόχο.

Υπάρχουν επίσης παλαιότερα εργαλεία userland, όπως το [`readmem`](https://github.com/gdbinit/readmem), αλλά είναι κυρίως χρήσιμα ως **αναφορές πηγαίου κώδικα** για dump απευθείας μέσω `task_for_pid`/`vm_read` και δεν συντηρούνται επαρκώς για σύγχρονες ροές εργασίας σε Apple Silicon.

## <span class="translation-source-anchor" id="heap--vm-snapshots-with-memgraph"></span>Στιγμιότυπα heap / VM με `.memgraph`

Αν σας ενδιαφέρουν κυρίως τα **αντικείμενα του heap**, η **προέλευση των εκχωρήσεων** ή ένα στιγμιότυπο που μπορεί να μεταφερθεί σε άλλο μηχάνημα, ένα `.memgraph` είναι συχνά πιο πρακτικό από ένα τεράστιο Mach-O core. Το εργαλείο `leaks` μπορεί να δημιουργήσει ένα από ζωντανή διεργασία:<sup>[[2]](#references)</sup>

```bash
# Capture a memory graph from a live process
leaks <pid> -outputGraph /tmp/target.memgraph

# Include richer object content when you expect to inspect strings / heap data offline
leaks <pid> -outputGraph /tmp/target-full.memgraph -fullContent
```

Έπειτα, κάντε διαλογή εκτός σύνδεσης με τα τυπικά εργαλεία της Apple:

```bash
vmmap /tmp/target.memgraph
heap /tmp/target.memgraph
stringdups /tmp/target-full.memgraph
malloc_history /tmp/target.memgraph 0xADDR
```

Το `stringdups` είναι ο κύριος λόγος για να διατηρείτε μια καταγραφή `-fullContent`, επειδή οι ετικέτες που περιγράφουν τα περιεχόμενα της μνήμης παραλείπονται από ένα ελάχιστο `.memgraph`.

Αυτό είναι ιδιαίτερα χρήσιμο όταν:

- Θέλετε ένα **μικρότερο στιγμιότυπο που μπορείτε να μοιραστείτε** αντί για ένα πλήρες core
- Το `MallocStackLogging` ήταν ενεργοποιημένο και θέλετε **ίχνη κλήσεων εκχώρησης**
- Γνωρίζετε ήδη μια **ενδιαφέρουσα διεύθυνση στο heap** και θέλετε να διερευνήσετε περαιτέρω με το `malloc_history`
- Χρειάζεστε μια γρήγορη **ανάλυση VM/heap** πριν αποφασίσετε αν αξίζει ο θόρυβος ενός πλήρους dump

### <span class="translation-source-anchor" id="differential-memgraph-triage"></span>Διαφορική διαλογή memgraph

Αν ελέγχετε τον τρόπο εκκίνησης του στόχου, ενεργοποιήστε την **καταγραφή ιστορικού εκχωρήσεων μνήμης** πριν από την εκκίνηση, ώστε τα μεταγενέστερα στιγμιότυπα να διατηρούν χρήσιμα ίχνη κλήσεων εκχώρησης/αποδέσμευσης:

```bash
env MallocStackLoggingNoCompact=1 /path/to/TargetBinary
```

Στη συνέχεια, καταγράψτε στιγμιότυπα γύρω από την ενέργεια που σας ενδιαφέρει και συγκρίνετέ τα εκτός σύνδεσης:

```bash
# Baseline before login / decrypt / unpack
leaks <pid> -outputGraph /tmp/pre.memgraph -fullContent -fullStackHistory

# Snapshot after the sensitive action
leaks <pid> -outputGraph /tmp/post.memgraph -fullContent -fullStackHistory

# Show only new leaks introduced after the baseline
leaks /tmp/post.memgraph -diffFrom=/tmp/pre.memgraph

# Walk from roots to one candidate allocation, or filter the whole tree by class / VM type
leaks /tmp/post.memgraph -traceTree 0xADDR
leaks /tmp/post.memgraph -referenceTree='CFData[50k+]'

# Pivot into the preserved stack history at the interesting high-water mark
malloc_history /tmp/post.memgraph -callTree -highWaterMark
```

Αυτός είναι ένας πρακτικός τρόπος για να απομονώσετε **αντικείμενα μετά τον έλεγχο ταυτότητας**, **μεγάλες `CFData` μνήμες προσωρινής αποθήκευσης** ή **ανώνυμες περιοχές VM** που εμφανίζονται μόνο μετά από στάδιο αποκρυπτογράφησης, αποσυσκευασίας ή ανάκτησης μυστικού.

## <span class="translation-source-anchor" id="swift-heavy-targets-swift-inspect"></span>Στόχοι με εκτεταμένη χρήση Swift: `swift-inspect`

Για εφαρμογές που διατηρούν δεδομένα υψηλής αξίας μέσα σε **αντικείμενα του περιβάλλοντος εκτέλεσης Swift**, το `swift-inspect` μπορεί να συμπληρώσει αποτελεσματικά τα LLDB ή Frida. Αντί να αποθηκεύσετε πρώτα τα πάντα, μπορείτε να αναζητήσετε συγκεκριμένες δομές του περιβάλλοντος εκτέλεσης Swift σε μια ενεργή διεργασία:

```bash
# Usually available from the Xcode / Swift toolchain
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
swift-inspect dump-concurrency <pid-or-name> # Darwin-only
```

Είναι χρήσιμο για τον εντοπισμό:

- Μεγάλων πινάκων Swift που αποθηκεύουν προσωρινά δεδομένα ενδιαφέροντος
- Εκχωρήσεων μεταδεδομένων που αποκαλύπτουν τύπους οι οποίοι φορτώνονται κατά τον χρόνο εκτέλεσης
- Κατάστασης ταυτόχρονης εκτέλεσης Swift (`Task`, σχέσεις μεταξύ actor και thread) πριν από μια πιο στοχευμένη αποτύπωση

Για περαιτέρω διαλογή αντικειμένων κατά τον χρόνο εκτέλεσης, μόλις μπορείτε ήδη να επιθεωρήσετε τη διεργασία, δείτε [την ειδική σελίδα για τα αντικείμενα στη μνήμη](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).

## <span class="translation-source-anchor" id="quick-triage-notes"></span>Σύντομες σημειώσεις διαλογής

- Το `sysctl vm.swapusage` εξακολουθεί να προσφέρει έναν γρήγορο τρόπο ελέγχου της **χρήσης του swap** και του αν το swap είναι **κρυπτογραφημένο**.
- Το `sleepimage` παραμένει σχετικό κυρίως σε περιπτώσεις **αδρανοποίησης/ασφαλούς ύπνου** , αλλά τα σύγχρονα συστήματα συνήθως το προστατεύουν· επομένως, θα πρέπει να αντιμετωπίζεται ως **πηγή τεχνουργημάτων προς έλεγχο** και όχι ως αξιόπιστη μέθοδος απόκτησης.
- Στις πρόσφατες εκδόσεις του macOS, η **αποτύπωση σε επίπεδο διεργασίας** είναι γενικά πιο ρεαλιστική από την **πλήρη απεικόνιση της φυσικής μνήμης** , εκτός αν ελέγχετε την πολιτική εκκίνησης, την κατάσταση του SIP και τη φόρτωση των kext.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Να επιτρέπεται ή όχι το get-task-allow: Ανάλυση ασφάλειας macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [2] [Σελίδα εγχειριδίου leaks(1)](https://keith.github.io/xcode-man-pages/leaks.1.html)

{{#include ../../../banners/hacktricks-training.md}}
