# <span class="translation-source-anchor" id="macos-apps---inspecting-debugging-and-fuzzing"></span>Εφαρμογές macOS - Επιθεώρηση, αποσφαλμάτωση και fuzzing

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="static-analysis"></span>Στατική ανάλυση

### <span class="translation-source-anchor" id="otool--objdump--nm"></span>otool και objdump και nm

```bash
otool -L /bin/ls #List dynamically linked libraries
otool -tv /bin/ps #Decompile application
```

```bash
objdump -m --dylibs-used /bin/ls #List dynamically linked libraries
objdump -m -h /bin/ls # Get headers information
objdump -m --syms /bin/ls # Check if the symbol table exists to get function names
objdump -m --full-contents /bin/ls # Dump every section
objdump -d /bin/ls # Dissasemble the binary
objdump --disassemble-symbols=_hello --x86-asm-syntax=intel toolsdemo #Disassemble a function using intel flavour
```

```bash
nm -m ./tccd # List of symbols
```

### <span class="translation-source-anchor" id="disarm-old-jtool2"></span>Disarm (παλιό jtool2)

Μπορείτε να [**κατεβάσετε το disarm από εδώ**](https://newosxbook.com/tools/disarm.html).

> [!TIP]
> Σημειώστε ότι το **`disarm`** μπορεί να λειτουργήσει και με συμπιεσμένα αρχεία IM4P (όπως το `kernelcache`) και να εξαγάγει μόνο τα απαιτούμενα τμήματα ή ακόμη και να αναλύσει το απαιτούμενο τμήμα χωρίς να το εξαγάγει.

```bash
export JCOLOR=1
ARCH=arm64e disarm -c -i -I --signature /path/bin # Get bin info and signature
ARCH=arm64e disarm -c -l /path/bin # Get binary sections
ARCH=arm64e disarm -c -L /path/bin # Get binary commands (dependencies included)
ARCH=arm64e disarm -c -S /path/bin # Get symbols (func names, strings...)
ARCH=arm64e disarm -c -d /path/bin # Get disasembled

disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache
JDEBUG=1 disarm -e filesets kernelcache.release.d23 # Extract filesets from kernelcache with debug info
disarm -r "code signature" /bin/ps # Check code signature of a binary
disarm -e "code signature" /bin/ps # Extract code signature of a binary
```


### <span class="translation-source-anchor" id="codesign--ldid"></span>Υπογραφή κώδικα / ldid

> [!TIP]
> **`Codesign`** υπάρχει στο **macOS** , ενώ το **`ldid`** υπάρχει στο **iOS**

```bash
# Get signer
codesign -vv -d /bin/ls 2>&1 | grep -E "Authority|TeamIdentifier"

# Check if the app’s contents have been modified
codesign --verify --verbose /Applications/Safari.app

# Get entitlements from the binary
codesign -d --entitlements :- /System/Applications/Automator.app # Check the TCC perms

# Check if the signature is valid
spctl --assess --verbose /Applications/Safari.app

# Sign a binary
codesign -s <cert-name-keychain> toolsdemo

# Get signature info
ldid -h <binary>

# Get entitlements
ldid -e <binary>

# Change entilements
## /tmp/entl.xml is a XML file with the new entitlements to add
ldid -S/tmp/entl.xml <binary>
```

### SuspiciousPackage

Το [**SuspiciousPackage**](https://mothersruin.com/software/SuspiciousPackage/get.html) είναι ένα χρήσιμο εργαλείο για την επιθεώρηση αρχείων **.pkg** (προγραμμάτων εγκατάστασης) και για να δείτε τι περιέχουν πριν από την εγκατάσταση.\
Αυτά τα προγράμματα εγκατάστασης διαθέτουν σενάρια bash `preinstall` και `postinstall`, τα οποία οι δημιουργοί κακόβουλου λογισμικού συνήθως εκμεταλλεύονται για να **διατηρούν** **το** **κακόβουλο λογισμικό**.

### hdiutil

Αυτό το εργαλείο **προσαρτά** αρχεία εικόνας δίσκου της Apple (`.dmg`), ώστε να μπορούν να επιθεωρηθούν πριν εκτελεστεί οτιδήποτε:

```bash
hdiutil attach ~/Downloads/Firefox\ 58.0.2.dmg
```

Θα προσαρτηθεί στο `/Volumes`

### <span class="translation-source-anchor" id="packed-binaries"></span>Συμπιεσμένα δυαδικά αρχεία

- Έλεγχος για υψηλή εντροπία
- Έλεγχος των συμβολοσειρών (αν δεν υπάρχουν σχεδόν καθόλου κατανοητές συμβολοσειρές, το αρχείο είναι συμπιεσμένο)
- Ο συμπιεστής UPX για macOS δημιουργεί μια ενότητα που ονομάζεται `__XHDR`.

## <span class="translation-source-anchor" id="static-objective-c-analysis"></span>Στατική ανάλυση Objective-C

### <span class="translation-source-anchor" id="metadata"></span>Μεταδεδομένα

> [!CAUTION]
> Σημειώστε ότι τα προγράμματα που έχουν γραφτεί σε Objective-C **διατηρούν** τις δηλώσεις των κλάσεών τους **όταν** **μεταγλωττίζονται** σε [δυαδικά αρχεία Mach-O](../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md). Τέτοιες δηλώσεις κλάσεων **περιλαμβάνουν** το όνομα και τον τύπο των εξής:

- Των ορισμένων διεπαφών
- Των μεθόδων των διεπαφών
- Οι μεταβλητές στιγμιοτύπου της διεπαφής
- Τα πρωτόκολλα που ορίζονται

Σημειώστε ότι αυτά τα ονόματα μπορεί να έχουν συγκαλυφθεί, ώστε να δυσκολέψουν την αντίστροφη μηχανική του δυαδικού αρχείου.

### <span class="translation-source-anchor" id="function-calling"></span>Κλήση συναρτήσεων

Όταν καλείται μια συνάρτηση σε ένα δυαδικό αρχείο που χρησιμοποιεί Objective-C, ο μεταγλωττισμένος κώδικας δεν καλεί απευθείας αυτή τη συνάρτηση, αλλά καλεί την **`objc_msgSend`**. Αυτή θα καλέσει την τελική συνάρτηση:

![Μεταδεδομένα - Κλήση συναρτήσεων: Όταν καλείται μια συνάρτηση σε ένα δυαδικό αρχείο που χρησιμοποιεί Objective-C, ο μεταγλωττισμένος κώδικας δεν καλεί απευθείας αυτή τη συνάρτηση, αλλά καλεί την objc_msgSend. Αυτή θα...](<../../../images/image (305).png>)

Οι παράμετροι που αναμένει αυτή η συνάρτηση είναι:

- Η πρώτη παράμετρος (**self**) είναι «ένας δείκτης που δείχνει στο **στιγμιότυπο της κλάσης που πρόκειται να λάβει το μήνυμα**». Ή, πιο απλά, είναι το αντικείμενο στο οποίο καλείται η μέθοδος. Αν η μέθοδος είναι μέθοδος κλάσης, αυτό θα είναι ένα στιγμιότυπο του αντικειμένου της κλάσης (ως συνόλου), ενώ για μια μέθοδο στιγμιοτύπου, το self θα δείχνει σε ένα αντικείμενο που αποτελεί στιγμιότυπο της κλάσης.
- Η δεύτερη παράμετρος (**op**) είναι «ο επιλογέας της μεθόδου που χειρίζεται το μήνυμα». Και πάλι, πιο απλά, είναι απλώς το **όνομα της μεθόδου.**
- Οι υπόλοιπες παράμετροι είναι τυχόν **τιμές που απαιτούνται από τη μέθοδο** (op).

Δείτε πώς μπορείτε να **λάβετε εύκολα αυτές τις πληροφορίες με το `lldb` σε ARM64** σε αυτή τη σελίδα:


{{#ref}}
arm64-basic-assembly.md
{{#endref}}

x64:

| **Όρισμα**      | **Καταχωρητής**                                                    | **(για) objc_msgSend**                                 |
| ----------------- | --------------------------------------------------------------- | ------------------------------------------------------ |
| **1ο όρισμα**  | **rdi**                                                         | **self: αντικείμενο στο οποίο καλείται η μέθοδος** |
| **2ο όρισμα**  | **rsi**                                                         | **op: όνομα της μεθόδου**                             |
| **3ο όρισμα**  | **rdx**                                                         | **1ο όρισμα της μεθόδου**                         |
| **4ο όρισμα**  | **rcx**                                                         | **2ο όρισμα της μεθόδου**                         |
| **5ο όρισμα**  | **r8**                                                          | **3ο όρισμα της μεθόδου**                         |
| **6ο όρισμα**  | **r9**                                                          | **4ο όρισμα της μεθόδου**                         |
| **7ο όρισμα και επόμενα** | <p><strong>rsp+</strong><br><strong>(στη στοίβα)</strong></p> | **5ο όρισμα και επόμενα της μεθόδου**                        |

### <span class="translation-source-anchor" id="dump-objectivec-metadata"></span>Απόρριψη μεταδεδομένων Objective-C

### Dynadump

Το [**Dynadump**](https://github.com/DerekSelander/dynadump) είναι ένα εργαλείο για την εξαγωγή των δηλώσεων κλάσεων από δυαδικά αρχεία Objective-C. Το GitHub αναφέρει dylib, αλλά το εργαλείο λειτουργεί και με εκτελέσιμα αρχεία.

```bash
./dynadump dump /path/to/bin
```

Κατά τη στιγμή της σύνταξης, αυτό είναι **το εργαλείο που λειτουργεί καλύτερα**.

#### <span class="translation-source-anchor" id="regular-tools"></span>Συνήθη εργαλεία

```bash
nm --dyldinfo-only /path/to/bin
otool -ov /path/to/bin
objdump --macho --objc-meta-data /path/to/bin
```

#### class-dump

Το [**class-dump**](https://github.com/nygard/class-dump/) είναι το αρχικό εργαλείο για τη δημιουργία δηλώσεων για τις κλάσεις, τις κατηγορίες και τα πρωτόκολλα σε μορφοποιημένο κώδικα Objective-C.

Είναι παλιό και δεν συντηρείται, επομένως πιθανότατα δεν θα λειτουργεί σωστά.

#### ICDump

Το [**iCDump**](https://github.com/romainthomas/iCDump) είναι ένα σύγχρονο, διαλειτουργικό εργαλείο εξαγωγής κλάσεων Objective-C. Σε σύγκριση με τα υπάρχοντα εργαλεία, το iCDump μπορεί να εκτελείται ανεξάρτητα από το οικοσύστημα της Apple και παρέχει διασυνδέσεις Python.

```python
import icdump
metadata = icdump.objc.parse("/path/to/bin")

print(metadata.to_decl())
```

## <span class="translation-source-anchor" id="static-swift-analysis"></span>Στατική ανάλυση Swift

Με τα δυαδικά αρχεία Swift, χάρη στη συμβατότητα με το Objective-C, μερικές φορές μπορείτε να εξαγάγετε δηλώσεις χρησιμοποιώντας το [class-dump](https://github.com/nygard/class-dump/), αλλά όχι πάντα.

Με τις γραμμές εντολών **`jtool -l`** ή **`otool -l`** μπορείτε να βρείτε αρκετές ενότητες που ξεκινούν με το πρόθεμα **`__swift5`** :

```bash
jtool2 -l /Applications/Stocks.app/Contents/MacOS/Stocks
LC 00: LC_SEGMENT_64              Mem: 0x000000000-0x100000000    __PAGEZERO
LC 01: LC_SEGMENT_64              Mem: 0x100000000-0x100028000    __TEXT
    [...]
    Mem: 0x100026630-0x100026d54        __TEXT.__swift5_typeref
    Mem: 0x100026d60-0x100027061        __TEXT.__swift5_reflstr
    Mem: 0x100027064-0x1000274cc        __TEXT.__swift5_fieldmd
    Mem: 0x1000274cc-0x100027608        __TEXT.__swift5_capture
    [...]
```

Μπορείτε να βρείτε περισσότερες πληροφορίες σχετικά με τις [**πληροφορίες που αποθηκεύονται σε αυτές τις ενότητες σε αυτήν την ανάρτηση ιστολογίου**](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html).<sup>[[5]](#references)</sup>

Επιπλέον, **τα δυαδικά αρχεία Swift μπορεί να περιέχουν σύμβολα** (για παράδειγμα, οι βιβλιοθήκες πρέπει να αποθηκεύουν σύμβολα ώστε να μπορούν να κληθούν οι συναρτήσεις τους). Τα **σύμβολα συνήθως περιέχουν πληροφορίες για το όνομα της συνάρτησης** και τα χαρακτηριστικά με άσχημη μορφή, επομένως είναι πολύ χρήσιμα και υπάρχουν «**αποδιαμορφωτές»** που μπορούν να ανακτήσουν το αρχικό όνομα:

```bash
# Ghidra plugin
https://github.com/ghidraninja/ghidra_scripts/blob/master/swift_demangler.py

# Swift cli
swift demangle
```

## <span class="translation-source-anchor" id="dynamic-analysis"></span>Δυναμική ανάλυση

> [!WARNING]
> **Μην απενεργοποιείτε το SIP ως προεπιλεγμένο βήμα αποσφαλμάτωσης.** Οι εκδόσεις ανάπτυξης με το `com.apple.security.get-task-allow` μπορούν να αποσφαλματωθούν με ενεργό το SIP. Ελέγξτε τον στόχο με το `codesign -d --entitlements :- /path/to/binary` πριν δοκιμάσετε το LLDB. Ένα δικαίωμα αποσφαλμάτωσης από μόνο του δεν παρέχει πρόσβαση σε στόχους που προστατεύονται από το SIP.<sup>[[15]](#references)</sup>
>
> Μια διανεμόμενη εφαρμογή με ενεργοποιημένο το hardened runtime συνήθως παραλείπει το `get-task-allow` και αποκλείει τη σύνδεση του αποσφαλματωτή. Αν είναι δυνατόν, χρησιμοποιήστε μια έκδοση αποσφαλμάτωσης που παρέχεται από τον προγραμματιστή· η εκ νέου υπογραφή ενός προσωρινού αντιγράφου μπορεί να αλλάξει τη συμπεριφορά που εξετάζεται. Αν ένας προστατευμένος στόχος απαιτεί απενεργοποίηση του SIP, χρησιμοποιήστε ένα αποκλειστικό μηχάνημα δοκιμών ή μια εικονική μηχανή αντί για μηχάνημα στο οποίο βασίζεστε.<sup>[[16]](#references)</sup>
>
> Παλαιότερες οδηγίες για έναν προστατευμένο στόχο σε απομονωμένο περιβάλλον δοκιμών ανέφεραν τις εξής εναλλακτικές:
>
> Σημειώστε ότι για την αποσφαλμάτωση δυαδικών αρχείων, πρέπει να απενεργοποιηθεί το SIP (`csrutil disable` ή `csrutil enable --without debug`) ή να αντιγραφούν τα δυαδικά αρχεία σε έναν προσωρινό φάκελο και να αφαιρεθεί η υπογραφή με `codesign --remove-signature <binary-path>` ή να επιτραπεί η αποσφαλμάτωση του δυαδικού αρχείου (μπορείτε να χρησιμοποιήσετε [αυτό το σενάριο](https://gist.github.com/carlospolop/a66b8d72bb8f43913c4b5ae45672578b))
>
> Αυτό δεν αποτελεί γενική απαίτηση του SIP: προτιμήστε μια έκδοση αποσφαλμάτωσης και λάβετε υπόψη ότι η αντιγραφή ή η αλλαγή υπογραφής μπορεί να μεταβάλει τη συμπεριφορά που εξετάζεται.

> [!WARNING]
> Σημειώστε ότι για την **οργανοποίηση δυαδικών αρχείων συστήματος** (όπως το `cloudconfigurationd`) στο macOS, **το SIP πρέπει να είναι απενεργοποιημένο** (η απλή αφαίρεση της υπογραφής δεν αρκεί).

### <span class="translation-source-anchor" id="apis"></span>API

Το macOS παρέχει ορισμένα ενδιαφέροντα API που δίνουν πληροφορίες για τις διεργασίες:

- `proc_info`: Αυτό είναι το κύριο API και παρέχει πολλές πληροφορίες για κάθε διεργασία. Πρέπει να είστε root για να λάβετε πληροφορίες για άλλες διεργασίες, αλλά δεν χρειάζεστε ειδικά δικαιώματα ή θύρες mach.
- `libsysmon.dylib`: Παρέχει πληροφορίες διεργασιών μέσω συναρτήσεων XPC, αλλά οι καλούντες χρειάζονται το δικαίωμα `com.apple.sysmond.client`.

### <span class="translation-source-anchor" id="stackshot--microstackshots"></span>Stackshot και microstackshots

Η **λήψη stackshot** είναι μια τεχνική που χρησιμοποιείται για την καταγραφή της κατάστασης των διεργασιών, συμπεριλαμβανομένων των στοίβων κλήσεων όλων των ενεργών νημάτων. Αυτό είναι ιδιαίτερα χρήσιμο για την αποσφαλμάτωση, την ανάλυση επιδόσεων και την κατανόηση της συμπεριφοράς του συστήματος σε μια συγκεκριμένη χρονική στιγμή. Στα iOS και macOS, η λήψη stackshot μπορεί να πραγματοποιηθεί με διάφορα εργαλεία και μεθόδους, όπως τα εργαλεία **`sample`** και **`spindump`**.

### <span class="translation-source-anchor" id="sysdiagnose"></span>Διαγνωστικά συστήματος

Αυτό το εργαλείο (`/usr/bini/ysdiagnose`) συλλέγει ουσιαστικά πολλές πληροφορίες από τον υπολογιστή σας εκτελώντας δεκάδες διαφορετικές εντολές, όπως `ps`, `zprint`...

Πρέπει να εκτελείται ως **root** , ενώ ο δαίμονας `/usr/libexec/sysdiagnosed` διαθέτει πολύ ενδιαφέροντα δικαιώματα, όπως `com.apple.system-task-ports` και `get-task-allow`.

Το plist του βρίσκεται στη θέση `/System/Library/LaunchDaemons/com.apple.sysdiagnose.plist` και δηλώνει 3 MachServices:

- `com.apple.sysdiagnose.CacheDelete`: Διαγράφει παλιά αρχεία αρχειοθέτησης στο /var/rmp
- `com.apple.sysdiagnose.kernel.ipc`: Ειδική θύρα 23 (πυρήνας)
- `com.apple.sysdiagnose.service.xpc`: Διεπαφή λειτουργίας χρήστη μέσω της κλάσης Obj-C `Libsysdiagnose`. Μπορούν να μεταβιβαστούν τρία ορίσματα σε ένα dict (`compress`, `display`, `run`)

### <span class="translation-source-anchor" id="unified-logs"></span>Ενοποιημένα αρχεία καταγραφής

Το macOS δημιουργεί εκτενή αρχεία καταγραφής που είναι χρήσιμα κατά την ανάλυση της συμπεριφοράς μιας εφαρμογής.

Ορισμένα πεδία των αρχείων καταγραφής περιέχουν την ετικέτα `<private>` για να αποκρύπτουν πληροφορίες που αποκαλύπτουν την ταυτότητα του χρήστη ή της συσκευής. Παλαιότερες οδηγίες περιγράφουν μερικές φορές την εγκατάσταση πιστοποιητικού για την εμφάνιση αυτών των πεδίων· οι τρέχουσες οδηγίες αποσφαλμάτωσης χρησιμοποιούν αντ' αυτού ένα προφίλ διαμόρφωσης με ρητά καθορισμένο πεδίο εφαρμογής και `Enable-Private-Data`, ή το `OSLogPreferences` ανά εφαρμογή, και η συμπεριφορά μπορεί να διαφέρει ανά υποσύστημα και έκδοση macOS. Η παλαιότερη συζήτηση για τα πιστοποιητικά/προφίλ διατηρείται στις αναφορές. <sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

### Hopper

#### <span class="translation-source-anchor" id="left-panel"></span>Αριστερό τμήμα

Στο αριστερό τμήμα του Hopper μπορείτε να δείτε τα σύμβολα (**Ετικέτες**) του δυαδικού αρχείου, τη λίστα διαδικασιών και συναρτήσεων (**Proc**) και τις συμβολοσειρές (**Str**). Δεν πρόκειται για όλες τις συμβολοσειρές, αλλά για εκείνες που ορίζονται σε διάφορα μέρη του αρχείου Mach-O (όπως _cstring ή_ `objc_methname`).

#### <span class="translation-source-anchor" id="middle-panel"></span>Μεσαίο τμήμα

Στο μεσαίο τμήμα μπορείτε να δείτε τον **αποσυναρμολογημένο κώδικα**. Μπορείτε να τον δείτε ως **ακατέργαστη** αποσυναρμολόγηση, ως **γράφημα**, ως **απομεταγλωττισμένο** κώδικα και ως **δυαδικό** , κάνοντας κλικ στο αντίστοιχο εικονίδιο:

<figure><img src="../../../images/image (343).png" alt=""><figcaption></figcaption></figure>

Κάνοντας δεξί κλικ σε ένα αντικείμενο κώδικα, μπορείτε να δείτε τις **αναφορές προς/από αυτό το αντικείμενο** ή ακόμη και να αλλάξετε το όνομά του (αυτό δεν λειτουργεί στον απομεταγλωττισμένο ψευδοκώδικα):

<figure><img src="../../../images/image (1117).png" alt=""><figcaption></figcaption></figure>

Επιπλέον, **στο κάτω μέρος του μεσαίου τμήματος μπορείτε να γράψετε εντολές Python**.

#### <span class="translation-source-anchor" id="right-panel"></span>Δεξί τμήμα

Στο δεξί τμήμα μπορείτε να δείτε ενδιαφέρουσες πληροφορίες, όπως το **ιστορικό πλοήγησης** (ώστε να γνωρίζετε πώς φτάσατε στην τρέχουσα κατάσταση), το **γράφημα κλήσεων**, όπου μπορείτε να δείτε όλες τις **συναρτήσεις που καλούν αυτήν τη συνάρτηση** και όλες τις συναρτήσεις που **καλεί αυτή η συνάρτηση**, καθώς και πληροφορίες για τις **τοπικές μεταβλητές** .

### dtrace

Επιτρέπει στους χρήστες να έχουν πρόσβαση σε εφαρμογές σε εξαιρετικά **χαμηλό επίπεδο** και παρέχει στους χρήστες τη δυνατότητα να **ανιχνεύουν** **προγράμματα** και ακόμη και να αλλάζουν τη ροή εκτέλεσής τους. Το Dtrace χρησιμοποιεί **ανιχνευτές** , οι οποίοι **τοποθετούνται σε όλο τον πυρήνα** και βρίσκονται σε θέσεις όπως η αρχή και το τέλος των κλήσεων συστήματος.

Το DTrace χρησιμοποιεί τη συνάρτηση **`dtrace_probe_create`** για να δημιουργήσει έναν ανιχνευτή για κάθε κλήση συστήματος. Αυτοί οι ανιχνευτές μπορούν να ενεργοποιηθούν στο **σημείο εισόδου και εξόδου κάθε κλήσης συστήματος**. Η αλληλεπίδραση με το DTrace γίνεται μέσω του /dev/dtrace, το οποίο είναι διαθέσιμο μόνο στον χρήστη root.<sup>[[1]](#references)</sup>

> [!TIP]
> Για να ενεργοποιήσετε το Dtrace χωρίς να απενεργοποιήσετε πλήρως την προστασία SIP, μπορείτε να εκτελέσετε σε λειτουργία ανάκτησης: `csrutil enable --without dtrace`
>
> Μπορείτε επίσης να χρησιμοποιήσετε τα **`dtrace`** ή **`dtruss`** σε δυαδικά αρχεία που **έχετε μεταγλωττίσει**.

Οι διαθέσιμοι ανιχνευτές του dtrace μπορούν να εμφανιστούν με:

```bash
dtrace -l | head
   ID   PROVIDER            MODULE                          FUNCTION NAME
    1     dtrace                                                     BEGIN
    2     dtrace                                                     END
    3     dtrace                                                     ERROR
   43    profile                                                     profile-97
   44    profile                                                     profile-199
```

Το όνομα του ανιχνευτή αποτελείται από τέσσερα μέρη: τον πάροχο, τη μονάδα, τη συνάρτηση και το όνομα (`fbt:mach_kernel:ptrace:entry`). Αν δεν καθορίσετε κάποιο μέρος του ονόματος, το Dtrace θα χρησιμοποιήσει ένα σύμβολο υποκατάστασης για αυτό το μέρος.

Για να ρυθμίσουμε το DTrace ώστε να ενεργοποιεί ανιχνευτές και να καθορίζει τις ενέργειες που θα εκτελούνται όταν ενεργοποιούνται, θα χρειαστεί να χρησιμοποιήσουμε τη γλώσσα D.

Μια πιο λεπτομερής εξήγηση και περισσότερα παραδείγματα βρίσκονται στο [https://illumos.org/books/dtrace/chp-intro.html](https://illumos.org/books/dtrace/chp-intro.html)

#### <span class="translation-source-anchor" id="examples"></span>Παραδείγματα

Εκτελέστε το `man -k dtrace` για να εμφανίσετε τα **διαθέσιμα σενάρια DTrace**. Παράδειγμα: `sudo dtruss -n binary`

- Σε γραμμή

```bash
#Count the number of syscalls of each running process
sudo dtrace -n 'syscall:::entry {@[execname] = count()}'
```

- σενάριο

```bash
syscall:::entry
/pid == $1/
{
}

#Log every syscall of a PID
sudo dtrace -s script.d 1234
```

```bash
syscall::open:entry
{
    printf("%s(%s)", probefunc, copyinstr(arg0));
}
syscall::close:entry
{
        printf("%s(%d)\n", probefunc, arg0);
}

#Log files opened and closed by a process
sudo dtrace -s b.d -c "cat /etc/hosts"
```

```bash
syscall:::entry
{
        ;
}
syscall:::return
{
        printf("=%d\n", arg1);
}

#Log sys calls with values
sudo dtrace -s syscalls_info.d -c "cat /etc/hosts"
```

### dtruss

```bash
dtruss -c ls #Get syscalls of ls
dtruss -c -p 1000 #get syscalls of PID 1000
```

### kdebug

Είναι μια υποδομή ανίχνευσης του πυρήνα. Οι τεκμηριωμένοι κωδικοί βρίσκονται στο **`/usr/share/misc/trace.codes`**.

Εργαλεία όπως τα `latency`, `sc_usage`, `fs_usage` και `trace` το χρησιμοποιούν εσωτερικά.

Για τη διασύνδεση με το `kdebug` χρησιμοποιείται το `sysctl` μέσω του χώρου ονομάτων `kern.kdebug`, ενώ τα MIB προς χρήση βρίσκονται στο `sys/sysctl.h` και οι συναρτήσεις υλοποιούνται στο `bsd/kern/kdebug.c`.

Για την αλληλεπίδραση με το kdebug μέσω προσαρμοσμένου προγράμματος-πελάτη, τα βήματα είναι συνήθως τα εξής:

- Αφαιρέστε τις υπάρχουσες ρυθμίσεις με το KERN_KDSETREMOVE
- Ορίστε την ανίχνευση με τα KERN_KDSETBUF και KERN_KDSETUP
- Χρησιμοποιήστε το KERN_KDGETBUF για να λάβετε τον αριθμό των καταχωρίσεων της προσωρινής μνήμης
- Αφαιρέστε το δικό σας πρόγραμμα-πελάτη από την ανίχνευση με το KERN_KDPINDEX
- Ενεργοποιήστε την ιχνηλάτηση με το KERN_KDENABLE
- Διαβάστε το buffer καλώντας το KERN_KDREADTR
- Για να αντιστοιχίσετε κάθε νήμα στη διεργασία του, καλέστε το KERN_KDTHRMAP.

Για να λάβετε αυτές τις πληροφορίες, μπορείτε να χρησιμοποιήσετε το εργαλείο της Apple **`trace`** ή το προσαρμοσμένο εργαλείο [kDebugView (kdv)](https://newosxbook.com/tools/kdv.html).

**Σημειώστε ότι το Kdebug είναι διαθέσιμο μόνο για 1 πελάτη κάθε φορά.** Επομένως, μπορεί να εκτελείται μόνο ένα εργαλείο που χρησιμοποιεί το k-debug κάθε φορά.

### ktrace

Τα API `ktrace_*` προέρχονται από το `libktrace.dylib`, το οποίο περιβάλλει τα API του `Kdebug`. Έτσι, ένας client μπορεί απλώς να καλέσει τα `ktrace_session_create` και `ktrace_events_[single/class]` για να ορίσει callbacks σε συγκεκριμένους κωδικούς και, στη συνέχεια, να ξεκινήσει τη διαδικασία με το `ktrace_start`.

Μπορείτε να χρησιμοποιήσετε αυτό το εργαλείο ακόμη και με ενεργοποιημένο το **SIP**

Ως clients μπορείτε να χρησιμοποιήσετε το βοηθητικό πρόγραμμα `ktrace`:

```bash
ktrace trace -s -S -t c -c ls | grep "ls("
```

Ή το `tailspin`.

### kperf

Χρησιμοποιείται για τη δημιουργία προφίλ σε επίπεδο πυρήνα και βασίζεται σε κλήσεις του `Kdebug`.

Βασικά, ελέγχεται η καθολική μεταβλητή `kernel_debug_active` και, αν είναι ενεργή, καλείται η `kperf_kdebug_handler` με τον κωδικό `Kdebug` και τη διεύθυνση του frame του πυρήνα που πραγματοποιεί την κλήση. Αν ο κωδικός `Kdebug` αντιστοιχεί σε έναν από τους επιλεγμένους, λαμβάνονται οι «ενέργειες» που έχουν διαμορφωθεί ως bitmap (δείτε το `osfmk/kperf/action.h` για τις διαθέσιμες επιλογές).

Το Kperf διαθέτει επίσης πίνακα MIB sysctl: (ως root) `sysctl kperf`. Αυτός ο κώδικας βρίσκεται στο `osfmk/kperf/kperfbsd.c`.

Επιπλέον, ένα υποσύνολο των λειτουργιών του Kperf βρίσκεται στο `kpc`, το οποίο παρέχει πληροφορίες για τους μετρητές απόδοσης του μηχανήματος.

### ProcessMonitor

Το [**ProcessMonitor**](https://objective-see.com/products/utilities.html#ProcessMonitor) είναι ένα πολύ χρήσιμο εργαλείο για τον έλεγχο των ενεργειών που σχετίζονται με διεργασίες και εκτελεί μια διεργασία (για παράδειγμα, την παρακολούθηση των νέων διεργασιών που δημιουργεί).

### SpriteTree

Το [**SpriteTree**](https://themittenmac.com/tools/) είναι ένα εργαλείο που εκτυπώνει τις σχέσεις μεταξύ διεργασιών.\
Πρέπει να παρακολουθήσετε το Mac σας με μια εντολή όπως η **`sudo eslogger fork exec rename create > cap.json`** (το τερματικό από το οποίο εκκινείται απαιτεί FDA). Στη συνέχεια, μπορείτε να φορτώσετε το json σε αυτό το εργαλείο για να δείτε όλες τις σχέσεις:

<figure><img src="../../../images/image (1182).png" alt="" width="375"><figcaption></figcaption></figure>

### FileMonitor

Το [**FileMonitor**](https://objective-see.com/products/utilities.html#FileMonitor) παρακολουθεί συμβάντα αρχείων, όπως τη δημιουργία, την τροποποίηση και τη διαγραφή.

### Crescendo

Το [**Crescendo**](https://github.com/SuprHackerSteve/Crescendo) είναι ένα εργαλείο γραφικού περιβάλλοντος με εμφάνιση και αίσθηση που μπορεί να γνωρίζουν οι χρήστες Windows από το _Procmon_ της Microsoft Sysinternals. Αυτό το εργαλείο επιτρέπει την έναρξη και τη διακοπή της καταγραφής διαφόρων τύπων συμβάντων, το φιλτράρισμά τους ανά κατηγορία, όπως αρχεία, διεργασίες, δίκτυο κ.λπ., καθώς και την αποθήκευση των καταγεγραμμένων συμβάντων σε μορφή JSON.

### Apple Instruments

Το [**Apple Instruments**](https://developer.apple.com/library/archive/documentation/Performance/Conceptual/CellularBestPractices/Appendix/Appendix.html) αποτελεί μέρος των εργαλείων προγραμματιστή του Xcode και χρησιμοποιείται για την παρακολούθηση της απόδοσης εφαρμογών, τον εντοπισμό διαρροών μνήμης και την παρακολούθηση δραστηριότητας του συστήματος αρχείων.

![Crescendo - Apple Instruments: Το Apple Instruments αποτελεί μέρος των εργαλείων προγραμματιστή του Xcode και χρησιμοποιείται για την παρακολούθηση της απόδοσης εφαρμογών, τον εντοπισμό διαρροών μνήμης και την παρακολούθηση δραστηριότητας του συστήματος αρχείων](<../../../images/image (1138).png>)

### fs_usage

Επιτρέπει την παρακολούθηση ενεργειών που εκτελούνται από διεργασίες:

```bash
fs_usage -w -f filesys ls #This tracks filesystem actions of proccess names containing ls
fs_usage -w -f network curl #This tracks network actions
```

### TaskExplorer

Το [**Taskexplorer**](https://objective-see.com/products/taskexplorer.html) είναι χρήσιμο για να δείτε τις **βιβλιοθήκες** που χρησιμοποιεί ένα δυαδικό αρχείο, τα **αρχεία** που χρησιμοποιεί και τις **συνδέσεις** δικτύου.\
Ελέγχει επίσης τις διεργασίες του δυαδικού αρχείου μέσω του **virustotal** και εμφανίζει πληροφορίες σχετικά με το δυαδικό αρχείο.

## PT_DENY_ATTACH <a href="#page-title" id="page-title"></a>

Στο [**αυτή την ανάρτηση ιστολογίου**](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html) θα βρείτε ένα παράδειγμα για το πώς να **αποσφαλματώσετε έναν εκτελούμενο δαίμονα** που χρησιμοποίησε το **`PT_DENY_ATTACH`** για να αποτρέψει την αποσφαλμάτωση, ακόμη και όταν το SIP ήταν απενεργοποιημένο.<sup>[[6]](#references)</sup>

Το `PT_DENY_ATTACH` είναι ένα αίτημα `ptrace(2)` ειδικό για το Darwin, με τιμή **31** (`0x1f`), ενώ τα άλλα ορίσματα αγνοούνται. Μια διεργασία μπορεί να το καλέσει απευθείας, χωρίς διακλάδωση, για να απορρίψει τη μελλοντική ιχνηλάτηση από τη γονική διεργασία.<sup>[[10]](#references)[[12]](#references)</sup>

```c
#include <sys/ptrace.h>

if (ptrace(PT_DENY_ATTACH, 0, 0, 0) == -1) {
    /* A debugger may already be present. */
}
```

### <span class="translation-source-anchor" id="xnu-state-and-call-ordering"></span>Κατάσταση XNU και σειρά κλήσεων

Το αποτέλεσμα εξαρτάται από το ποιο αίτημα `ptrace` φτάνει πρώτο στο XNU:<sup>[[11]](#references)[[12]](#references)</sup>

- **Το LLDB συνδέεται πρώτο:** Το `debugserver` χρησιμοποιεί το `PT_ATTACHEXC`· το XNU το μετατρέπει σε `PT_ATTACH`, εκτελεί εξουσιοδότηση `KAUTH_PROCESS_CANTRACE` και ορίζει το `P_LTRACED` στον στόχο. Ένα επόμενο `PT_DENY_ATTACH` εντοπίζει αυτή τη σημαία και τερματίζει τον στόχο με `W_EXITCODE(ENOTSUP, 0)`, κάτι που συνήθως εμφανίζεται στο LLDB ως κατάσταση **45** (`0x2d`).
- **Ο στόχος αρνείται πρώτος:** Το XNU ορίζει το `P_LNOATTACH`. Μια μεταγενέστερη προσπάθεια σύνδεσης απορρίπτεται από την εξουσιοδότηση ιχνηλάτησης διεργασιών· η διαδρομή σφάλματος της σύνδεσης εντοπίζει το `P_LNOATTACH` και στέλνει `SIGSEGV` στη διεργασία που επιχειρεί τη σύνδεση, κάτι που μπορεί να εμφανιστεί στο LLDB ως απώλεια της σύνδεσης με το `debugserver`.

Για να διακρίνετε αυτές τις περιπτώσεις, ενεργοποιήστε την καταγραφή του `debugserver` πριν από την εκκίνηση ή τη σύνδεση και ελέγξτε τα αιτήματά του `ptrace`:<sup>[[12]](#references)</sup>

```bash
export LLDB_DEBUGSERVER_LOG_FILE=./debugserver.log
lldb ./target                 # or: lldb -p <pid>
grep ptrace ./debugserver.log
```

### <span class="translation-source-anchor" id="arm64-static-identification-and-bypass"></span>Στατικός εντοπισμός και παράκαμψη σε ARM64

Σε ένα μη συγκαλυμμένο Mach-O ARM64, εντοπίστε το εισαγόμενο stub `_ptrace` και ελέγξτε τα σημεία κλήσης. Το πρώτο ακέραιο όρισμα μεταβιβάζεται στο `w0`, επομένως αυτή η ακολουθία αποκαλύπτει απευθείας το αίτημα κατά της αποσφαλμάτωσης. Η απουσία της εισαγωγής δεν είναι οριστική ένδειξη, καθώς ο κώδικας μπορεί να επιλύει δυναμικά το `ptrace`. Ένα εισαγόμενο `_sysctl` μπορεί επίσης να υποδηλώνει ελέγχους κατά του debugging, αν και μπορεί και αυτό να επιλυθεί δυναμικά.<sup>[[7]](#references)[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x1f            ; PT_DENY_ATTACH
bl      imp___stubs__ptrace
```

Στο δείγμα που παρουσιάζεται, η τροποποίηση της άμεσης τιμής από `0x1f` σε `0x0` αλλάζει το αίτημα σε `PT_TRACE_ME` και επιτρέπει στο πρόγραμμα να συνεχίσει υπό το LLDB. Αυτό είναι μια **παράκαμψη ειδική για το δείγμα**, όχι μια γενική κενή ενέργεια: εξετάστε τους ελέγχους της τιμής επιστροφής και τη ροή ελέγχου του καλούντος πριν επιλέξετε αν θα αλλάξετε το αίτημα, θα παραλείψετε την κλήση ή θα εξαναγκάσετε επιτυχή επιστροφή.<sup>[[10]](#references)[[12]](#references)</sup>

```armasm
movz    w0, #0x0             ; PT_TRACE_ME
bl      imp___stubs__ptrace
```

### lldb

Το **lldb** είναι το **de facto εργαλείο** για **αποσφαλμάτωση** δυαδικών αρχείων στο **macOS**.

```bash
lldb ./malware.bin
lldb -p 1122
lldb -n malware.bin
lldb -n malware.bin --waitfor
```

Μπορείτε να ορίσετε τη γεύση intel όταν χρησιμοποιείτε το lldb, δημιουργώντας ένα αρχείο με όνομα **`.lldbinit`** στον προσωπικό σας φάκελο, με την ακόλουθη γραμμή:

```bash
settings set target.x86-disassembly-flavor intel
```

> [!WARNING]
> Μέσα στο lldb, αποθηκεύστε ένα στιγμιότυπο διεργασίας με `process save-core`

<table data-header-hidden>
<thead><tr><th width="225"></th><th></th></tr></thead>
<tbody>
<tr><td><strong>Εντολή (lldb)</strong></td><td><strong>Περιγραφή</strong></td></tr>
<tr><td><strong><code>run (r)</code></strong></td><td>Ξεκινήστε την εκτέλεση, η οποία θα συνεχιστεί μέχρι να συναντηθεί ένα σημείο διακοπής ή να τερματιστεί η διεργασία.</td></tr>
<tr><td><strong><code>process launch --stop-at-entry</code></strong></td><td>Ξεκινήστε την εκτέλεση και σταματήστε στο σημείο εισόδου.</td></tr>
<tr><td><strong><code>continue (c)</code></strong></td><td>Συνεχίστε την εκτέλεση της διεργασίας υπό αποσφαλμάτωση.</td></tr>
<tr><td><strong><code>nexti (n / ni)</code></strong></td><td>Εκτελέστε την επόμενη εντολή. Αυτή η εντολή παραλείπει τις κλήσεις συναρτήσεων.</td></tr>
<tr><td><strong><code>stepi (s / si)</code></strong></td><td>Εκτελέστε την επόμενη εντολή. Σε αντίθεση με την εντολή <code>nexti</code>, αυτή η εντολή εισέρχεται στις κλήσεις συναρτήσεων.</td></tr>
<tr><td><strong><code>finish (f)</code></strong></td><td>Εκτελέστε τις υπόλοιπες εντολές της τρέχουσας συνάρτησης (πλαισίου), επιστρέψτε και διακόψτε την εκτέλεση.</td></tr>
<tr><td><strong><code>control + c</code></strong></td><td>Παύστε την εκτέλεση. Αν η διεργασία έχει εκτελεστεί (<code>r</code>) ή έχει συνεχιστεί (<code>c</code>), αυτό την κάνει να σταματήσει στο σημείο όπου εκτελείται εκείνη τη στιγμή.</td></tr>
<tr><td><strong><code>breakpoint (b)</code></strong></td><td>
<p><code>b main</code> # Οποιαδήποτε συνάρτηση με όνομα main</p>
<p><code>b &lt;binname&gt;`main</code> # Η κύρια συνάρτηση του δυαδικού αρχείου</p>
<p><code>b set -n main --shlib &lt;lib_name&gt;</code> # Η κύρια συνάρτηση του καθορισμένου δυαδικού αρχείου</p>
<p><code>breakpoint set -r '\[NSFileManager .*\]$'</code> # Οποιαδήποτε μέθοδος του NSFileManager</p>
<p><code>breakpoint set -r '\[NSFileManager contentsOfDirectoryAtPath:.*\]$'</code></p>
<p><code>break set -r . -s libobjc.A.dylib</code> # Διακοπή σε όλες τις συναρτήσεις αυτής της βιβλιοθήκης</p>
<p><code>b -a 0x0000000100004bd9</code></p>
<p><code>br l</code> # Λίστα σημείων διακοπής</p>
<p><code>br e/dis &lt;num&gt;</code> # Ενεργοποίηση/απενεργοποίηση σημείου διακοπής</p>
<p><code>breakpoint delete &lt;num&gt;</code></p>
</td></tr>
<tr><td><strong><code>help</code></strong></td><td>
<p><code>help breakpoint</code> # Λήψη βοήθειας για την εντολή σημείων διακοπής</p>
<p><code>help memory write</code> # Λήψη βοήθειας για την εγγραφή στη μνήμη</p>
</td></tr>
<tr><td><strong><code>reg</code></strong></td><td>
<p><code>reg read</code></p>
<p><code>reg read $rax</code></p>
<p><code>reg read $rax --format &lt;<a href="https://lldb.llvm.org/use/variable.html#type-format">format</a>&gt;</code></p>
<p><code>reg write $rip 0x100035cc0</code></p>
</td></tr>
<tr><td><strong><code>x/s &lt;register/memory address&gt;</code></strong></td><td>Εμφανίστε τη μνήμη ως συμβολοσειρά με τερματισμό null.</td></tr>
<tr><td><strong><code>x/i &lt;register/memory address&gt;</code></strong></td><td>Εμφανίστε τη μνήμη ως εντολή assembly.</td></tr>
<tr><td><strong><code>x/b &lt;register/memory address&gt;</code></strong></td><td>Εμφανίστε τη μνήμη ως byte.</td></tr>
<tr><td><strong><code>print object (po)</code></strong></td><td>
<p>Εκτυπώνει το αντικείμενο στο οποίο αναφέρεται η παράμετρος.</p>
<p><code>po $raw</code></p>
<p><code>{</code></p>
<p><code>dnsChanger = {</code></p>
<p><code>"affiliate" = "";</code></p>
<p><code>"blacklist_dns" = ();</code></p>
<p>Οι περισσότεροι Τα περισσότερα API ή μέθοδοι της Apple σε Objective-C επιστρέφουν αντικείμενα και επομένως πρέπει να εμφανίζονται με την εντολή «print object» (<code>po</code>) Αν η <code>po</code> δεν παράγει χρήσιμο αποτέλεσμα, χρησιμοποιήστε την <code>x/b</code>.</p>
</td></tr>
<tr><td><strong><code>memory</code></strong></td><td>
<code>memory read 0x000....</code><br>
<code>memory read $x0+0xf2a</code><br>
<code>memory write 0x100600000 -s 4 0x41414141</code> # Γράφει AAAA σε αυτήν τη διεύθυνση<br>
<code>memory write -f s $rip+0x11f+7 "AAAA"</code> # Γράφει AAAA στη διεύθυνση
</td></tr>
<tr><td><strong><code>disassembly</code></strong></td><td>
<p><code>dis</code> # Αποσυναρμολογεί την τρέχουσα συνάρτηση</p>
<p><code>dis -n &lt;funcname&gt;</code> # Αποσυναρμολογεί μια συνάρτηση</p>
<p><code>dis -n &lt;funcname&gt; -b &lt;basename&gt;</code> # Αποσυναρμολογεί μια συνάρτηση<br>
<code>dis -c 6</code> # Αποσυναρμολογεί έξι γραμμές<br>
<code>dis -c 0x100003764 -e 0x100003768</code> # Αποσυναρμολογεί από τη μία διεύθυνση στην άλλη<br>
<code>dis -p -c 4</code> # Ξεκινά την αποσυναρμολόγηση από την τρέχουσα διεύθυνση</p>
</td></tr>
<tr><td><strong><code>parray</code></strong></td><td><code>parray 3 (char **)$x1</code> # Εξετάζει έναν πίνακα τριών στοιχείων στον καταχωρητή <code>x1</code></td></tr>
<tr><td><strong><code>image dump sections</code></strong></td><td>Εκτυπώνει έναν χάρτη της μνήμης της τρέχουσας διεργασίας.</td></tr>
<tr><td><strong><code>image dump symtab &lt;library&gt;</code></strong></td><td><code>image dump symtab CoreNLP</code> # Λαμβάνει τη διεύθυνση κάθε συμβόλου από το CoreNLP</td></tr>
</tbody>
</table>

> [!TIP]
> Κατά την κλήση της συνάρτησης **`objc_sendMsg`** , ο καταχωρητής **rsi** περιέχει το **όνομα της μεθόδου** ως συμβολοσειρά με μηδενικό τερματισμό («C»). Για να εκτυπώσετε το όνομα μέσω lldb:
>
> `(lldb) x/s $rsi: 0x1000f1576: "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) print (char*)$rsi:`\
> `(char *) $1 = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`
>
> `(lldb) reg read $rsi: rsi = 0x00000001000f1576 "startMiningWithPort:password:coreCount:slowMemory:currency:"`

### <span class="translation-source-anchor" id="anti-dynamic-analysis"></span>Ανάλυση κατά της δυναμικής ανάλυσης

#### <span class="translation-source-anchor" id="vm-detection"></span>Ανίχνευση εικονικής μηχανής

- Η εντολή **`sysctl hw.model`** συνήθως επιστρέφει ένα αναγνωριστικό μοντέλου Mac σε φυσικό υλικό και μπορεί να επιστρέψει διαφορετική τιμή σε εικονική μηχανή.<sup>[[3]](#references)</sup>
- Παίζοντας με τις τιμές των **`hw.logicalcpu`** και **`hw.physicalcpu`** , ορισμένα κακόβουλα λογισμικά προσπαθούν να εντοπίσουν αν πρόκειται για εικονική μηχανή.<sup>[[4]](#references)</sup>
- Ένας φορτωτής μπορεί επίσης να ερωτήσει τα `kern.hv_vmm_present` και `machdep.cpu.brand_string` μέσω `sysctl`, αναζητώντας εικονική μηχανή πριν αποσυσκευάσει το επόμενο στάδιό του. Αυτοί οι έλεγχοι συμπληρώνουν, αλλά δεν αντικαθιστούν, τον παρακάτω έλεγχο σύνδεσης προγράμματος αποσφαλμάτωσης.<sup>[[20]](#references)</sup>
- Ορισμένα κακόβουλα λογισμικά μπορούν επίσης να **ανιχνεύσουν** αν το μηχάνημα βασίζεται στο **VMware** με βάση τη διεύθυνση MAC (00:50:56).
- Είναι επίσης δυνατό να εντοπιστεί **αν μια διεργασία αποσφαλματώνεται** με απλό κώδικα όπως:
  - `if(P_TRACED == (info.kp_proc.p_flag & P_TRACED)){ //process being debugged }`
- Μπορεί επίσης να καλέσει την κλήση συστήματος `ptrace` με τη σημαία `PT_DENY_ATTACH`. Αυτό εμποδίζει την προσάρτηση και την ιχνηλάτηση από πρόγραμμα αποσφαλμάτωσης. Ανατρέξτε στην [ενότητα PT_DENY_ATTACH](#page-title) για τη συμπεριφορά του XNU που εξαρτάται από τη σειρά, την καταγραφή του `debugserver` και τη ροή εργασίας επιδιόρθωσης ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
- Μπορεί επίσης να καλέσει την κλήση συστήματος **`ptrace`** με τη σημαία **`PT_DENY_ATTACH`** . Ανατρέξτε στην [ενότητα PT_DENY_ATTACH](#page-title) για τη συμπεριφορά του XNU που εξαρτάται από τη σειρά, την καταγραφή του `debugserver` και τη ροή εργασίας επιδιόρθωσης ARM64.<sup>[[7]](#references)[[12]](#references)</sup>
  - Μπορείτε να ελέγξετε αν η συνάρτηση **`sysctl`** ή **`ptrace`** **εισάγεται** (αλλά το κακόβουλο λογισμικό θα μπορούσε να την εισαγάγει δυναμικά)
  - Όπως αναφέρεται σε αυτήν την ανάλυση, «[Αντιμετώπιση τεχνικών κατά του debugging: παραλλαγές του macOS ptrace](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants/)» :<sup>[[7]](#references)</sup>\
    «_Το μήνυμα Process # exited with **status = 45 (0x0000002d)** είναι συνήθως ενδεικτικό ότι ο στόχος αποσφαλμάτωσης χρησιμοποιεί **PT_DENY_ATTACH**_»
#### <span class="translation-source-anchor" id="fork-process-handoff"></span>Μεταβίβαση διεργασίας `fork()`

Μια διεργασία μπορεί να διαφύγει από ένα πρόγραμμα αποσφαλμάτωσης που παραμένει συνδεδεμένο στο αρχικό PID καλώντας την `fork()` κατά την εκκίνηση, τερματίζοντας τη γονική διεργασία (η `fork()` επιστρέφει θετικό PID θυγατρικής διεργασίας) και συνεχίζοντας την προστατευμένη λογική μόνο στη θυγατρική διεργασία (η `fork()` επιστρέφει `0`). Η επίλυση της `fork` με `dlsym(RTLD_DEFAULT, "fork")` αφαιρεί επίσης το άμεσο σημείο κλήσης `_fork`, αλλά αυτό αποτελεί μόνο εμπόδιο στην ανάλυση: η συμβολοσειρά ονόματος συμβόλου και η ροή δεδομένων δυναμικής επίλυσης παραμένουν ορατές στο δυαδικό αρχείο Mach-O.<sup>[[13]](#references)[[14]](#references)</sup>

Στο arm64, εντοπίστε αυτό το μοτίβο παρακολουθώντας τη ροή δεδομένων αντί για σταθερές διευθύνσεις: τα δύο πρώτα ορίσματα της `dlsym` μεταβιβάζονται στα `x0` και `x1`, το `RTLD_DEFAULT` μπορεί να εμφανίζεται ως `-2` (για παράδειγμα, `movn x0, #1`), και ένα ζεύγος `adrp`/`add` συνήθως υπολογίζει τη διεύθυνση της συμβολοσειράς `"fork"`. Μετά το `bl` προς το stub της `dlsym`, παρακολουθήστε τον δείκτη που επιστρέφεται από το `x0`, περνώντας από τον έλεγχο μηδενικής τιμής και την αποθήκευσή του, έως ένα μεταγενέστερο έμμεσο `blr`. Έπειτα παρακολουθήστε το αποτέλεσμα της `fork()` στο `w0`: η τιμή μηδέν επιλέγει τη συνέχεια της διεργασίας-παιδιού, ενώ θετικές τιμές και η τιμή `-1` επιλέγουν τη διαδρομή γονικής διεργασίας/σφάλματος.<sup>[[13]](#references)[[14]](#references)</sup>

Μια στατική παράκαμψη είναι να καταργήσετε την έμμεση κλήση και να αναγκάσετε τον υπάρχοντα έλεγχο αποτελέσματος να ακολουθήσει τη διαδρομή του παιδιού. Για παράδειγμα, αν ο μεταγλωττιστής δημιούργησε την παρακάτω ακολουθία, διορθώστε το `blr` και την αποθήκευση του αποτελέσματος σε `nop`, ορίστε ένα συνθετικό μηδενικό αποτέλεσμα και διατηρήστε τη λογική σύγκρισης/διακλάδωσης. Στη συνέχεια, η εφαρμογή συνεχίζει με το αρχικό PID, χωρίς να δημιουργήσει παιδί· οι καταχωρητές εντολών και οι στόχοι διακλάδωσης πρέπει να προσαρμοστούν στην έκδοση που αναλύθηκε.<sup>[[13]](#references)[[14]](#references)</sup>

```armasm
ldr  x8, [sp, #0x10]
nop                              ; patched blr x8
nop                              ; patched str w0, [sp, #0xc]
mov  w8, #0                      ; patched ldr w8, [sp, #0xc]
subs w8, w8, #0
cset w8, eq
tbnz w8, #0, child_continuation
```

## <span class="translation-source-anchor" id="core-dumps"></span>Αρχεία core

Τα αρχεία core δημιουργούνται αν:

- το sysctl `kern.coredump` έχει οριστεί σε 1 (προεπιλογή)
- η διεργασία δεν ήταν suid/sgid ή το `kern.sugid_coredump` είναι 1 (η προεπιλογή είναι 0)
- το όριο `AS_CORE` επιτρέπει τη λειτουργία. Μπορείτε να αποτρέψετε τη δημιουργία αρχείων core καλώντας το `ulimit -c 0` και να την ενεργοποιήσετε ξανά με το `ulimit -c unlimited`.

Σε αυτές τις περιπτώσεις, τα αρχεία core δημιουργούνται σύμφωνα με το sysctl `kern.corefile` και συνήθως αποθηκεύονται στη θέση `/cores/core/.%P`.

## <span class="translation-source-anchor" id="fuzzing"></span>Δοκιμές με fuzzing

### [ReportCrash](https://ss64.com/osx/reportcrash.html)

Το ReportCrash **αναλύει διεργασίες που καταρρέουν και αποθηκεύει μια αναφορά σφάλματος στον δίσκο**. Μια αναφορά σφάλματος περιέχει πληροφορίες που μπορούν να **βοηθήσουν έναν προγραμματιστή να διαγνώσει** την αιτία της κατάρρευσης.\
Για εφαρμογές και άλλες διεργασίες **που εκτελούνται στο περιβάλλον launchd ανά χρήστη**, το ReportCrash εκτελείται ως LaunchAgent και αποθηκεύει τις αναφορές σφάλματος στον κατάλογο `~/Library/Logs/DiagnosticReports/` του χρήστη.\
Για δαίμονες, άλλες διεργασίες **που εκτελούνται στο περιβάλλον launchd του συστήματος** και άλλες διεργασίες με αυξημένα δικαιώματα, το ReportCrash εκτελείται ως LaunchDaemon και αποθηκεύει τις αναφορές σφάλματος στον κατάλογο `/Library/Logs/DiagnosticReports` του συστήματος.

Αν ανησυχείτε μήπως οι αναφορές σφάλματος **σταλούν στην Apple** , μπορείτε να τις απενεργοποιήσετε. Διαφορετικά, οι αναφορές σφάλματος μπορούν να βοηθήσουν να **διαπιστώσετε πώς κατέρρευσε ένας διακομιστής**.

```bash
#To disable crash reporting:
launchctl unload -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist

#To re-enable crash reporting:
launchctl load -w /System/Library/LaunchAgents/com.apple.ReportCrash.plist
sudo launchctl load -w /System/Library/LaunchDaemons/com.apple.ReportCrash.Root.plist
```

### <span class="translation-source-anchor" id="sleep"></span>Ύπνος

Κατά τη διάρκεια fuzzing στο macOS, αποτρέψτε τον Mac από το να μπει σε κατάσταση ύπνου:

- systemsetup -setsleep Ποτέ
- pmset, Προτιμήσεις συστήματος
- [KeepingYouAwake](https://github.com/newmarcel/KeepingYouAwake)

#### <span class="translation-source-anchor" id="ssh-disconnect"></span>Αποσύνδεση SSH

Αν κάνετε fuzzing μέσω σύνδεσης SSH, είναι σημαντικό να βεβαιωθείτε ότι η συνεδρία δεν θα τερματιστεί. Επομένως, τροποποιήστε το αρχείο sshd_config ως εξής:

- Διατήρηση σύνδεσης TCP ενεργή: Ναι
- Διάστημα διατήρησης σύνδεσης πελάτη 0
- Μέγιστος αριθμός διατηρήσεων σύνδεσης πελάτη 0

```bash
sudo launchctl unload /System/Library/LaunchDaemons/ssh.plist
sudo launchctl load -w /System/Library/LaunchDaemons/ssh.plist
```

### <span class="translation-source-anchor" id="internal-handlers"></span>Εσωτερικοί χειριστές

**Δείτε την ακόλουθη σελίδα** για να μάθετε πώς μπορείτε να εντοπίσετε ποια εφαρμογή είναι υπεύθυνη για τον **χειρισμό του καθορισμένου σχήματος ή πρωτοκόλλου:**


{{#ref}}
../macos-file-extension-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-network-processes"></span>Απαρίθμηση διεργασιών δικτύου

Αυτό είναι χρήσιμο για τον εντοπισμό διεργασιών που διαχειρίζονται δεδομένα δικτύου:

```bash
dtrace -n 'syscall::recv*:entry { printf("-> %s (pid=%d)", execname, pid); }' >> recv.log
#wait some time
sort -u recv.log > procs.txt
cat procs.txt
```

Ή χρησιμοποιήστε τα `netstat` ή `lsof`

### Libgmalloc

<figure><img src="../../../images/Pasted Graphic 14.png" alt=""><figcaption></figcaption></figure>

```bash
lldb -o "target create `which some-binary`" -o "settings set target.env-vars DYLD_INSERT_LIBRARIES=/usr/lib/libgmalloc.dylib" -o "run arg1 arg2" -o "bt" -o "reg read" -o "dis -s \$pc-32 -c 24 -m -F intel" -o "quit"
```

### <span class="translation-source-anchor" id="stateful-mach-ipc-fuzzing"></span>Fuzzing με κατάσταση για Mach IPC

Οι υπηρεσίες Mach που εκτίθενται από προνομιούχους δαίμονες αποτελούν χρήσιμους στόχους fuzzing, όταν ένας μη προνομιούχος πελάτης ή πελάτης σε sandbox μπορεί να αποκτήσει δικαίωμα αποστολής. Ξεκινήστε από την καταχώριση `MachServices` του δαίμονα στο launchd και χρησιμοποιήστε τη [ροή εργασιών ανάλυσης MIG](../macos-proces-abuse/macos-ipc-inter-process-communication/macos-mig-mach-interface-generator.md) για να αντιστοιχίσετε τα αναγνωριστικά μηνυμάτων στους χειριστές. Πριν τροποποιήσετε byte, θέστε σημείο διακοπής στη ρουτίνα διακομιστή MIG ενώ ένας κανονικός πελάτης χρησιμοποιεί την υπηρεσία και αποθηκεύστε έγκυρα μηνύματα αιτημάτων ως αρχικά δεδομένα εισόδου. Διατηρήστε τα απαιτούμενα πεδία κεφαλίδας, τα μεγέθη των μηνυμάτων και τη διάταξη των περιγραφέων, ώστε οι τροποποιήσεις να φτάνουν στον χειριστή αντί να απορρίπτονται αμέσως κατά τη διανομή.<sup>[[17]](#references)</sup>

Πολλοί χειριστές εξαρτώνται από προηγούμενες κλήσεις. Ρυθμίστε το harness ώστε να αρχικοποιεί την κατάσταση της υπηρεσίας και, στη συνέχεια, να επεξεργάζεται κάθε είσοδο fuzz ως ακολουθία από **λειτουργίες και ορίσματα**: στείλτε αιτήματα ρύθμισης (όπως open ή create), διατηρήστε τα αναγνωριστικά που επιστρέφονται και χρησιμοποιήστε τα σε επόμενα αιτήματα. Έτσι, η ανατροφοδότηση κάλυψης μπορεί να εξερευνήσει μεταβάσεις κατάστασης αντί να προσκρούει επανειλημμένα σε ελέγχους μη αρχικοποιημένων αντικειμένων.<sup>[[17]](#references)</sup>

Για έναν στόχο κλειστού κώδικα, ένα harness εντός της διεργασίας που καλεί τη ρουτίνα διανομής MIG μπορεί να εκτελεστεί με εργαλεία όπως τα Jackalope/TinyInst. Το [harness CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz) αποτελεί συγκεκριμένη υλοποίηση και όχι έτοιμο harness για άλλες υπηρεσίες.<sup>[[17]](#references)[[18]](#references)[[19]](#references)</sup>

**Επαληθεύστε κάθε crash μέσω της πραγματικής διαδρομής IPC.** Ένα harness άμεσης αποστολής παρακάμπτει την επικύρωση των μηνυμάτων Mach από τον πυρήνα και μπορεί να δημιουργήσει ψευδώς θετικά αποτελέσματα, ειδικά όταν παρέχει μη έγκυρη μνήμη εκτός ζώνης (OOL) ή περιγραφείς θυρών. Δεσμεύστε έγκυρη υποστηρικτική μνήμη OOL στο harness και, στη συνέχεια, αναπαράγετε την απλοποιημένη δοκιμαστική περίπτωση μέσω του `mach_msg` από έναν πελάτη με την αρχική πρόσβαση στην υπηρεσία και επαληθεύστε ότι ο δαίμονας εξακολουθεί να καταρρέει.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="fuzzers"></span>Εργαλεία fuzzing

#### [AFL++](https://github.com/AFLplusplus/AFLplusplus)

Λειτουργεί για εργαλεία CLI

#### [Litefuzz](https://github.com/sec-tools/litefuzz)

«**λειτουργεί απλώς**» με πολλά εργαλεία γραφικού περιβάλλοντος του macOS. Ορισμένες εφαρμογές έχουν πρόσθετες απαιτήσεις, όπως μοναδικά ονόματα αρχείων, συγκεκριμένη επέκταση ή ανάγνωση αρχείων από το κοντέινερ sandbox τους (`~/Library/Containers/com.apple.Safari/Data`).

Μερικά παραδείγματα:

```bash
# iBooks
litefuzz -l -c "/System/Applications/Books.app/Contents/MacOS/Books FUZZ" -i files/epub -o crashes/ibooks -t /Users/test/Library/Containers/com.apple.iBooksX/Data/tmp -x 10 -n 100000 -ez

# -l : Local
# -c : cmdline with FUZZ word (if not stdin is used)
# -i : input directory or file
# -o : Dir to output crashes
# -t : Dir to output runtime fuzzing artifacts
# -x : Tmeout for the run (default is 1)
# -n : Num of fuzzing iterations (default is 1)
# -e : enable second round fuzzing where any crashes found are reused as inputs
# -z : enable malloc debug helpers

# Font Book
litefuzz -l -c "/System/Applications/Font Book.app/Contents/MacOS/Font Book FUZZ" -i input/fonts -o crashes/font-book -x 2 -n 500000 -ez

# smbutil (using pcap capture)
litefuzz -lk -c "smbutil view smb://localhost:4455" -a tcp://localhost:4455 -i input/mac-smb-resp -p -n 100000 -z

# screensharingd (using pcap capture)
litefuzz -s -a tcp://localhost:5900 -i input/screenshared-session --reportcrash screensharingd -p -n 100000
```

### <span class="translation-source-anchor" id="more-macos-fuzzing-information"></span>Περισσότερες πληροφορίες για το fuzzing στο macOS

- [https://www.youtube.com/watch?v=T5xfL9tEg44](https://www.youtube.com/watch?v=T5xfL9tEg44) <sup>[[2]](#references)</sup>
- [https://github.com/bnagy/slides/blob/master/OSXScale.pdf](https://github.com/bnagy/slides/blob/master/OSXScale.pdf)
- [https://github.com/bnagy/francis/tree/master/exploitaben](https://github.com/bnagy/francis/tree/master/exploitaben)
- [https://github.com/ant4g0nist/crashwrangler](https://github.com/ant4g0nist/crashwrangler)

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Απόκριση σε περιστατικά στο OS X: δημιουργία σεναρίων και ανάλυση](https://www.amazon.com/OS-Incident-Response-Scripting-Analysis-ebook/dp/B01FHOHHVS)
- [2] [Jeremy Brown - Καλοκαίρι του fuzz: MacOS - DEF CON 29 AppSec Village](https://www.youtube.com/watch?v=T5xfL9tEg44)
- [3] [Η τέχνη του κακόβουλου λογισμικού για Mac, Τόμος I: Ανάλυση](https://taomm.org/)
- [4] [No Starch Press - Η τέχνη του κακόβουλου λογισμικού για Mac: Οδηγός ανάλυσης κακόβουλου λογισμικού](https://nostarch.com/art-mac-malware)
- [5] [knight.sc - πληροφορίες που αποθηκεύονται σε αυτήν την ενότητα της ανάρτησης ιστολογίου](https://knight.sc/reverse%20engineering/2019/07/17/swift-metadata.html)
- [6] [knight.sc - Εντοπισμός σφαλμάτων σε δυαδικά αρχεία της Apple που χρησιμοποιούν Pt Deny Attach](https://knight.sc/debugging/2019/06/03/debugging-apple-binaries-that-use-pt-deny-attach.html)
- [7] [alexomara.com - Παράκαμψη τεχνικών αποτροπής εντοπισμού σφαλμάτων: παραλλαγές ptrace στο macOS](https://alexomara.com/blog/defeating-anti-debug-techniques-macos-ptrace-variants)
- [8] [Φόρουμ προγραμματιστών της Apple - Δομημένα αρχεία καταγραφής του Xcode και `Enable-Private-Data`](https://developer.apple.com/forums/thread/738648)
- [9] [Super User - Εμφάνιση ιδιωτικών δεδομένων στο ενοποιημένο αρχείο καταγραφής του macOS](https://superuser.com/questions/1532031/how-to-show-private-data-in-macos-unified-log)
- [10] [Ορισμοί αιτημάτων του Apple XNU `ptrace.h`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/ptrace.h)
- [11] [Υλοποίηση του `ptrace` στο Apple XNU στο `mach_process.c`](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/mach_process.c)
- [12] [Reverse Society - Εσωτερική λειτουργία του ptrace: Πώς αποτρέπει τη σύνδεση προγραμμάτων εντοπισμού σφαλμάτων](https://blog.reversesociety.co/blog/2024/anti-debugging-using-ptrace)
- [13] [tony-go/antidebug-examples - παραδείγματα fork](https://github.com/tony-go/antidebug-examples/tree/main/fork)
- [14] [Reverse Society - Τεχνική αποτροπής εντοπισμού σφαλμάτων με χρήση των dlsym και fork](https://blog.reversesociety.co/blog/2024/anti-debugging-detection-with-fork)
- [15] [Apple - Δικαίωμα χρήσης εργαλείου εντοπισμού σφαλμάτων](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.security.cs.debugger)
- [16] [Φόρουμ προγραμματιστών της Apple - Εντοπισμός σφαλμάτων σε εφαρμογή τρίτου μέρους με ενισχυμένη ασφάλεια](https://developer.apple.com/forums/thread/776503)
- [17] [Project Zero - Σπάζοντας το φράγμα του ήχου, Μέρος I: Fuzzing του CoreAudio με μηνύματα Mach](https://projectzero.google/2025/05/breaking-sound-barrier-part-i-fuzzing.html)
- [18] [Project Zero - Μηχανισμός δοκιμών CoreAudioFuzz](https://github.com/googleprojectzero/p0tools/tree/master/CoreAudioFuzz)
- [19] [Project Zero - Fuzzer Jackalope](https://github.com/googleprojectzero/Jackalope)
- [20] [Kaspersky Securelist - Μια νέα έκδοση του κλέφτη δεδομένων MacSync για macOS στοχεύει λάτρεις των κρυπτονομισμάτων και προγραμματιστές](https://securelist.com/macsync-new-version/121383/)

{{#include ../../../banners/hacktricks-training.md}}
