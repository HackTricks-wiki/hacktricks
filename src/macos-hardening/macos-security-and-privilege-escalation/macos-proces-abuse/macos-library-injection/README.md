# <span class="translation-source-anchor" id="macos-library-injection"></span>Εισαγωγή βιβλιοθηκών στο macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Ο κώδικας του **dyld είναι ανοιχτού κώδικα** και βρίσκεται στο [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), ενώ μπορείτε να κατεβάσετε ένα αρχείο tar από μια **διεύθυνση URL όπως η** [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Διεργασία Dyld**

Δείτε πώς το Dyld φορτώνει βιβλιοθήκες μέσα σε δυαδικά αρχεία:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Δείτε επίσης: [Ανακλαστική φόρτωση Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Αυτό είναι αντίστοιχο με το [**LD_PRELOAD στο Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Επιτρέπει να υποδείξετε σε μια διεργασία που πρόκειται να εκτελεστεί να φορτώσει μια συγκεκριμένη βιβλιοθήκη από μια διαδρομή (αν είναι ενεργοποιημένη η μεταβλητή περιβάλλοντος)<sup>[[4]](#references)</sup>

Αυτή η τεχνική μπορεί επίσης να **χρησιμοποιηθεί ως τεχνική ASEP** , καθώς κάθε εγκατεστημένη εφαρμογή έχει ένα plist με όνομα "Info.plist" που επιτρέπει **τον ορισμό μεταβλητών περιβάλλοντος** μέσω ενός κλειδιού που ονομάζεται `LSEnvironmental`.

> [!TIP]
> Από το 2012, **η Apple έχει περιορίσει δραστικά τις δυνατότητες** του **`DYLD_INSERT_LIBRARIES`**. Μια διεργασία θεωρείται **περιορισμένη** — και τότε το `dyld` διαγράφει κάθε μεταβλητή `DYLD_*` από το περιβάλλον της — όταν ισχύει οποιαδήποτε από τις παρακάτω περιπτώσεις:
>
> - Το δυαδικό αρχείο έχει οριστεί ως `setuid/setgid`
> - Το Mach-O έχει μια ενότητα **`__RESTRICT/__restrict`**
> - Το δυαδικό αρχείο είναι υπογεγραμμένο με το hardened runtime και το AMFI δεν του εκχωρεί τα δικαιώματα "path/print variables", δηλαδή δεν διαθέτει το [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Ελέγξτε τα **entitlements** ενός δυαδικού αρχείου με: `codesign -dv --entitlements :- </path/to/bin>`
>
> Στο τρέχον `dyld`, αυτό δεν καθορίζεται πλέον μόνο από το `dyld`: το `ProcessConfig::Security::Security()` ερωτά το **AMFI** μέσω του `amfi_check_dyld_policy_self()` και κατόπιν καλεί το `pruneEnvVars()`. Ο ακριβής κώδικας αναλύεται παρακάτω, στην ενότητα [Αφαίρεση μεταβλητών περιβάλλοντος `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Επικύρωση βιβλιοθηκών

Ακόμη κι αν το δυαδικό αρχείο επιτρέπει τη μεταβλητή περιβάλλοντος **`DYLD_INSERT_LIBRARIES`** , δεν θα φορτώσει μια προσαρμοσμένη βιβλιοθήκη αν επικυρώνει την υπογραφή της.

Για να φορτωθεί μια προσαρμοσμένη βιβλιοθήκη, το δυαδικό αρχείο πρέπει να διαθέτει **ένα από τα ακόλουθα entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ή το δυαδικό αρχείο **δεν πρέπει** να έχει ενεργοποιημένη τη **σημαία hardened runtime** ή τη **σημαία επικύρωσης βιβλιοθηκών**.

Μπορείτε να ελέγξετε αν ένα δυαδικό αρχείο έχει **hardened runtime** με `codesign --display --verbose <bin>` ελέγχοντας τη σημαία runtime στο **`CodeDirectory`** , ως εξής: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Μπορείτε επίσης να φορτώσετε μια βιβλιοθήκη αν είναι **υπογεγραμμένη με το ίδιο πιστοποιητικό με το δυαδικό αρχείο**.

Δείτε ένα παράδειγμα για το πώς μπορεί να γίνει (κακόβουλη) κατάχρηση αυτού και ελέγξτε τους περιορισμούς στο:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dylib-hijacking"></span>Παραβίαση Dylib

> [!CAUTION]
> Να θυμάστε ότι ισχύουν και οι **προηγούμενοι περιορισμοί επικύρωσης βιβλιοθηκών** για την εκτέλεση επιθέσεων παραβίασης Dylib.

Όπως και στα Windows, στο macOS μπορείτε να **παραβιάσετε dylib** , ώστε οι **εφαρμογές να εκτελέσουν αυθαίρετο κώδικα**. Αυτό ενδέχεται να μην είναι εφικτό από έναν απλό λογαριασμό χρήστη, επειδή η εγγραφή μέσα σε ένα πακέτο `.app` για την παραβίαση μιας βιβλιοθήκης μπορεί να απαιτεί άδεια TCC.\
Ωστόσο, ο τρόπος με τον οποίο οι εφαρμογές **macOS** **φορτώνουν** βιβλιοθήκες είναι **περισσότερο περιορισμένος** απ’ ό,τι στα Windows. Οι δημιουργοί κακόβουλου λογισμικού μπορούν και πάλι να χρησιμοποιήσουν αυτήν την τεχνική για **απόκρυψη**, αλλά είναι πολύ λιγότερο πιθανό να την καταχραστούν για κλιμάκωση προνομίων.

Πρώτον, είναι **πιο συνηθισμένο** τα **δυαδικά αρχεία MacOS να υποδεικνύουν την πλήρη διαδρομή** των βιβλιοθηκών προς φόρτωση. Και δεύτερον, το **MacOS δεν αναζητά ποτέ** βιβλιοθήκες στους φακέλους του **$PATH** .

Το **κύριο** μέρος του **κώδικα** που σχετίζεται με αυτήν τη λειτουργικότητα βρίσκεται στη **`ImageLoader::recursiveLoadLibraries`** στο `ImageLoader.cpp`.

Υπάρχουν **4 διαφορετικές εντολές κεφαλίδας** που μπορεί να χρησιμοποιήσει ένα δυαδικό αρχείο macho για να φορτώσει βιβλιοθήκες:

- Η εντολή **`LC_LOAD_DYLIB`** είναι η συνήθης εντολή για τη φόρτωση μιας dylib.
- Η εντολή **`LC_LOAD_WEAK_DYLIB`** λειτουργεί όπως η προηγούμενη, αλλά αν δεν βρεθεί η dylib, η εκτέλεση συνεχίζεται χωρίς σφάλμα.
- Η εντολή **`LC_REEXPORT_DYLIB`** λειτουργεί ως διαμεσολαβητής (ή επανεξάγει) τα σύμβολα από μια διαφορετική βιβλιοθήκη.
- Η εντολή **`LC_LOAD_UPWARD_DYLIB`** χρησιμοποιείται όταν δύο βιβλιοθήκες εξαρτώνται η μία από την άλλη (αυτό ονομάζεται _ανοδική εξάρτηση_).

Ωστόσο, υπάρχουν **2 τύποι παραβίασης dylib**:

- **Απουσία βιβλιοθηκών με ασθενή σύνδεση**: Αυτό σημαίνει ότι η εφαρμογή θα προσπαθήσει να φορτώσει μια βιβλιοθήκη που δεν υπάρχει, η οποία έχει διαμορφωθεί με **LC_LOAD_WEAK_DYLIB**. Στη συνέχεια, **αν ένας εισβολέας τοποθετήσει μια dylib εκεί όπου αναμένεται, θα φορτωθεί**.
  - Το γεγονός ότι η σύνδεση είναι «ασθενής» σημαίνει ότι η εφαρμογή θα συνεχίσει να εκτελείται ακόμη κι αν δεν βρεθεί η βιβλιοθήκη.
  - Ο **σχετικός κώδικας** βρίσκεται στη συνάρτηση `ImageLoaderMachO::doGetDependentLibraries` του `ImageLoaderMachO.cpp`, όπου το `lib->required` είναι μόνο `false` όταν ισχύει το `LC_LOAD_WEAK_DYLIB`.
  - **Εντοπίστε βιβλιοθήκες με ασθενή σύνδεση** σε δυαδικά αρχεία με (παρακάτω υπάρχει παράδειγμα δημιουργίας βιβλιοθηκών για παραβίαση):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Διαμόρφωση με @rpath**: Τα δυαδικά αρχεία Mach-O μπορούν να έχουν τις εντολές **`LC_RPATH`** και **`LC_LOAD_DYLIB`**. Με βάση τις **τιμές** αυτών των εντολών, οι **βιβλιοθήκες** θα **φορτωθούν** από **διαφορετικούς καταλόγους**.
  - Η **`LC_RPATH`** περιέχει τις διαδρομές ορισμένων φακέλων που χρησιμοποιούνται από το δυαδικό αρχείο για τη φόρτωση βιβλιοθηκών.
  - Η **`LC_LOAD_DYLIB`** περιέχει τη διαδρομή προς συγκεκριμένες βιβλιοθήκες που θα φορτωθούν. Αυτές οι διαδρομές μπορούν να περιέχουν το **`@rpath`**, το οποίο θα **αντικατασταθεί** από τις τιμές του **`LC_RPATH`**. Αν υπάρχουν πολλές διαδρομές στην **`LC_RPATH`** , θα χρησιμοποιηθούν όλες για την αναζήτηση της βιβλιοθήκης προς φόρτωση. Παράδειγμα:
    - Αν το **`LC_LOAD_DYLIB`** περιέχει `@rpath/library.dylib` και το **`LC_RPATH`** περιέχει τα `/application/app.app/Contents/Framework/v1/` και `/application/app.app/Contents/Framework/v2/`. Και οι δύο φάκελοι θα χρησιμοποιηθούν για τη φόρτωση του `library.dylib`. Αν η βιβλιοθήκη δεν υπάρχει στο `[...]/v1/` και ένας εισβολέας μπορεί να την τοποθετήσει εκεί, μπορεί να υποκλέψει τη φόρτωση της βιβλιοθήκης στο `[...]/v2/`, καθώς ακολουθείται η σειρά των διαδρομών στο **`LC_LOAD_DYLIB`** .
  - **Εντοπίστε διαδρομές rpath και βιβλιοθήκες** σε δυαδικά αρχεία με: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Είναι η **διαδρομή** προς τον κατάλογο που περιέχει το **κύριο εκτελέσιμο αρχείο**.
>
> **`@loader_path`**: Είναι η **διαδρομή** προς τον **κατάλογο** που περιέχει το **δυαδικό αρχείο Mach-O** που περιλαμβάνει την εντολή φόρτωσης.
>
> - Όταν χρησιμοποιείται σε ένα εκτελέσιμο αρχείο, το **`@loader_path`** είναι ουσιαστικά **το ίδιο** με το **`@executable_path`**.
> - Όταν χρησιμοποιείται σε μια **dylib**, το **`@loader_path`** δίνει τη **διαδρομή** προς τη **dylib**.

Ο τρόπος για να **κλιμακωθούν τα προνόμια** με κατάχρηση αυτής της λειτουργίας θα ήταν στη σπάνια περίπτωση όπου μια **εφαρμογή** που εκτελείται **από** τον **root** **αναζητά** κάποια **βιβλιοθήκη σε κάποιον φάκελο στον οποίο ο εισβολέας έχει δικαιώματα εγγραφής.**

> [!TIP]
> Ένας καλός **σαρωτής** για τον εντοπισμό **βιβλιοθηκών που λείπουν** από εφαρμογές είναι το [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ή μια [**έκδοση CLI**](https://github.com/pandazheng/DylibHijack).\
> Μια **αναφορά με τεχνικές λεπτομέρειες** για αυτήν την τεχνική βρίσκεται [**εδώ**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Παράδειγμα**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

### <span class="translation-source-anchor" id="symlinked-executable-and-app-translocation"></span>Εκτελέσιμο αρχείο μέσω συμβολικού συνδέσμου και App Translocation

Κατά την πρώτη εκκίνηση από ληφθείσα εικόνα δίσκου ή αρχείο ZIP, το [App Translocation](../../macos-security-protections/macos-gatekeeper.md) συνήθως εκτελεί την εφαρμογή από μια τυχαιοποιημένη τοποθεσία μόνο για ανάγνωση. Τα εξωτερικά αρχεία στα οποία γίνεται αναφορά σε σχέση με το αρχικό πακέτο δεν είναι πλέον διαθέσιμα.<sup>[[6]](#references)</sup> Σε μια επίδειξη του macOS 26, το άνοιγμα ενός **συμβολικού συνδέσμου προς το εκτελέσιμο αρχείο της εφαρμογής** αντί του `.app` την εκκίνησε από την αρχική διαδρομή της εικόνας δίσκου. Έτσι παραμένει προσβάσιμη μια εξωτερική σχετική θέση dylib για μια κατά τα άλλα έγκυρη υποκλοπή.<sup>[[5]](#references)</sup>

Για να δοκιμάσετε αυτήν την παραλλαγή, εντοπίστε πρώτα μια αξιόπιστη εφαρμογή που αναζητά μια εξωτερική dylib με σχετική διαδρομή και ελέγξτε τις συνθήκες [επικύρωσης βιβλιοθηκών](#library-validation). Αφήστε την υπογεγραμμένη εφαρμογή αμετάβλητη. Τοποθετήστε την υποψήφια dylib στην προηγούμενη διαδρομή που θα αναζητήσει ο φορτωτής και, στη συνέχεια, δημιουργήστε έναν σχετικό συμβολικό σύνδεσμο προς το εκτελέσιμο αρχείο `Contents/MacOS` της εφαρμογής πριν συσκευάσετε το δοκιμαστικό κοντέινερ. Αφού κατεβάσετε και προσαρτήσετε το κοντέινερ, ανοίξτε αυτόν τον συμβολικό σύνδεσμο στο Finder και ελέγξτε τη διαδρομή της διεργασίας και τις φορτωμένες εικόνες· μια διαδρομή κάτω από το `AppTranslocation` σημαίνει ότι η παράκαμψη δεν πέτυχε. Χρησιμοποιήστε το [παράδειγμα κατασκευής hijacker](macos-dyld-hijacking-and-dyld_insert_libraries.md#dyld-hijacking-example) για να αντιστοιχίσετε εκδόσεις βιβλιοθηκών και εξαγόμενα σύμβολα.<sup>[[5]](#references)</sup>

```bash
STAGE=/path/to/staging-directory
BIN="$STAGE/Trusted.app/Contents/MacOS/Trusted"
otool -l "$BIN" | grep -A3 -E 'LC_RPATH|LC_LOAD_(WEAK_)?DYLIB'
codesign -dv --verbose=4 "$BIN" 2>&1 | grep -E 'flags=|TeamIdentifier='
codesign -d --entitlements :- "$BIN" 2>/dev/null | grep 'disable-library-validation'
ln -s 'Trusted.app/Contents/MacOS/Trusted' "$STAGE/Launch Trusted"
# After packaging/download, open the symlink in Finder and inspect its PID:
ps -p <pid> -o command=
lsof -p <pid> | grep '\.dylib'
```

Αυτό αφορά μόνο το translocation. Οι έλεγχοι του Gatekeeper, η συμβολαιογράφηση και η επικύρωση βιβλιοθηκών εξακολουθούν να μπορούν να απορρίψουν την εφαρμογή ή τη dylib· η απουσία του `AppTranslocation` στο `ps` δεν αποδεικνύει ότι φορτώθηκε το hijacker.<sup>[[5]](#references)[[6]](#references)</sup>

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Υποκλοπή μέσω Dlopen

> [!CAUTION]
> Να θυμάστε ότι ισχύουν και οι **περιορισμοί επικύρωσης βιβλιοθηκών που αναφέρθηκαν προηγουμένως** για την εκτέλεση επιθέσεων υποκλοπής Dlopen.

Από το **`man dlopen`**:

- Όταν η διαδρομή **δεν περιέχει χαρακτήρα κάθετης** (δηλαδή είναι μόνο ένα όνομα αρχείου), το **dlopen() θα αναζητήσει**. Αν η μεταβλητή **`$DYLD_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, το dyld θα **αναζητήσει πρώτα σε αυτόν τον κατάλογο**. Στη συνέχεια, αν το αρχείο mach-o που κάνει την κλήση ή το κύριο εκτελέσιμο ορίζουν ένα **`LC_RPATH`**, το dyld θα **αναζητήσει σε αυτούς τους** καταλόγους. Στη συνέχεια, αν η διεργασία είναι **χωρίς περιορισμούς**, το dyld θα αναζητήσει στον **τρέχοντα κατάλογο εργασίας**. Τέλος, για παλιά δυαδικά αρχεία, το dyld θα δοκιμάσει ορισμένες εναλλακτικές. Αν η μεταβλητή **`$DYLD_FALLBACK_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, το dyld θα αναζητήσει σε **αυτούς τους καταλόγους**, διαφορετικά, το dyld θα αναζητήσει στο **`/usr/local/lib/`** (αν η διεργασία είναι χωρίς περιορισμούς), και στη συνέχεια στο **`/usr/lib/`** (αυτές οι πληροφορίες προέρχονται από το **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD` (αν δεν υπάρχουν περιορισμοί)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (αν δεν υπάρχουν περιορισμοί)
  6. `/usr/lib/`

> [!CAUTION]
> Αν το όνομα δεν περιέχει κάθετες, υπάρχουν δύο τρόποι για να γίνει παραβίαση:
>
> - Αν κάποιο **`LC_RPATH`** είναι **εγγράψιμο** (αλλά ελέγχεται η υπογραφή, επομένως χρειάζεται επίσης το δυαδικό αρχείο να μην έχει περιορισμούς)
> - Αν το δυαδικό αρχείο είναι **χωρίς περιορισμούς** , τότε είναι δυνατή η φόρτωση κάποιου στοιχείου από τον τρέχοντα κατάλογο εργασίας (CWD) (ή η κατάχρηση μίας από τις αναφερόμενες μεταβλητές περιβάλλοντος)

- Όταν η διαδρομή **μοιάζει με διαδρομή framework** (π.χ. `/stuff/foo.framework/foo`), αν η μεταβλητή **`$DYLD_FRAMEWORK_PATH`** είχε οριστεί κατά την εκκίνηση, το dyld θα αναζητήσει πρώτα σε αυτόν τον κατάλογο το **μερικό τμήμα διαδρομής του framework** (π.χ. `foo.framework/foo`). Στη συνέχεια, το dyld θα δοκιμάσει **τη διαδρομή όπως δόθηκε** (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές). Τέλος, για παλιά δυαδικά αρχεία, το dyld θα δοκιμάσει ορισμένες εναλλακτικές. Αν η μεταβλητή **`$DYLD_FALLBACK_FRAMEWORK_PATH`** είχε οριστεί κατά την εκκίνηση, το dyld θα αναζητήσει σε αυτούς τους καταλόγους. Διαφορετικά, θα αναζητήσει στο **`/Library/Frameworks`** (στο macOS, αν η διεργασία είναι χωρίς περιορισμούς) και στη συνέχεια στο **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. διαδρομή όπως δόθηκε (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές, αν δεν υπάρχουν περιορισμοί)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (αν δεν υπάρχουν περιορισμοί)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Αν πρόκειται για διαδρομή framework, η παραβίαση γίνεται ως εξής:
>
> - Αν η διεργασία είναι **χωρίς περιορισμούς**, κατάχρηση της **σχετικής διαδρομής από τον τρέχοντα κατάλογο εργασίας (CWD)** ή των αναφερόμενων μεταβλητών περιβάλλοντος (παρόλο που δεν αναφέρεται στην τεκμηρίωση, αν η διεργασία είναι περιορισμένη DYLD\_\* οι μεταβλητές περιβάλλοντος αφαιρούνται)

- Όταν η διαδρομή **περιέχει κάθετη αλλά δεν είναι διαδρομή framework** (δηλαδή πλήρης ή μερική διαδρομή προς ένα dylib), το dlopen() αναζητά πρώτα (αν έχει οριστεί) στη μεταβλητή **`$DYLD_LIBRARY_PATH`** (χρησιμοποιώντας το τελικό τμήμα της διαδρομής). Στη συνέχεια, το dyld **δοκιμάζει τη διαδρομή όπως δόθηκε** (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές, αλλά μόνο για διεργασίες χωρίς περιορισμούς). Τέλος, για παλαιότερα δυαδικά αρχεία, το dyld θα δοκιμάσει εναλλακτικές. Αν η μεταβλητή **`$DYLD_FALLBACK_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, το dyld θα αναζητήσει σε αυτούς τους καταλόγους, διαφορετικά θα αναζητήσει στο **`/usr/local/lib/`** (αν η διεργασία είναι χωρίς περιορισμούς) και στη συνέχεια στο **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. διαδρομή όπως δόθηκε (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές, αν δεν υπάρχουν περιορισμοί)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (αν δεν υπάρχει περιορισμός)
  5. `/usr/lib/`

> [!CAUTION]
> Αν το όνομα περιέχει κάθετες και δεν πρόκειται για framework, ο τρόπος παραβίασής του θα ήταν:
>
> - Αν το δυαδικό αρχείο είναι **χωρίς περιορισμούς** , τότε είναι δυνατό να φορτωθεί κάτι από τον τρέχοντα κατάλογο εργασίας (CWD) ή από το `/usr/local/lib` (ή να γίνει κατάχρηση μίας από τις αναφερόμενες μεταβλητές περιβάλλοντος)

> [!TIP]
> Σημείωση: Δεν υπάρχουν **αρχεία διαμόρφωσης** για τον **έλεγχο της αναζήτησης από το dlopen**.
>
> Σημείωση: Για ένα εκτελέσιμο setuid/setgid ή μια άλλη διεργασία που το AMFI αντιμετωπίζει ως περιορισμένη, αφαιρούνται οι μεταβλητές **`DYLD_*`**, όχι όλες οι μεταβλητές περιβάλλοντος. Τα entitlements από μόνα τους δεν συνεπάγονται αυτόν τον περιορισμό· ελέγξτε ξεχωριστά το [κλάδεμα από το AMFI](#prune-dyld_-env-variables) και την [επικύρωση βιβλιοθηκών](#library-validation).<sup>[[1]](#references)</sup>
>
> Σημείωση: Οι πλατφόρμες της Apple χρησιμοποιούν «universal» αρχεία για τον συνδυασμό βιβλιοθηκών 32 bit και 64 bit. Αυτό σημαίνει ότι **δεν υπάρχουν ξεχωριστές διαδρομές αναζήτησης για 32 bit και 64 bit**.
>
> Σημείωση: Στις πλατφόρμες της Apple, τα περισσότερα dylib του λειτουργικού συστήματος **συνδυάζονται στην κρυφή μνήμη dyld** και δεν υπάρχουν στον δίσκο. Επομένως, η κλήση της **`stat()`** για να ελεγχθεί εκ των προτέρων αν υπάρχει ένα dylib του λειτουργικού συστήματος **δεν θα λειτουργήσει**. Ωστόσο, η **`dlopen_preflight()`** ακολουθεί τα ίδια βήματα με την **`dlopen()`** για να εντοπίσει ένα συμβατό αρχείο mach-o.

**Έλεγχος διαδρομών**

Ας εξετάσουμε όλες τις επιλογές με τον ακόλουθο κώδικα:

```c
// gcc dlopentest.c -o dlopentest -Wl,-rpath,/tmp/test
#include <dlfcn.h>
#include <stdio.h>

int main(void)
{
    void* handle;

    fprintf("--- No slash ---\n");
    handle = dlopen("just_name_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative framework ---\n");
    handle = dlopen("a/framework/rel_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs framework ---\n");
    handle = dlopen("/a/abs/framework/abs_framework_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Relative Path ---\n");
    handle = dlopen("a/folder/rel_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    fprintf("--- Abs Path ---\n");
    handle = dlopen("/a/abs/folder/abs_folder_dlopentest.dylib",1);
    if (!handle) {
        fprintf(stderr, "Error loading: %s\n\n\n", dlerror());
    }

    return 0;
}
```

Αν το μεταγλωττίσετε και το εκτελέσετε, μπορείτε να δείτε **πού έγινε ανεπιτυχώς αναζήτηση για κάθε βιβλιοθήκη**. Επίσης, μπορείτε να **φιλτράρετε τα αρχεία καταγραφής του συστήματος αρχείων**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Παραβίαση σχετικών διαδρομών

Αν ένα **προνομιούχο δυαδικό αρχείο/εφαρμογή** (όπως ένα SUID ή κάποιο δυαδικό αρχείο με ισχυρά entitlements) **φορτώνει μια βιβλιοθήκη από σχετική διαδρομή** (για παράδειγμα, χρησιμοποιώντας το `@executable_path` ή το `@loader_path`) και έχει **απενεργοποιημένη την επικύρωση βιβλιοθηκών**, θα μπορούσε να είναι δυνατό να μετακινηθεί το δυαδικό αρχείο σε μια τοποθεσία όπου ο εισβολέας θα μπορούσε να **τροποποιήσει τη βιβλιοθήκη που φορτώνεται από τη σχετική διαδρομή** και να το εκμεταλλευτεί για να εισαγάγει κώδικα στη διεργασία.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Αφαίρεση μεταβλητών περιβάλλοντος `DYLD_*`

Οι παλαιότερες εκδόσεις του `dyld` (`dyld2.cpp`) λάμβαναν αυτή την απόφαση εντός της διεργασίας μέσω των `issetugid()`, `hasRestrictedSegment()` και `csops(CS_OPS_STATUS)`. Στο **τρέχον `dyld`, η απόφαση ανατίθεται στο AMFI**, και ο κώδικας βρίσκεται στο `ProcessConfig::Security::Security()` στο `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

```cpp
    const uint64_t amfiFlags = getAMFI(process, syscall);
    this->allowAtPaths              = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_AT_PATH);
    this->allowEnvVarsPrint         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PRINT_VARS);
    this->allowEnvVarsPath          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_PATH_VARS);
    this->allowEnvVarsSharedCache   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_CUSTOM_SHARED_CACHE);
    this->allowClassicFallbackPaths = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FALLBACK_PATHS);
    this->allowInsertFailures       = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_FAILED_LIBRARY_INSERTION);
    this->allowInterposing          = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBRARY_INTERPOSING);
    this->allowEmbeddedVars         = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_EMBEDDED_VARS);
    this->allowDevelopmentVars      = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_DEVELOPMENT_VARS);
    this->allowLibSystemOverrides   = (amfiFlags & AMFI_DYLD_OUTPUT_ALLOW_LIBSYSTEM_OVERRIDE);
    ...
    // env vars are only pruned on macOS
    switch ( process.platform.value() ) {
        case PLATFORM_MACOS:
        case PLATFORM_IOSMAC:
        case PLATFORM_DRIVERKIT:
            break;
        default:
            return;
    }

    // env vars are only pruned when process is restricted
    if ( this->allowEnvVarsPrint || this->allowEnvVarsPath || this->allowEnvVarsSharedCache )
        return;

    this->pruneEnvVars(process);
```

Αξίζει να επισημανθούν δύο πράγματα:

- Η αφαίρεση γίνεται μόνο σε **macOS / Mac Catalyst / DriverKit** — και μόνο όταν το AMFI δεν έχει χορηγήσει **καμία** από τις δυνατότητες `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Το ερώτημα προς το AMFI τροφοδοτείται με τις ιδιότητες του ίδιου του εκτελέσιμου αρχείου:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

όπου η `isRestricted()` είναι κυριολεκτικά ο έλεγχος του τμήματος `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Στη συνέχεια, η `pruneEnvVars()` αφαιρεί **κάθε** μεταβλητή της οποίας το όνομα αρχίζει με `DYLD_` και μετατοπίζει προς τα κάτω τις παραμέτρους `apple[]`, ώστε να μην τις κληρονομούν ούτε οι θυγατρικές διεργασίες μιας περιορισμένης διεργασίας:

```cpp
    // For security, setuid programs ignore DYLD_* environment variables.
    // Additionally, the DYLD_* environment variables are removed
    // from the environment, so that any child processes doesn't see them.
    for ( const char* const* s = proc.envp; *s != NULL; s++ ) {
        if ( strncmp(*s, "DYLD_", 5) != 0 ) {
            *d++ = *s;
        }
        ...
```

> [!TIP]
> Πρακτική συνέπεια: **το `DYLD_*` περικόπτεται όταν η διεργασία είναι περιορισμένη** — με setuid/setgid, ενότητα `__RESTRICT/__restrict` ή δυαδικά αρχεία με hardened runtime/δικαιώματα, στα οποία το AMFI αρνείται να παραχωρήσει τις σημαίες path/print. Αντίθετα, αν η διεργασία έχει μόνο **επικύρωση βιβλιοθήκης** (`CS_REQUIRE_LV`), οι μεταβλητές διατηρούνται, αλλά η dylib που εισάγεται πρέπει να έχει υπογραφεί με το **ίδιο Team ID** (ή από την Apple), επομένως χρειάζεστε ένα από τα δικαιώματα απενεργοποίησης της επικύρωσης βιβλιοθηκών για να εκτελεστεί πράγματι κώδικας.

Εφόσον πλέον την απόφαση την παίρνει το AMFI, ο ταχύτερος τρόπος να μάθετε τι θα λάβει ένα συγκεκριμένο δυαδικό αρχείο είναι να εξετάσετε τα στοιχεία που λαμβάνει υπόψη το AMFI — τα δικαιώματα και τις σημαίες υπογραφής — και όχι το ίδιο το `dyld`:

```bash
BIN=/path/to/bin
codesign -d --entitlements :- "$BIN" 2>/dev/null | \
  egrep "allow-dyld-environment-variables|disable-library-validation|clear-library-validation"
codesign -dvvv "$BIN" 2>&1 | egrep "flags=|TeamIdentifier="
otool -l "$BIN" | grep -A2 __RESTRICT
```

## <span class="translation-source-anchor" id="check-restrictions"></span>Έλεγχος περιορισμών

### SUID & SGID

```bash
# Make it owned by root and suid
sudo chown root hello
sudo chmod +s hello
# Insert the library
DYLD_INSERT_LIBRARIES=inject.dylib ./hello

# Remove suid
sudo chmod -s hello
```

### <span class="translation-source-anchor" id="section-__restrict-with-segment-__restrict"></span>Ενότητα `__RESTRICT` με τμήμα `__restrict`

```bash
gcc -sectcreate __RESTRICT __restrict /dev/null hello.c -o hello-restrict
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-restrict
```

### <span class="translation-source-anchor" id="hardened-runtime"></span>Ενισχυμένος χρόνος εκτέλεσης

Δημιουργήστε ένα νέο πιστοποιητικό στην Κλειδοθήκη και χρησιμοποιήστε το για να υπογράψετε το δυαδικό αρχείο:

```bash
# Apply runtime protection
codesign -s <cert-name> --option=runtime ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello #Library won't be injected

# Apply library validation
codesign -f -s <cert-name> --option=library ./hello
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed #Will throw an error because signature of binary and library aren't signed by same cert (signs must be from a valid Apple-signed developer certificate)

# Sign it
## If the signature is from an unverified developer the injection will still work
## If it's from a verified developer, it won't
codesign -f -s <cert-name> inject.dylib
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed

# Apply CS_RESTRICT protection
codesign -f -s <cert-name> --option=restrict hello-signed
DYLD_INSERT_LIBRARIES=inject.dylib ./hello-signed # Won't work
```

> [!CAUTION]
> Σημειώστε ότι ακόμη κι αν υπάρχουν δυαδικά αρχεία υπογεγραμμένα με σημαίες **`0x0(none)`**, μπορεί να τους οριστεί δυναμικά η σημαία **`CS_RESTRICT`** κατά την εκτέλεσή τους, και επομένως αυτή η τεχνική δεν θα λειτουργήσει σε αυτά.
>
> Μπορείτε να ελέγξετε αν μια διεργασία έχει αυτή τη σημαία με το (δείτε το [**csops εδώ**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> και στη συνέχεια να ελέγξετε αν είναι ενεργοποιημένη η σημαία 0x800.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (έλεγχος `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (εκκίνηση διεργασίας και εισαγωγή βιβλιοθηκών)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [5] [Patrick Wardle — Παράνομη φόρτωση dylib στο macOS: Τελειωμένη υπόθεση ή ακόμα ζωντανή;](https://speakerdeck.com/patrickwardle/dylib-hijacking-on-macos-dead-or-alive-66e98af6-a27a-4bcc-b749-fd0f22f7e2c6)
- [6] [Apple Developer — Συσκευασία λογισμικού Mac για διανομή](https://developer.apple.com/documentation/xcode/packaging-mac-software-for-distribution.md)

{{#include ../../../../banners/hacktricks-training.md}}
