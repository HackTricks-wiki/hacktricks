# <span class="translation-source-anchor" id="macos-library-injection"></span>Έγχυση βιβλιοθηκών στο macOS

{{#include ../../../../banners/hacktricks-training.md}}

> [!CAUTION]
> Ο κώδικας του **dyld είναι ανοιχτού κώδικα** και βρίσκεται στη διεύθυνση [https://opensource.apple.com/source/dyld/](https://opensource.apple.com/source/dyld/), ενώ μπορείτε να κατεβάσετε ένα αρχείο tar χρησιμοποιώντας μια **διεύθυνση URL όπως** η [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz)

## <span class="translation-source-anchor" id="dyld-process"></span>**Διαδικασία Dyld**

Δείτε πώς το Dyld φορτώνει βιβλιοθήκες μέσα σε εκτελέσιμα αρχεία:


{{#ref}}
macos-dyld-process.md
{{#endref}}

Δείτε επίσης: [Ανακλαστική φόρτωση Mach-O](../reflective-mach-o-loading.md).

## **DYLD_INSERT_LIBRARIES**

Αυτό είναι αντίστοιχο του [**LD_PRELOAD στο Linux**](../../../../linux-hardening/linux-basics/linux-privilege-escalation/index.html#ld_preload). Επιτρέπει να οριστεί μια συγκεκριμένη βιβλιοθήκη, με βάση τη διαδρομή της, την οποία θα φορτώσει μια διεργασία όταν εκτελεστεί (εφόσον η μεταβλητή περιβάλλοντος είναι ενεργοποιημένη)<sup>[[4]](#references)</sup>

Αυτή η τεχνική μπορεί επίσης να **χρησιμοποιηθεί ως τεχνική ASEP**, καθώς κάθε εγκατεστημένη εφαρμογή διαθέτει ένα αρχείο plist με όνομα "Info.plist", το οποίο επιτρέπει την **ανάθεση μεταβλητών περιβάλλοντος** μέσω ενός κλειδιού με όνομα `LSEnvironmental`.

> [!TIP]
> Από το 2012, η **Apple έχει περιορίσει δραστικά την ισχύ** της **`DYLD_INSERT_LIBRARIES`**. Μια διεργασία θεωρείται **περιορισμένη** — και τότε το `dyld` διαγράφει κάθε μεταβλητή `DYLD_*` από το περιβάλλον της — όταν ισχύει οποιοδήποτε από τα εξής:
>
> - Το εκτελέσιμο αρχείο είναι `setuid/setgid`
> - Το Mach-O περιέχει μια ενότητα **`__RESTRICT/__restrict`**
> - Το εκτελέσιμο αρχείο έχει υπογραφεί με ενεργοποιημένο το hardened runtime και το AMFI δεν του παραχωρεί τα δικαιώματα «path/print variables», δηλαδή δεν διαθέτει το entitlement [`com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)<sup>[[3]](#references)</sup>
>   - Ελέγξτε τα **entitlements** ενός εκτελέσιμου αρχείου με: `codesign -dv --entitlements :- </path/to/bin>`
>
> Στο τρέχον `dyld`, αυτό δεν αποφασίζεται πλέον μόνο από το `dyld`: το `ProcessConfig::Security::Security()` ρωτά το **AMFI** μέσω της `amfi_check_dyld_policy_self()` και στη συνέχεια καλεί την `pruneEnvVars()`. Ο ακριβής κώδικας αναλύεται παρακάτω στην ενότητα [Αφαίρεση μεταβλητών περιβάλλοντος `DYLD_*`](#prune-dyld_-env-variables).

### <span class="translation-source-anchor" id="library-validation"></span>Επικύρωση βιβλιοθηκών

Ακόμη κι αν το εκτελέσιμο αρχείο επιτρέπει τη μεταβλητή περιβάλλοντος **`DYLD_INSERT_LIBRARIES`**, δεν θα φορτώσει μια προσαρμοσμένη βιβλιοθήκη αν επικυρώνει την υπογραφή της βιβλιοθήκης.

Για να φορτώσει μια προσαρμοσμένη βιβλιοθήκη, το εκτελέσιμο αρχείο πρέπει να διαθέτει **ένα από τα ακόλουθα entitlements**:

- [`com.apple.security.cs.disable-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.security.cs.disable-library-validation)
- [`com.apple.private.security.clear-library-validation`](../../macos-security-protections/macos-dangerous-entitlements.md#com.apple.private.security.clear-library-validation)

ή το εκτελέσιμο αρχείο **δεν πρέπει** να έχει τη **σημαία hardened runtime** ή τη **σημαία επικύρωσης βιβλιοθηκών**.

Μπορείτε να ελέγξετε αν ένα εκτελέσιμο αρχείο έχει ενεργοποιημένο το **hardened runtime** με την εντολή `codesign --display --verbose <bin>`, ελέγχοντας τη σημαία runtime στο **`CodeDirectory`**, όπως εδώ: **`CodeDirectory v=20500 size=767 flags=0x10000(runtime) hashes=13+7 location=embedded`**

Μπορείτε επίσης να φορτώσετε μια βιβλιοθήκη αν είναι **υπογεγραμμένη με το ίδιο πιστοποιητικό με το εκτελέσιμο αρχείο**.

Βρείτε ένα παράδειγμα για το πώς μπορείτε να (κατα)χρησιμοποιήσετε αυτή τη δυνατότητα και να ελέγξετε τους περιορισμούς εδώ:


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## Dylib Hijacking

> [!CAUTION]
> Να θυμάστε ότι οι **προηγούμενοι περιορισμοί επικύρωσης βιβλιοθηκών ισχύουν επίσης** για την πραγματοποίηση επιθέσεων dylib hijacking.

Όπως και στα Windows, στο macOS μπορείτε να **κάνετε hijack σε dylibs** ώστε **οι εφαρμογές να εκτελέσουν αυθαίρετο κώδικα**. Από έναν τυπικό λογαριασμό χρήστη, αυτό ενδέχεται να μην είναι δυνατό, επειδή η εγγραφή μέσα σε ένα πακέτο `.app` για το hijacking μιας βιβλιοθήκης μπορεί να απαιτεί άδεια TCC.\
Ωστόσο, ο τρόπος με τον οποίο οι εφαρμογές του **macOS** **φορτώνουν** βιβλιοθήκες είναι **πιο περιοριστικός** από ό,τι στα Windows. Οι δημιουργοί κακόβουλου λογισμικού μπορούν ακόμη να χρησιμοποιήσουν αυτή την τεχνική για **απόκρυψη**, αλλά είναι πολύ λιγότερο πιθανό να μπορέσουν να την καταχραστούν για κλιμάκωση προνομίων.

Καταρχάς, είναι **πιο συνηθισμένο** τα **εκτελέσιμα αρχεία του MacOS να ορίζουν την πλήρη διαδρομή** των βιβλιοθηκών που θα φορτώσουν. Δεύτερον, το **MacOS δεν αναζητά ποτέ** βιβλιοθήκες στους φακέλους του **$PATH**.

Το **κύριο** μέρος του **κώδικα** που σχετίζεται με αυτή τη λειτουργικότητα βρίσκεται στη **`ImageLoader::recursiveLoadLibraries`** στο `ImageLoader.cpp`.

Υπάρχουν **4 διαφορετικές εντολές κεφαλίδας** που μπορεί να χρησιμοποιήσει ένα εκτελέσιμο αρχείο Mach-O για τη φόρτωση βιβλιοθηκών:

- Η εντολή **`LC_LOAD_DYLIB`** είναι η συνηθισμένη εντολή για τη φόρτωση ενός dylib.
- Η εντολή **`LC_LOAD_WEAK_DYLIB`** λειτουργεί όπως η προηγούμενη, αλλά αν το dylib δεν βρεθεί, η εκτέλεση συνεχίζεται χωρίς σφάλμα.
- Η εντολή **`LC_REEXPORT_DYLIB`** λειτουργεί ως μεσολαβητής για τα σύμβολα μιας άλλης βιβλιοθήκης (ή τα επανεξάγει).
- Η εντολή **`LC_LOAD_UPWARD_DYLIB`** χρησιμοποιείται όταν δύο βιβλιοθήκες εξαρτώνται η μία από την άλλη (αυτό ονομάζεται _upward dependency_).

Ωστόσο, υπάρχουν **2 τύποι dylib hijacking**:

- **Ελλείπουσες βιβλιοθήκες με weak linking**: Αυτό σημαίνει ότι η εφαρμογή θα προσπαθήσει να φορτώσει μια βιβλιοθήκη που δεν υπάρχει και έχει δηλωθεί με **LC_LOAD_WEAK_DYLIB**. Τότε, **αν ένας επιτιθέμενος τοποθετήσει ένα dylib στο σημείο όπου αναμένεται η βιβλιοθήκη, αυτό θα φορτωθεί**.
  - Το γεγονός ότι η σύνδεση είναι «weak» σημαίνει ότι η εφαρμογή θα συνεχίσει να εκτελείται ακόμη κι αν η βιβλιοθήκη δεν βρεθεί.
  - Ο **σχετικός κώδικας** βρίσκεται στη συνάρτηση `ImageLoaderMachO::doGetDependentLibraries` του `ImageLoaderMachO.cpp`, όπου το `lib->required` είναι `false` μόνο όταν ισχύει το `LC_LOAD_WEAK_DYLIB`.
  - **Βρείτε βιβλιοθήκες με weak linking** σε εκτελέσιμα αρχεία με την ακόλουθη εντολή (παρακάτω υπάρχει παράδειγμα για το πώς να δημιουργήσετε βιβλιοθήκες για hijacking):
    - ```bash
      otool -l </path/to/bin> | grep LC_LOAD_WEAK_DYLIB -A 5 cmd LC_LOAD_WEAK_DYLIB
      cmdsize 56
      name /var/tmp/lib/libUtl.1.dylib (offset 24)
      time stamp 2 Wed Jun 21 12:23:31 1969
      current version 1.0.0
      compatibility version 1.0.0
      ```
- **Ρυθμισμένα με @rpath**: Τα δυαδικά αρχεία Mach-O μπορούν να περιέχουν τις εντολές **`LC_RPATH`** και **`LC_LOAD_DYLIB`**. Ανάλογα με τις **τιμές** αυτών των εντολών, οι **βιβλιοθήκες** θα **φορτώνονται** από **διαφορετικούς καταλόγους**.
  - Η **`LC_RPATH`** περιέχει τις διαδρομές ορισμένων φακέλων που χρησιμοποιεί το δυαδικό αρχείο για τη φόρτωση βιβλιοθηκών.
  - Η **`LC_LOAD_DYLIB`** περιέχει τη διαδρομή προς συγκεκριμένες βιβλιοθήκες που πρόκειται να φορτωθούν. Αυτές οι διαδρομές μπορούν να περιέχουν **`@rpath`**, το οποίο **αντικαθίσταται** από τις τιμές της **`LC_RPATH`**. Αν υπάρχουν πολλές διαδρομές στην **`LC_RPATH`**, θα χρησιμοποιηθούν όλες για την αναζήτηση της βιβλιοθήκης που πρόκειται να φορτωθεί. Παράδειγμα:
    - Αν η **`LC_LOAD_DYLIB`** περιέχει `@rpath/library.dylib` και η **`LC_RPATH`** περιέχει `/application/app.app/Contents/Framework/v1/` και `/application/app.app/Contents/Framework/v2/`, θα χρησιμοποιηθούν και οι δύο φάκελοι για τη φόρτωση της `library.dylib`. Αν η βιβλιοθήκη δεν υπάρχει στο `[...]/v1/` και ένας εισβολέας μπορεί να την τοποθετήσει εκεί, μπορεί να υποκλέψει τη φόρτωση της βιβλιοθήκης από το `[...]/v2/`, καθώς ακολουθείται η σειρά των διαδρομών στην **`LC_LOAD_DYLIB`**.
  - **Βρείτε τις διαδρομές rpath και τις βιβλιοθήκες** στα δυαδικά αρχεία με: `otool -l </path/to/binary> | grep -E "LC_RPATH|LC_LOAD_DYLIB" -A 5`

> [!NOTE] > **`@executable_path`**: Είναι η **διαδρομή** προς τον κατάλογο που περιέχει το **κύριο εκτελέσιμο αρχείο**.
>
> **`@loader_path`**: Είναι η **διαδρομή** προς τον **κατάλογο** που περιέχει το **δυαδικό αρχείο Mach-O** στο οποίο βρίσκεται η εντολή φόρτωσης.
>
> - Όταν χρησιμοποιείται σε εκτελέσιμο αρχείο, η **`@loader_path`** είναι ουσιαστικά **ίδια** με την **`@executable_path`**.
> - Όταν χρησιμοποιείται σε μια **dylib**, η **`@loader_path`** δίνει τη **διαδρομή** προς τη **dylib**.

Ο τρόπος **κλιμάκωσης προνομίων** μέσω κατάχρησης αυτής της λειτουργίας αφορά τη σπάνια περίπτωση όπου μια **εφαρμογή** που εκτελείται **από** τον **root** **αναζητά** κάποια **βιβλιοθήκη σε φάκελο στον οποίο ο εισβολέας έχει δικαιώματα εγγραφής.**

> [!TIP]
> Ένας καλός **σαρωτής** για την εύρεση **βιβλιοθηκών που λείπουν** από εφαρμογές είναι ο [**Dylib Hijack Scanner**](https://objective-see.com/products/dhs.html) ή μια [**έκδοση CLI**](https://github.com/pandazheng/DylibHijack).\
> Μια καλή **αναφορά με τεχνικές λεπτομέρειες** για αυτή την τεχνική βρίσκεται [**εδώ**](https://www.virusbulletin.com/virusbulletin/2015/03/dylib-hijacking-os-x).

**Παράδειγμα**


{{#ref}}
macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

## <span class="translation-source-anchor" id="dlopen-hijacking"></span>Υποκλοπή Dlopen

> [!CAUTION]
> Θυμηθείτε ότι **οι προηγούμενοι περιορισμοί Library Validation ισχύουν επίσης** για την εκτέλεση επιθέσεων υποκλοπής Dlopen.

Από το **`man dlopen`**:

- Όταν η διαδρομή **δεν περιέχει χαρακτήρα καθέτου** (δηλαδή είναι απλώς ένα όνομα αρχείου), η **dlopen() πραγματοποιεί αναζήτηση**. Αν η **`$DYLD_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, η dyld θα **αναζητήσει πρώτα σε αυτόν τον κατάλογο**. Στη συνέχεια, αν το καλούν αρχείο mach-o ή το κύριο εκτελέσιμο αρχείο καθορίζει μια **`LC_RPATH`**, η dyld θα **αναζητήσει σε αυτούς** τους καταλόγους. Έπειτα, αν η διεργασία είναι **χωρίς περιορισμούς**, η dyld θα αναζητήσει στον **τρέχοντα κατάλογο εργασίας**. Τέλος, για παλιά δυαδικά αρχεία, η dyld θα δοκιμάσει ορισμένες εναλλακτικές τοποθεσίες. Αν η **`$DYLD_FALLBACK_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, η dyld θα αναζητήσει σε **αυτούς τους καταλόγους**· διαφορετικά, θα αναζητήσει στο **`/usr/local/lib/`** (αν η διεργασία είναι χωρίς περιορισμούς) και έπειτα στο **`/usr/lib/`** (αυτές οι πληροφορίες προέρχονται από το **`man dlopen`**).
  1. `$DYLD_LIBRARY_PATH`
  2. `LC_RPATH`
  3. `CWD`(αν δεν υπάρχουν περιορισμοί)
  4. `$DYLD_FALLBACK_LIBRARY_PATH`
  5. `/usr/local/lib/` (αν δεν υπάρχουν περιορισμοί)
  6. `/usr/lib/`

> [!CAUTION]
> Αν το όνομα δεν περιέχει καθέτους, υπάρχουν 2 τρόποι να γίνει υποκλοπή:
>
> - Αν κάποια **`LC_RPATH`** είναι **εγγράψιμη** (αλλά ελέγχεται η υπογραφή, οπότε χρειάζεται επίσης το δυαδικό αρχείο να είναι χωρίς περιορισμούς)
> - Αν το δυαδικό αρχείο είναι **χωρίς περιορισμούς**, οπότε είναι δυνατό να φορτωθεί κάτι από τον CWD (ή με κατάχρηση μιας από τις αναφερθείσες μεταβλητές περιβάλλοντος)

- Όταν η διαδρομή **μοιάζει με διαδρομή framework** (π.χ. `/stuff/foo.framework/foo`), αν η **`$DYLD_FRAMEWORK_PATH`** είχε οριστεί κατά την εκκίνηση, η dyld θα αναζητήσει πρώτα σε αυτόν τον κατάλογο την **επιμέρους διαδρομή του framework** (π.χ. `foo.framework/foo`). Στη συνέχεια, η dyld θα δοκιμάσει την **παρεχόμενη διαδρομή ως έχει** (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές). Τέλος, για παλιά δυαδικά αρχεία, η dyld θα δοκιμάσει ορισμένες εναλλακτικές τοποθεσίες. Αν η **`$DYLD_FALLBACK_FRAMEWORK_PATH`** είχε οριστεί κατά την εκκίνηση, η dyld θα αναζητήσει σε αυτούς τους καταλόγους. Διαφορετικά, θα αναζητήσει στο **`/Library/Frameworks`** (σε macOS, αν η διεργασία είναι χωρίς περιορισμούς) και έπειτα στο **`/System/Library/Frameworks`**.
  1. `$DYLD_FRAMEWORK_PATH`
  2. παρεχόμενη διαδρομή (με χρήση του τρέχοντος καταλόγου εργασίας για σχετικές διαδρομές, αν δεν υπάρχουν περιορισμοί)
  3. `$DYLD_FALLBACK_FRAMEWORK_PATH`
  4. `/Library/Frameworks` (αν δεν υπάρχουν περιορισμοί)
  5. `/System/Library/Frameworks`

> [!CAUTION]
> Αν πρόκειται για διαδρομή framework, ο τρόπος υποκλοπής της είναι:
>
> - Αν η διεργασία είναι **χωρίς περιορισμούς**, με κατάχρηση της **σχετικής διαδρομής από τον CWD** ή των αναφερθεισών μεταβλητών περιβάλλοντος (παρότι δεν αναφέρεται στην τεκμηρίωση, αν η διεργασία υπόκειται σε περιορισμούς, οι μεταβλητές περιβάλλοντος DYLD\_\* αφαιρούνται)

- Όταν η διαδρομή **περιέχει κάθετο αλλά δεν είναι διαδρομή framework** (δηλαδή είναι πλήρης ή επιμέρους διαδρομή προς μια dylib), η dlopen() αναζητά πρώτα, αν έχει οριστεί, στην **`$DYLD_LIBRARY_PATH`** (χρησιμοποιώντας το όνομα αρχείου από τη διαδρομή). Στη συνέχεια, η dyld **δοκιμάζει την παρεχόμενη διαδρομή** (χρησιμοποιώντας τον τρέχοντα κατάλογο εργασίας για σχετικές διαδρομές, αλλά μόνο για διεργασίες χωρίς περιορισμούς). Τέλος, για παλιότερα δυαδικά αρχεία, η dyld θα δοκιμάσει εναλλακτικές τοποθεσίες. Αν η **`$DYLD_FALLBACK_LIBRARY_PATH`** είχε οριστεί κατά την εκκίνηση, η dyld θα αναζητήσει σε αυτούς τους καταλόγους· διαφορετικά, θα αναζητήσει στο **`/usr/local/lib/`** (αν η διεργασία είναι χωρίς περιορισμούς) και έπειτα στο **`/usr/lib/`**.
  1. `$DYLD_LIBRARY_PATH`
  2. παρεχόμενη διαδρομή (με χρήση του τρέχοντος καταλόγου εργασίας για σχετικές διαδρομές, αν δεν υπάρχουν περιορισμοί)
  3. `$DYLD_FALLBACK_LIBRARY_PATH`
  4. `/usr/local/lib/` (αν δεν υπάρχουν περιορισμοί)
  5. `/usr/lib/`

> [!CAUTION]
> Αν το όνομα περιέχει καθέτους και δεν πρόκειται για framework, ο τρόπος υποκλοπής είναι:
>
> - Αν το δυαδικό αρχείο είναι **χωρίς περιορισμούς**, οπότε είναι δυνατό να φορτωθεί κάτι από τον CWD ή το `/usr/local/lib` (ή με κατάχρηση μιας από τις αναφερθείσες μεταβλητές περιβάλλοντος)

> [!TIP]
> Σημείωση: **Δεν υπάρχουν** αρχεία ρυθμίσεων για τον **έλεγχο της αναζήτησης της dlopen**.
>
> Σημείωση: Αν το κύριο εκτελέσιμο αρχείο είναι ένα **δυαδικό αρχείο set\[ug]id ή έχει υπογραφεί με ενσωματωμένα δικαιώματα**, τότε **όλες οι μεταβλητές περιβάλλοντος αγνοούνται** και μπορεί να χρησιμοποιηθεί μόνο πλήρης διαδρομή ([δείτε τους περιορισμούς της DYLD_INSERT_LIBRARIES](macos-dyld-hijacking-and-dyld_insert_libraries.md#check-dyld_insert_librery-restrictions) για περισσότερες λεπτομέρειες)
>
> Σημείωση: Οι πλατφόρμες Apple χρησιμοποιούν «universal» αρχεία για να συνδυάζουν βιβλιοθήκες 32-bit και 64-bit. Αυτό σημαίνει ότι **δεν υπάρχουν ξεχωριστές διαδρομές αναζήτησης για 32-bit και 64-bit**.
>
> Σημείωση: Στις πλατφόρμες Apple, οι περισσότερες dylib του λειτουργικού συστήματος είναι **συγκεντρωμένες στην cache της dyld** και δεν υπάρχουν στον δίσκο. Επομένως, η κλήση της **`stat()`** για προκαταρκτικό έλεγχο της ύπαρξης μιας dylib του λειτουργικού συστήματος **δεν θα λειτουργήσει**. Ωστόσο, η **`dlopen_preflight()`** χρησιμοποιεί τα ίδια βήματα με την **`dlopen()`** για να βρει ένα συμβατό αρχείο mach-o.

**Έλεγχος διαδρομών**

Ας ελέγξουμε όλες τις επιλογές με τον ακόλουθο κώδικα:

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

Αν το μεταγλωττίσετε και το εκτελέσετε, μπορείτε να δείτε **σε ποιες διαδρομές αναζητήθηκε ανεπιτυχώς κάθε βιβλιοθήκη**. Επίσης, μπορείτε να **φιλτράρετε τα αρχεία καταγραφής του FS**:

```bash
sudo fs_usage | grep "dlopentest"
```

## <span class="translation-source-anchor" id="relative-path-hijacking"></span>Υφαρπαγή σχετικής διαδρομής

Αν ένα **προνομιούχο εκτελέσιμο αρχείο/εφαρμογή** (όπως ένα εκτελέσιμο SUID ή κάποιο εκτελέσιμο με ισχυρά δικαιώματα) **φορτώνει μια βιβλιοθήκη μέσω σχετικής διαδρομής** (για παράδειγμα, χρησιμοποιώντας `@executable_path` ή `@loader_path`) και έχει **απενεργοποιημένο το Library Validation**, ενδέχεται να είναι δυνατή η μετακίνηση του εκτελέσιμου αρχείου σε μια τοποθεσία όπου ο επιτιθέμενος θα μπορούσε να **τροποποιήσει τη βιβλιοθήκη που φορτώνεται μέσω της σχετικής διαδρομής** και να το εκμεταλλευτεί για να εισαγάγει κώδικα στη διεργασία.

## <span class="translation-source-anchor" id="prune-dyld_-env-variables"></span>Αφαίρεση των μεταβλητών περιβάλλοντος `DYLD_*`

Οι παλαιότερες εκδόσεις του `dyld` (`dyld2.cpp`) έπαιρναν αυτή την απόφαση εντός της διεργασίας, χρησιμοποιώντας τα `issetugid()`, `hasRestrictedSegment()` και `csops(CS_OPS_STATUS)`. Στο **τρέχον `dyld`, η απόφαση ανατίθεται στο AMFI**, και ο σχετικός κώδικας βρίσκεται στο `ProcessConfig::Security::Security()` του `dyld/DyldProcessConfig.cpp`:<sup>[[1]](#references)</sup>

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

Από αυτό αξίζει να κρατήσουμε δύο σημεία:

- Η αφαίρεση γίνεται μόνο σε **macOS / Mac Catalyst / DriverKit** — και μόνο όταν το AMFI δεν έχει εγκρίνει **κανένα** από τα `allowEnvVarsPrint`, `allowEnvVarsPath`, `allowEnvVarsSharedCache`.
- Το ερώτημα προς το AMFI βασίζεται στις ιδιότητες του ίδιου του εκτελέσιμου αρχείου:

```cpp
uint64_t amfiFlags = sys.amfiFlags(proc.mainExecutableHdr->isRestricted(),
                                   proc.mainExecutableHdr->isFairPlayEncrypted(fpTextOffset, fpSize));
```

όπου το `isRestricted()` είναι κυριολεκτικά ο έλεγχος του τμήματος `__RESTRICT` (`mach_o/UnsafeHeader.cpp`):<sup>[[2]](#references)</sup>

```cpp
bool UnsafeHeader::isRestricted() const
{
    return this->hasSection("__RESTRICT", "__restrict");
}
```

Στη συνέχεια, η `pruneEnvVars()` αφαιρεί **κάθε** μεταβλητή της οποίας το όνομα αρχίζει με `DYLD_` και μετατοπίζει προς τα κάτω τις παραμέτρους `apple[]`, ώστε ούτε οι θυγατρικές διεργασίες μιας διεργασίας με περιορισμούς να τις κληρονομούν:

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
> Πρακτική συνέπεια: **οι μεταβλητές `DYLD_*` αφαιρούνται όταν η διεργασία υπόκειται σε περιορισμούς** — λόγω setuid/setgid, μιας ενότητας `__RESTRICT/__restrict` ή δυαδικών αρχείων με hardened runtime ή entitlements, για τα οποία το AMFI αρνείται να παραχωρήσει τα flags διαδρομής/εκτύπωσης. Αν, αντίθετα, η διεργασία έχει μόνο **επικύρωση βιβλιοθηκών** (`CS_REQUIRE_LV`), οι μεταβλητές διατηρούνται, αλλά η εισαγόμενη dylib πρέπει να είναι υπογεγραμμένη με το **ίδιο Team ID** (ή από την Apple), οπότε χρειάζεστε ένα από τα entitlements που απενεργοποιούν την επικύρωση βιβλιοθηκών για να μπορέσετε πράγματι να εκτελέσετε κώδικα.

Επειδή η απόφαση λαμβάνεται πλέον από το AMFI, ο ταχύτερος τρόπος να μάθετε τι θα επιτραπεί σε ένα συγκεκριμένο δυαδικό αρχείο είναι να εξετάσετε τα στοιχεία στα οποία βασίζεται το AMFI — τα entitlements και τα flags υπογραφής — και όχι το ίδιο το `dyld`:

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

### <span class="translation-source-anchor" id="hardened-runtime"></span>Ενισχυμένο περιβάλλον εκτέλεσης

Δημιουργήστε ένα νέο πιστοποιητικό στο Keychain και χρησιμοποιήστε το για να υπογράψετε το εκτελέσιμο αρχείο:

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
> Σημειώστε ότι, ακόμη κι αν υπάρχουν εκτελέσιμα αρχεία υπογεγραμμένα με τις σημαίες **`0x0(none)`**, μπορούν να αποκτήσουν δυναμικά τη σημαία **`CS_RESTRICT`** κατά την εκτέλεσή τους και, επομένως, αυτή η τεχνική δεν θα λειτουργήσει σε αυτά.
>
> Μπορείτε να ελέγξετε αν μια διεργασία έχει αυτή τη σημαία με το csops (αποκτήστε το [**csops εδώ**](https://github.com/axelexic/CSOps)):
>
> ```bash
> csops -status <pid>
> ```
>
> και έπειτα ελέγξτε αν είναι ενεργοποιημένη η σημαία 0x800.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [dyld — `dyld/DyldProcessConfig.cpp` (`ProcessConfig::Security`, `getAMFI`, `pruneEnvVars`)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [2] [dyld — `mach_o/UnsafeHeader.cpp` (έλεγχος `isRestricted()` / `__RESTRICT`)](https://github.com/apple-oss-distributions/dyld/blob/main/mach_o/UnsafeHeader.cpp)
- [3] [Apple Developer — `com.apple.security.cs.allow-dyld-environment-variables`](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [4] [dyld — `dyld/dyldMain.cpp` (εκκίνηση διεργασίας και εισαγωγή βιβλιοθήκης)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)

{{#include ../../../../banners/hacktricks-training.md}}
