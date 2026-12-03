# <span class="translation-source-anchor" id="objects-in-memory"></span>Αντικείμενα στη μνήμη

{{#include ../../../banners/hacktricks-training.md}}

## CFRuntimeClass

Τα αντικείμενα CF* προέρχονται από το CoreFoundation, το οποίο παρέχει περισσότερες από 50 κλάσεις αντικειμένων, όπως τα `CFString`, `CFNumber` ή `CFAllocator`.

Όλες αυτές οι κλάσεις είναι στιγμιότυπα της κλάσης `CFRuntimeClass`, η οποία, όταν καλείται, επιστρέφει έναν δείκτη στο `__CFRuntimeClassTable`. Η CFRuntimeClass ορίζεται στο [**CFRuntime.h**](https://opensource.apple.com/source/CF/CF-1153.18/CFRuntime.h.auto.html):

```objectivec
// Some comments were added to the original code

enum { // Version field constants
    _kCFRuntimeScannedObject =     (1UL << 0),
    _kCFRuntimeResourcefulObject = (1UL << 2),  // tells CFRuntime to make use of the reclaim field
    _kCFRuntimeCustomRefCount =    (1UL << 3),  // tells CFRuntime to make use of the refcount field
    _kCFRuntimeRequiresAlignment = (1UL << 4),  // tells CFRuntime to make use of the requiredAlignment field
};

typedef struct __CFRuntimeClass {
    CFIndex version;  // This is made a bitwise OR with the relevant previous flags

    const char *className; // must be a pure ASCII string, nul-terminated
    void (*init)(CFTypeRef cf);  // Initializer function
    CFTypeRef (*copy)(CFAllocatorRef allocator, CFTypeRef cf); // Copy function, taking CFAllocatorRef and CFTypeRef to copy
    void (*finalize)(CFTypeRef cf); // Finalizer function
    Boolean (*equal)(CFTypeRef cf1, CFTypeRef cf2); // Function to be called by CFEqual()
    CFHashCode (*hash)(CFTypeRef cf); // Function to be called by CFHash()
    CFStringRef (*copyFormattingDesc)(CFTypeRef cf, CFDictionaryRef formatOptions); // Provides a CFStringRef with a textual description of the object// return str with retain
    CFStringRef (*copyDebugDesc)(CFTypeRef cf);	// CFStringRed with textual description of the object for CFCopyDescription

#define CF_RECLAIM_AVAILABLE 1
    void (*reclaim)(CFTypeRef cf); // Or in _kCFRuntimeResourcefulObject in the .version to indicate this field should be used
                                    // It not null, it's called when the last reference to the object is released

#define CF_REFCOUNT_AVAILABLE 1
    // If not null, the following is called when incrementing or decrementing reference count
    uint32_t (*refcount)(intptr_t op, CFTypeRef cf); // Or in _kCFRuntimeCustomRefCount in the .version to indicate this field should be used
        // this field must be non-NULL when _kCFRuntimeCustomRefCount is in the .version field
        // - if the callback is passed 1 in 'op' it should increment the 'cf's reference count and return 0
        // - if the callback is passed 0 in 'op' it should return the 'cf's reference count, up to 32 bits
        // - if the callback is passed -1 in 'op' it should decrement the 'cf's reference count; if it is now zero, 'cf' should be cleaned up and deallocated (the finalize callback above will NOT be called unless the process is running under GC, and CF does not deallocate the memory for you; if running under GC, finalize should do the object tear-down and free the object memory); then return 0
        // remember to use saturation arithmetic logic and stop incrementing and decrementing when the ref count hits UINT32_MAX, or you will have a security bug
        // remember that reference count incrementing/decrementing must be done thread-safely/atomically
        // objects should be created/initialized with a custom ref-count of 1 by the class creation functions
        // do not attempt to use any bits within the CFRuntimeBase for your reference count; store that in some additional field in your CF object

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wmissing-field-initializers"
#define CF_REQUIRED_ALIGNMENT_AVAILABLE 1
    // If not 0, allocation of object must be on this boundary
    uintptr_t requiredAlignment; // Or in _kCFRuntimeRequiresAlignment in the .version field to indicate this field should be used; the allocator to _CFRuntimeCreateInstance() will be ignored in this case; if this is less than the minimum alignment the system supports, you'll get higher alignment; if this is not an alignment the system supports (e.g., most systems will only support powers of two, or if it is too high), the result (consequences) will be up to CF or the system to decide

} CFRuntimeClass;
```

## Objective-C

### <span class="translation-source-anchor" id="memory-sections-used"></span>Ενότητες μνήμης που χρησιμοποιούνται

Τα περισσότερα δεδομένα που χρησιμοποιούνται από το περιβάλλον εκτέλεσης Objective‑C αλλάζουν κατά την εκτέλεση· γι' αυτό χρησιμοποιούνται αρκετές ενότητες της οικογένειας τμημάτων Mach‑O `__DATA` στη μνήμη. Ιστορικά, αυτές περιλάμβαναν:

- `__objc_msgrefs` (`message_ref_t`): Αναφορές μηνυμάτων
- `__objc_ivar` (`ivar`): Μεταβλητές στιγμιοτύπου
- `__objc_data` (`...`): Μεταβλητά δεδομένα
- `__objc_classrefs` (`Class`): Αναφορές κλάσεων
- `__objc_superrefs` (`Class`): Αναφορές υπερκλάσεων
- `__objc_protorefs` (`protocol_t *`): Αναφορές πρωτοκόλλων
- `__objc_selrefs` (`SEL`): Αναφορές επιλογέων
- `__objc_const` (`...`): Δεδομένα κλάσεων μόνο για ανάγνωση και άλλα (ελπίζουμε) σταθερά δεδομένα
- `__objc_imageinfo` (`version, flags`): Χρησιμοποιείται κατά τη φόρτωση της εικόνας: Η τρέχουσα έκδοση είναι `0`· οι σημαίες καθορίζουν την υποστήριξη προβελτιστοποιημένης συλλογής απορριμμάτων κ.λπ.
- `__objc_protolist` (`protocol_t *`): Λίστα πρωτοκόλλων
- `__objc_nlcatlist` (`category_t`): Δείκτης προς τις μη τεμπέλικες κατηγορίες που ορίζονται σε αυτό το δυαδικό αρχείο
- `__objc_catlist` (`category_t`): Δείκτης προς τις κατηγορίες που ορίζονται σε αυτό το δυαδικό αρχείο
- `__objc_nlclslist` (`classref_t`): Δείκτης προς τις μη τεμπέλικες κλάσεις Objective‑C που ορίζονται σε αυτό το δυαδικό αρχείο
- `__objc_classlist` (`classref_t`): Δείκτες προς όλες τις κλάσεις Objective‑C που ορίζονται σε αυτό το δυαδικό αρχείο

Χρησιμοποιεί επίσης μερικές ενότητες στο τμήμα `__TEXT` για την αποθήκευση σταθερών:

- `__objc_methname` (συμβολοσειρά C): Ονόματα μεθόδων
- `__objc_classname` (συμβολοσειρά C): Ονόματα κλάσεων
- `__objc_methtype` (C‑String): Τύποι μεθόδων

Το σύγχρονο macOS/iOS (ειδικά σε Apple Silicon) τοποθετεί επίσης μεταδεδομένα Objective‑C/Swift στα εξής:

- `__DATA_CONST`: αμετάβλητα μεταδεδομένα Objective‑C που μπορούν να κοινοποιούνται μόνο για ανάγνωση μεταξύ διεργασιών (για παράδειγμα, πολλές λίστες `__objc_*` βρίσκονται πλέον εδώ).
- `__AUTH` / `__AUTH_CONST`: τμήματα που περιέχουν δείκτες οι οποίοι πρέπει να πιστοποιούνται κατά τη φόρτωση ή κατά τη χρήση στο arm64e (Έλεγχος ταυτότητας δεικτών). Θα δείτε επίσης το `__auth_got` στο `__AUTH_CONST` αντί μόνο για τα παλαιότερα `__la_symbol_ptr`/`__got`. Κατά την οργανομέτρηση ή την τοποθέτηση hooks, φροντίστε να λάβετε υπόψη τις εγγραφές τόσο του `__got` όσο και του `__auth_got` στα σύγχρονα δυαδικά αρχεία.

Για πληροφορίες σχετικά με την προβελτιστοποίηση του dyld (π.χ. την ενοποίηση των selector και τον προϋπολογισμό κλάσεων/πρωτοκόλλων) και τον λόγο για τον οποίο πολλά από αυτά τα τμήματα είναι «ήδη διορθωμένα» όταν προέρχονται από την κοινόχρηστη cache, δείτε τον πηγαίο κώδικα `objc-opt` της Apple και τις σημειώσεις για την κοινόχρηστη cache του dyld. Αυτό επηρεάζει το πού και πώς μπορείτε να τροποποιήσετε τα μεταδεδομένα κατά την εκτέλεση.

{{#ref}}
../macos-files-folders-and-binaries/universal-binaries-and-mach-o-format.md
{{#endref}}

### <span class="translation-source-anchor" id="type-encoding"></span>Κωδικοποίηση τύπων

Το Objective‑C χρησιμοποιεί mangling για να κωδικοποιεί τους τύπους των selector και των μεταβλητών, απλών και σύνθετων:

- Οι πρωτογενείς τύποι χρησιμοποιούν το πρώτο γράμμα του τύπου: `i` για `int`, `c` για `char`, `l` για `long`... ενώ για τους unsigned τύπους χρησιμοποιείται το κεφαλαίο γράμμα (`L` για `unsigned long`).
- Άλλοι τύποι δεδομένων χρησιμοποιούν άλλα γράμματα ή σύμβολα, όπως `q` για `long long`, `b` για bitfields, `B` για boolean, `#` για κλάσεις, `@` για `id`, `*` για `char *`, `^` για γενικούς δείκτες και `?` για απροσδιόριστο τύπο.
- Οι πίνακες, οι δομές και οι ενώσεις χρησιμοποιούν αντίστοιχα τα `[`, `{` και `(`.

#### <span class="translation-source-anchor" id="example-method-declaration"></span>Παράδειγμα δήλωσης μεθόδου

```objectivec
- (NSString *)processString:(id)input withOptions:(char *)options andError:(id)error;
```

Ο selector θα ήταν `processString:withOptions:andError:`

#### <span class="translation-source-anchor" id="encoded-signature"></span>Κωδικοποιημένη υπογραφή

- Το `id` κωδικοποιείται ως `@`
- Το `char *` κωδικοποιείται ως `*`

Η πλήρης κωδικοποίηση τύπων για τη μέθοδο είναι:

```less
@24@0:8@16*20^@24
```

#### <span class="translation-source-anchor" id="detailed-breakdown"></span>Αναλυτική επεξήγηση

1. Τύπος επιστροφής (`NSString *`): Κωδικοποιείται ως `@` με μήκος 24
2. `self` (αντικείμενο): Κωδικοποιείται ως `@`, στη μετατόπιση 0
3. `_cmd` (selector): Κωδικοποιείται ως `:`, στη μετατόπιση 8
4. Πρώτο όρισμα (`char * input`): Κωδικοποιείται ως `*`, στη μετατόπιση 16
5. Δεύτερο όρισμα (`NSDictionary * options`): Κωδικοποιείται ως `@`, στη θέση 20
6. Τρίτο όρισμα (`NSError ** error`): Κωδικοποιείται ως `^@`, στη θέση 24

Με τον selector και την κωδικοποίηση μπορείτε να ανακατασκευάσετε τη μέθοδο.

### <span class="translation-source-anchor" id="classes"></span>Κλάσεις

Οι κλάσεις στην Objective‑C είναι δομές C με ιδιότητες, δείκτες μεθόδων κ.λπ. Μπορείτε να βρείτε τη δομή `objc_class` στον [**πηγαίο κώδικα**](https://opensource.apple.com/source/objc4/objc4-756.2/runtime/objc-runtime-new.h.auto.html):

```objectivec
struct objc_class : objc_object {
    // Class ISA;
    Class superclass;
    cache_t cache;             // formerly cache pointer and vtable
    class_data_bits_t bits;    // class_rw_t * plus custom rr/alloc flags

    class_rw_t *data() {
        return bits.data();
    }
    void setData(class_rw_t *newData) {
        bits.setData(newData);
    }

    void setInfo(uint32_t set) {
        assert(isFuture()  ||  isRealized());
        data()->setFlags(set);
    }
[...]
```

Αυτή η κλάση χρησιμοποιεί ορισμένα bit του πεδίου `isa` για να υποδείξει πληροφορίες σχετικά με την κλάση.

Στη συνέχεια, η δομή έχει έναν δείκτη προς τη δομή `class_ro_t`, αποθηκευμένη στον δίσκο, η οποία περιέχει χαρακτηριστικά της κλάσης, όπως το όνομά της, βασικές μεθόδους, ιδιότητες και μεταβλητές στιγμιοτύπου. Κατά την εκτέλεση χρησιμοποιείται μια πρόσθετη δομή, η `class_rw_t`, που περιέχει δείκτες οι οποίοι μπορούν να τροποποιηθούν, όπως μέθοδοι, πρωτόκολλα και ιδιότητες.

{{#ref}}
../macos-basic-objective-c.md
{{#endref}}

---

## <span class="translation-source-anchor" id="modern-object-representations-in-memory-arm64e-tagged-pointers-swift"></span>Σύγχρονες αναπαραστάσεις αντικειμένων στη μνήμη (arm64e, tagged pointers, Swift)

### <span class="translation-source-anchor" id="nonpointer-isa-and-pointer-authentication-arm64e"></span>Μη δεικτοδοτημένο `isa` και έλεγχος ταυτότητας δεικτών (arm64e)

Στο Apple Silicon και σε πρόσφατους χρόνους εκτέλεσης, το `isa` της Objective‑C δεν είναι πάντα ένας ακατέργαστος δείκτης κλάσης. Στο arm64e είναι μια συμπιεσμένη δομή που μπορεί επίσης να περιέχει έναν κωδικό ελέγχου ταυτότητας δείκτη (PAC). Ανάλογα με την πλατφόρμα, μπορεί να περιλαμβάνει πεδία όπως `nonpointer`, `has_assoc`, `weakly_referenced`, `extra_rc` και τον ίδιο τον δείκτη κλάσης (με μετατόπιση ή υπογεγραμμένο). Αυτό σημαίνει ότι η άκριτη αποαναφορά των πρώτων 8 byte ενός αντικειμένου Objective‑C δεν θα αποδώσει πάντα έναν έγκυρο δείκτη `Class`.<sup>[[2]](#references)</sup>

Πρακτικές σημειώσεις για τον εντοπισμό σφαλμάτων σε arm64e:

- Το LLDB συνήθως αφαιρεί τα bit PAC για εσάς όταν εκτυπώνει αντικείμενα Objective‑C με `po`, αλλά όταν εργάζεστε με ακατέργαστους δείκτες ίσως χρειαστεί να αφαιρέσετε χειροκίνητα τα bit ελέγχου ταυτότητας:
  
  ```lldb
  (lldb) expr -l objc++ -- #include <ptrauth.h>
  (lldb) expr -l objc++ -- void *raw = ptrauth_strip((void*)0x000000016f123abc, ptrauth_key_asda);
  (lldb) expr -l objc++ -O -- (Class)object_getClass((id)raw)
  ```

- Πολλοί δείκτες συναρτήσεων/δεδομένων στο Mach‑O βρίσκονται στις ενότητες `__AUTH`/`__AUTH_CONST` και απαιτούν έλεγχο ταυτότητας πριν από τη χρήση. Αν κάνετε interposing ή re-binding (π.χ. τύπου fishhook), φροντίστε να χειρίζεστε και το `__auth_got`, εκτός από το παλαιότερο `__got`.

Για μια εις βάθος ανάλυση των εγγυήσεων γλώσσας/ABI και των intrinsics `<ptrauth.h>` που είναι διαθέσιμα από το Clang/LLVM, δείτε την αναφορά στο τέλος αυτής της σελίδας.<sup>[[1]](#references)</sup>

### <span class="translation-source-anchor" id="tagged-pointer-objects"></span>Αντικείμενα με tagged pointers

Ορισμένες κλάσεις του Foundation αποφεύγουν την εκχώρηση μνήμης στο heap κωδικοποιώντας απευθείας το περιεχόμενο του αντικειμένου στην τιμή του δείκτη (tagged pointers). Ο τρόπος εντοπισμού διαφέρει ανά πλατφόρμα (π.χ. το σημαντικότερο bit στο arm64, το λιγότερο σημαντικό στο x86_64 macOS). Τα αντικείμενα με tag δεν έχουν κανονικό `isa` αποθηκευμένο στη μνήμη· το περιβάλλον εκτέλεσης προσδιορίζει την κλάση από τα bit του tag.<sup>[[2]](#references)</sup> Κατά την εξέταση αυθαίρετων τιμών `id`:

- Χρησιμοποιήστε API του runtime αντί να εξετάζετε το πεδίο `isa`: `object_getClass(obj)` / `[obj class]`.
- Στο LLDB, το `po (id)0xADDR` αρκεί για να εκτυπώσει σωστά στιγμιότυπα tagged pointer, επειδή γίνεται ερώτημα στο runtime για την επίλυση της κλάσης.

### <span class="translation-source-anchor" id="swift-heap-objects-and-metadata"></span>Αντικείμενα heap της Swift και μεταδεδομένα

Οι αμιγείς κλάσεις Swift είναι επίσης αντικείμενα με κεφαλίδα που δείχνει στα μεταδεδομένα της Swift (όχι στο Objective‑C `isa`). Για να εξετάσετε ζωντανές διεργασίες Swift χωρίς να τις τροποποιήσετε, μπορείτε να χρησιμοποιήσετε το `swift-inspect` της αλυσίδας εργαλείων Swift, το οποίο αξιοποιεί τη βιβλιοθήκη Remote Mirror για να διαβάζει μεταδεδομένα χρόνου εκτέλεσης:

```bash
# Xcode toolchain (or Swift.org toolchain) provides swift-inspect
swift-inspect dump-raw-metadata <pid-or-name>
swift-inspect dump-arrays <pid-or-name>
# On Darwin additionally:
swift-inspect dump-concurrency <pid-or-name>
```

Αυτό είναι πολύ χρήσιμο για τη χαρτογράφηση αντικειμένων σωρού Swift και των συμμορφώσεών τους με πρωτόκολλα κατά την αντίστροφη ανάλυση εφαρμογών με συνδυασμό Swift/ObjC.

---

## <span class="translation-source-anchor" id="runtime-inspection-cheatsheet-lldb--frida"></span>Συνοπτικός οδηγός επιθεώρησης χρόνου εκτέλεσης (LLDB / Frida)

### LLDB

- Εκτύπωση αντικειμένου ή κλάσης από ακατέργαστο δείκτη:

```lldb
(lldb) expr -l objc++ -O -- (id)0x0000000101234560
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)0x0000000101234560)
```

- Επιθεώρηση κλάσης Objective‑C από δείκτη στο `self` μιας μεθόδου αντικειμένου σε σημείο διακοπής:

```lldb
(lldb) br se -n '-[NSFileManager fileExistsAtPath:]'
(lldb) r
... breakpoint hit ...
(lldb) po (id)$x0                 # self
(lldb) expr -l objc++ -O -- (Class)object_getClass((id)$x0)
```

- Αποτύπωση των ενοτήτων που περιέχουν μεταδεδομένα Objective‑C (σημείωση: πολλές βρίσκονται πλέον στις `__DATA_CONST` / `__AUTH_CONST`):

```lldb
(lldb) image dump section --section __DATA_CONST.__objc_classlist
(lldb) image dump section --section __DATA_CONST.__objc_selrefs
(lldb) image dump section --section __AUTH_CONST.__auth_got
```

- Ανάγνωση μνήμης για ένα γνωστό αντικείμενο κλάσης, ώστε να μεταβείτε στα `class_ro_t` / `class_rw_t` κατά την αντίστροφη ανάλυση λιστών μεθόδων:

```lldb
(lldb) image lookup -r -n _OBJC_CLASS_$_NSFileManager
(lldb) memory read -fx -s8 0xADDRESS_OF_CLASS_OBJECT
```

### <span class="translation-source-anchor" id="frida-objectivec-and-swift"></span>Frida (Objective‑C και Swift)

Η Frida παρέχει γέφυρες υψηλού επιπέδου προς το περιβάλλον εκτέλεσης, οι οποίες είναι πολύ χρήσιμες για τον εντοπισμό και την ενορχήστρωση ζωντανών αντικειμένων χωρίς σύμβολα:

- Απαρίθμηση κλάσεων και μεθόδων, επίλυση των πραγματικών ονομάτων των κλάσεων κατά τον χρόνο εκτέλεσης και παρεμβολή σε επιλογείς Objective‑C:

```js
if (ObjC.available) {
  // List a class' methods
  console.log(ObjC.classes.NSFileManager.$ownMethods);

  // Intercept and inspect arguments/return values
  const impl = ObjC.classes.NSFileManager['- fileExistsAtPath:isDirectory:'].implementation;
  Interceptor.attach(impl, {
    onEnter(args) {
      this.path = new ObjC.Object(args[2]).toString();
    },
    onLeave(retval) {
      console.log('fileExistsAtPath:', this.path, '=>', retval);
    }
  });
}
```

- Γέφυρα Swift: απαριθμήστε τύπους Swift και αλληλεπιδράστε με στιγμιότυπα Swift (απαιτεί πρόσφατη έκδοση του Frida· πολύ χρήσιμο σε στόχους Apple Silicon).

---

## <span class="translation-source-anchor" id="references"></span>Πηγές


- [1] [Clang/LLVM: Έλεγχος ταυτότητας δεικτών και τα ενσωματωμένα στοιχεία της ptrauth.h (ABI arm64e)](https://clang.llvm.org/docs/PointerAuthentication.html)
- [2] [Ανοιχτός κώδικας Apple - Περιβάλλον εκτέλεσης Objective-C `objc-object.h`](https://github.com/apple-oss-distributions/objc4/blob/main/runtime/objc-object.h)

{{#include ../../../banners/hacktricks-training.md}}
