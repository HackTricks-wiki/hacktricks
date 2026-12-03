# <span class="translation-source-anchor" id="macos-xpc-connecting-process-check"></span>Έλεγχος διεργασίας σύνδεσης XPC στο macOS

{{#include ../../../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="xpc-connecting-process-check"></span>Έλεγχος διεργασίας σύνδεσης XPC

Όταν δημιουργείται σύνδεση με μια υπηρεσία XPC, ο διακομιστής ελέγχει αν επιτρέπεται η σύνδεση. Συνήθως εκτελεί τους εξής ελέγχους:

1. Έλεγχος αν η διεργασία που συνδέεται **είναι υπογεγραμμένη με πιστοποιητικό υπογεγραμμένο από την Apple** (το οποίο εκδίδεται μόνο από την Apple).
   - Αν αυτό **δεν επαληθευτεί**, ένας εισβολέας θα μπορούσε να δημιουργήσει ένα **πλαστό πιστοποιητικό** που να ικανοποιεί οποιονδήποτε άλλο έλεγχο.
2. Έλεγχος αν η διεργασία που συνδέεται είναι υπογεγραμμένη με το **πιστοποιητικό του οργανισμού** (επαλήθευση αναγνωριστικού ομάδας).
   - Αν αυτό **δεν επαληθευτεί**, μπορεί να χρησιμοποιηθεί **οποιοδήποτε πιστοποιητικό προγραμματιστή** από την Apple για την υπογραφή και τη σύνδεση στην υπηρεσία.
3. Έλεγχος αν η διεργασία που συνδέεται **περιέχει έγκυρο αναγνωριστικό bundle**.
   - Αν αυτό **δεν επαληθευτεί**, οποιοδήποτε εργαλείο **υπογεγραμμένο από τον ίδιο οργανισμό** θα μπορούσε να χρησιμοποιηθεί για αλληλεπίδραση με την υπηρεσία XPC.
4. (4 ή 5) Έλεγχος αν η διεργασία που συνδέεται διαθέτει **έγκυρο αριθμό έκδοσης λογισμικού**.
   - Αν αυτό **δεν επαληθευτεί**, θα μπορούσε να χρησιμοποιηθεί για σύνδεση στην υπηρεσία XPC ένας παλιός, μη ασφαλής πελάτης, ευάλωτος σε έγχυση διεργασίας, ακόμη και αν έχουν εφαρμοστεί οι υπόλοιποι έλεγχοι.
5. (4 ή 5) Έλεγχος αν η διεργασία που συνδέεται διαθέτει ενισχυμένο περιβάλλον εκτέλεσης χωρίς επικίνδυνα δικαιώματα (όπως εκείνα που επιτρέπουν τη φόρτωση αυθαίρετων βιβλιοθηκών ή τη χρήση μεταβλητών περιβάλλοντος DYLD).
   1. Αν αυτό **δεν επαληθευτεί,** ο πελάτης ενδέχεται να είναι **ευάλωτος σε έγχυση κώδικα**.
6. Έλεγχος αν η διεργασία που συνδέεται διαθέτει **δικαίωμα** που της επιτρέπει να συνδεθεί στην υπηρεσία. Αυτό ισχύει για τα δυαδικά αρχεία της Apple.
7. Η **επαλήθευση** πρέπει να **βασίζεται** στο **διακριτικό ελέγχου του πελάτη** που συνδέεται **αντί** στο αναγνωριστικό διεργασίας (**PID**), καθώς το πρώτο αποτρέπει **επιθέσεις επαναχρησιμοποίησης PID**.
   - Οι προγραμματιστές **σπάνια χρησιμοποιούν την κλήση API του διακριτικού ελέγχου** , καθώς είναι **ιδιωτική** και η Apple θα μπορούσε να την **αλλάξει** ανά πάσα στιγμή. Επιπλέον, η χρήση ιδιωτικών API δεν επιτρέπεται σε εφαρμογές του Mac App Store.
     - Αν χρησιμοποιηθεί η μέθοδος **`processIdentifier`** , ενδέχεται να είναι ευάλωτη.
     - Αντί για την **`xpc_dictionary_get_audit_token`** , θα πρέπει να χρησιμοποιείται η **`xpc_connection_get_audit_token`**, καθώς η δεύτερη θα μπορούσε επίσης να είναι [ευάλωτη σε ορισμένες περιπτώσεις](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/).<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="communication-attacks"></span>Επιθέσεις επικοινωνίας

Για περισσότερες πληροφορίες σχετικά με την επίθεση επαναχρησιμοποίησης PID, δείτε:


{{#ref}}
macos-pid-reuse.md
{{#endref}}

Για περισσότερες πληροφορίες σχετικά με την επίθεση **`xpc_connection_get_audit_token`** , δείτε:


{{#ref}}
macos-xpc_connection_get_audit_token-attack.md
{{#endref}}

### <span class="translation-source-anchor" id="trustcache---downgrade-attacks-prevention"></span>Trustcache – Πρόληψη επιθέσεων υποβάθμισης έκδοσης

Το Trustcache είναι μια αμυντική μέθοδος που εισήχθη στους υπολογιστές Apple Silicon και αποθηκεύει μια βάση δεδομένων με τα CDHSAH των δυαδικών αρχείων της Apple, ώστε να μπορούν να εκτελούνται μόνο τα εγκεκριμένα, μη τροποποιημένα δυαδικά αρχεία. Έτσι αποτρέπεται η εκτέλεση παλαιότερων εκδόσεων.

### <span class="translation-source-anchor" id="code-examples"></span>Παραδείγματα κώδικα

Ο διακομιστής θα υλοποιήσει αυτήν την **επαλήθευση** σε μια συνάρτηση που ονομάζεται **`shouldAcceptNewConnection`**.

```objectivec
- (BOOL)listener:(NSXPCListener *)listener shouldAcceptNewConnection:(NSXPCConnection *)newConnection {
    //Check connection
    return YES;
}
```

Το αντικείμενο `NSXPCConnection` έχει μια **ιδιωτική** ιδιότητα **`auditToken`** (αυτή που πρέπει να χρησιμοποιείται, παρόλο που ένα ιδιωτικό API μπορεί να αλλάξει) και μια **δημόσια** ιδιότητα **`processIdentifier`** (η οποία δεν πρέπει να χρησιμοποιείται για έλεγχο ταυτότητας).

Η διεργασία που συνδέεται θα μπορούσε να επαληθευτεί με κάτι σαν το εξής:<sup>[[1]](#references)[[2]](#references)[[3]](#references)</sup>

```objectivec
[...]
SecRequirementRef requirementRef = NULL;
NSString requirementString = @"anchor apple generic and identifier \"xyz.hacktricks.service\" and certificate leaf [subject.CN] = \"TEAMID\" and info [CFBundleShortVersionString] >= \"1.0\"";
/* Check:
- Signed by a cert signed by Apple
- Check the bundle ID
- Check the TEAMID of the signing cert
- Check the version used
*/

// Check the requirements with the PID (vulnerable)
SecRequirementCreateWithString(requirementString, kSecCSDefaultFlags, &requirementRef);
SecCodeCheckValidity(code, kSecCSDefaultFlags, requirementRef);

// Check the requirements wuing the auditToken (secure)
SecTaskRef taskRef = SecTaskCreateWithAuditToken(NULL, ((ExtendedNSXPCConnection*)newConnection).auditToken);
SecTaskValidateForRequirement(taskRef, (__bridge CFStringRef)(requirementString))
```

Αν ένας προγραμματιστής δεν θέλει να ελέγξει την έκδοση του προγράμματος-πελάτη, θα μπορούσε τουλάχιστον να ελέγξει ότι το πρόγραμμα-πελάτης δεν είναι ευάλωτο σε εισαγωγή διεργασιών:

```objectivec
[...]
CFDictionaryRef csInfo = NULL;
SecCodeCopySigningInformation(code, kSecCSDynamicInformation, &csInfo);
uint32_t csFlags = [((__bridge NSDictionary *)csInfo)[(__bridge NSString *)kSecCodeInfoStatus] intValue];
const uint32_t cs_hard = 0x100;        // don't load invalid page.
const uint32_t cs_kill = 0x200;        // Kill process if page is invalid
const uint32_t cs_restrict = 0x800;    // Prevent debugging
const uint32_t cs_require_lv = 0x2000; // Library Validation
const uint32_t cs_runtime = 0x10000;   // hardened runtime
if ((csFlags & (cs_hard | cs_require_lv)) {
    return Yes; // Accept connection
}
```

Οι σταθερές `cs_*` παραπάνω είναι οι σημαίες υπογραφής κώδικα που ορίζονται στο `osfmk/kern/cs_blobs.h` του XNU, επομένως μπορούν να επαληθευτούν από τον πηγαίο κώδικα αντί να τις μαντέψουμε:<sup>[[4]](#references)</sup>

```c
#define CS_HARD                     0x00000100  /* don't load invalid pages */
#define CS_KILL                     0x00000200  /* kill process if it becomes invalid */
#define CS_RESTRICT                 0x00000800  /* tell dyld to treat restricted */
#define CS_REQUIRE_LV               0x00002000  /* require library validation */
#define CS_RUNTIME                  0x00010000  /* Apply hardened runtime policies */
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Apple Developer — Γλώσσα απαιτήσεων υπογραφής κώδικα](https://developer.apple.com/library/archive/documentation/Security/Conceptual/CodeSigningGuide/RequirementLang/RequirementLang.html)
- [2] [Apple Developer — `SecCodeCheckValidity`](https://developer.apple.com/documentation/security/seccodecheckvalidity(_:_:_:))
- [3] [Apple Developer — `SecTaskCreateWithAuditToken`](https://developer.apple.com/documentation/security/sectaskcreatewithaudittoken(_:_:))
- [4] [XNU — `osfmk/kern/cs_blobs.h` (σημαίες υπογραφής κώδικα `CS_*`)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/kern/cs_blobs.h)
- [5] [Sector 7 — Παραποίηση διακριτικού ελέγχου XPC](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)

{{#include ../../../../../../banners/hacktricks-training.md}}
