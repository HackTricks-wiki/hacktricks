# <span class="translation-source-anchor" id="macos-dangerous-entitlements--tcc-perms"></span>Επικίνδυνα δικαιώματα και άδειες TCC στο macOS

{{#include ../../../banners/hacktricks-training.md}}

Τα δικαιώματα δηλώνουν δυνατότητες και εξαιρέσεις ασφαλείας που παραχωρεί το λειτουργικό σύστημα σε υπογεγραμμένο κώδικα. Οι παρακάτω καταχωρίσεις εστιάζουν σε εκείνες που είναι ιδιαίτερα χρήσιμες σε μια επιθετική αξιολόγηση.<sup>[[13]](#references)</sup>

> [!WARNING]
> **`com.apple.*` δεν είναι χώρος ονομάτων αποκλειστικά της Apple.** Στο macOS, τα δημόσια δικαιώματα App Sandbox και Hardened Runtime, συμπεριλαμβανομένου του `com.apple.security.get-task-allow`, μπορούν να δηλωθούν χωρίς προφίλ προμήθειας. Τα περιορισμένα δικαιώματα πρέπει να εγκρίνονται από τη λίστα επιτρεπόμενων δικαιωμάτων του προφίλ. Η υπογραφή Enterprise δεν εξουσιοδοτεί από μόνη της αυθαίρετα περιορισμένα δικαιώματα. Διακρίνετε τα δικαιώματα που δηλώνονται σε μια υπογραφή από εκείνα που εγκρίνονται μέσω προμήθειας.<sup>[[15]](#references)</sup>

Για την επιθεώρηση προφίλ, ανατρέξτε στα [προφίλ προμήθειας AMFI](macos-amfi-applemobilefileintegrity.md#provisioning-profiles).

## <span class="translation-source-anchor" id="high"></span>Υψηλός

### `com.apple.rootless.install.heritable`

Το δικαίωμα **`com.apple.rootless.install.heritable`** επιτρέπει σε μια διεργασία να **παρακάμπτει το SIP**. Δείτε [εδώ για περισσότερες πληροφορίες](macos-sip.md#com.apple.rootless.install.heritable).

### **`com.apple.rootless.install`**

Το δικαίωμα **`com.apple.rootless.install`** επιτρέπει σε μια διεργασία να **παρακάμπτει το SIP**. Δείτε [εδώ για περισσότερες πληροφορίες](macos-sip.md#com.apple.rootless.install).

### <span class="translation-source-anchor" id="comapplesystem-task-ports-previously-called-task_for_pid-allow"></span>**`com.apple.system-task-ports` (παλαιότερα ονομαζόταν `task_for_pid-allow`)**

Αυτό το δικαίωμα επιτρέπει σε μια διεργασία να αποκτήσει τη **θύρα εργασίας οποιασδήποτε** διεργασίας εκτός από τον πυρήνα. Δείτε [**εδώ για περισσότερες πληροφορίες**](../macos-proces-abuse/macos-ipc-inter-process-communication/index.html).

### `com.apple.security.get-task-allow`

Αυτή είναι η **ενεργοποίηση εντοπισμού σφαλμάτων στην πλευρά του στόχου**. Επιτρέπει σε έναν εξουσιοδοτημένο εντοπιστή σφαλμάτων να αποκτήσει τη θύρα task της διεργασίας, ακόμη κι όταν το Hardened Runtime θα εμπόδιζε διαφορετικά την προσάρτηση. Η επιτυχής προσάρτηση επιτρέπει την πρόσβαση στη μνήμη και την εισαγωγή κώδικα στο πλαίσιο ασφαλείας του στόχου. Η εξουσιοδότηση του καλούντος και οι περιορισμοί του sandbox εξακολουθούν να έχουν σημασία· το δικαίωμα δεν παρέχει άνευ όρων πρόσβαση σε κάθε διεργασία.<sup>[[16]](#references)</sup>

Δείτε την [ανακάλυψη διεργασιών που επιτρέπουν εντοπισμό σφαλμάτων και την εισαγωγή μέσω θύρας task](macos-code-signing-weaknesses-and-sandbox-escapes.md#debuggable-processes-get-task-allow) και το [Mach IPC](../macos-proces-abuse/macos-ipc-inter-process-communication/).

### `com.apple.security.cs.debugger`

Αυτό είναι το **δικαίωμα στην πλευρά του εντοπιστή σφαλμάτων**, όχι άδεια εντοπισμού σφαλμάτων σε κάθε διεργασία. Επιτρέπει τη χρήση του `task_for_pid()` για επιλέξιμους στόχους, όπως μη υπογεγραμμένο κώδικα και εφαρμογές τρίτων με `get-task-allow`. Η Apple τεκμηριώνει ένα αίτημα εξουσιοδότησης Developer Tools για εντοπιστές σφαλμάτων που δεν εκτελούνται ως root και μια περίοδο εξουσιοδότησης 10 ωρών.<sup>[[3]](#references)</sup>

Η έρευνα καταδεικνύει επίσης προσάρτηση σε μη ενισχυμένους στόχους και προσάρτηση χωρίς αίτημα σε στόχους `get-task-allow` στην εξεταζόμενη διαμόρφωση. **Η απουσία του `get-task-allow` δεν συνεπάγεται προστασία SIP**: κατά τη διάγνωση μιας αποτυχίας, διακρίνετε το Hardened Runtime, το SIP και την εξουσιοδότηση του εντοπιστή σφαλμάτων.<sup>[[16]](#references)</sup>

### `com.apple.security.cs.disable-library-validation`

Αυτό το δικαίωμα επιτρέπει σε μια εφαρμογή να **φορτώνει πλαίσια, πρόσθετα ή βιβλιοθήκες χωρίς να απαιτείται να είναι υπογεγραμμένα από την Apple ή με το ίδιο Team ID** με το κύριο εκτελέσιμο αρχείο, οπότε ένας εισβολέας θα μπορούσε να καταχραστεί τη φόρτωση μιας αυθαίρετης βιβλιοθήκης για να εισαγάγει κώδικα. Δείτε [**εδώ για περισσότερες πληροφορίες**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation).<sup>[[4]](#references)</sup>

### `com.apple.private.security.clear-library-validation`

Αυτό το δικαίωμα μοιάζει πολύ με το **`com.apple.security.cs.disable-library-validation`** , αλλά **αντί** να **απενεργοποιεί άμεσα** την επικύρωση βιβλιοθηκών, επιτρέπει στη διεργασία να **καλέσει μια κλήση συστήματος `csops` για να την απενεργοποιήσει** κατά την εκτέλεση.

Το όνομα του δικαιώματος είναι κωδικοποιημένο στο XNU δίπλα στη λειτουργία `csops` που το χρησιμοποιεί:<sup>[[1]](#references)</sup>

```c
/* bsd/sys/codesign.h */
#define CLEAR_LV_ENTITLEMENT "com.apple.private.security.clear-library-validation"
...
#define CS_OPS_CLEAR_LV     15  /* clear the library validation flag */
```

Ο χειριστής του πυρήνα για το `CS_OPS_CLEAR_LV` (`bsd/kern/kern_proc.c`) δείχνει ακριβώς πόσο περιορισμένη είναι αυτή η δυνατότητα:<sup>[[2]](#references)</sup>

```c
case CS_OPS_CLEAR_LV: {
#if !defined(XNU_TARGET_OS_OSX)
        // We only support dropping library validation on macOS
        error = ENOTSUP;
#else
        if (forself == 1 && IOTaskHasEntitlement(proc_task(pt), CLEAR_LV_ENTITLEMENT)) {
                proc_lock(pt);
                if (!(proc_getcsflags(pt) & CS_INSTALLER) && (pt->p_subsystem_root_path == NULL)) {
                        proc_csflags_clear(pt, CS_REQUIRE_LV | CS_FORCED_LV);
                        error = 0;
```

Επομένως, η λειτουργία:

- Είναι **μόνο για macOS** (`ENOTSUP` σε κάθε άλλη πλατφόρμα).
- Λειτουργεί μόνο στην **ίδια τη διεργασία** (`forself == 1`) — δεν μπορείτε να αφαιρέσετε την επικύρωση βιβλιοθηκών από άλλη διεργασία με αυτήν.
- Απαιτεί η διεργασία να **διαθέτει πράγματι το δικαίωμα** και αρνείται την ενέργεια αν η διεργασία φέρει τη σημαία `CS_INSTALLER` ή εκτελείται κάτω από μια διαδρομή ρίζας υποσυστήματος.
- Αφαιρεί τις σημαίες υπογραφής κώδικα **`CS_REQUIRE_LV | CS_FORCED_LV`** από τη διεργασία.

Το σχόλιο στο XNU εξηγεί την προβλεπόμενη χρήση και επίσης γιατί είναι ενδιαφέρον για έναν εισβολέα:

> Αυτή η επιλογή χρησιμοποιείται για την κατάργηση της επικύρωσης βιβλιοθηκών από μια διεργασία που εκτελείται. Αυτό είναι χρήσιμο σε αρχιτεκτονικές προσθηκών, όταν ένα πρόγραμμα χρειάζεται να φορτώσει μη έμπιστες βιβλιοθήκες. [...] Αφού μια διεργασία φορτώσει τη μη έμπιστη βιβλιοθήκη, η μελλοντική εξάρτηση από την επικύρωση βιβλιοθηκών δεν θα είναι αποτελεσματική.

Με άλλα λόγια, **κάθε δυαδικό αρχείο που φέρει αυτό το δικαίωμα αποτελεί στόχο έγχυσης dylib**: εκτελέστε κώδικα στο εσωτερικό του (ή πείστε το να φορτώσει την προσθήκη σας) αφού καταργήσει το `CS_REQUIRE_LV`, και θα αποκτήσετε τα ίδια δικαιώματα με όσα είναι έμπιστη να χρησιμοποιεί η διεργασία-ξενιστής.

### `com.apple.security.cs.allow-dyld-environment-variables`

Αυτή η εξαίρεση του Hardened Runtime επιτρέπει στο `dyld` να διαβάζει μεταβλητές περιβάλλοντος `DYLD_*`. Δεν **απενεργοποιεί την επικύρωση βιβλιοθηκών**: για την εισαγωγή μιας βιβλιοθήκης χωρίς την αναμενόμενη ταυτότητα υπογραφής απαιτείται επίσης η απενεργοποίηση της επικύρωσης βιβλιοθηκών. Αξιολογήστε την σε συνδυασμό με το `com.apple.security.cs.disable-library-validation`, όχι ως αυτόνομο μηχανισμό εισαγωγής αυθαίρετων βιβλιοθηκών.<sup>[[5]](#references)</sup>

Δείτε τη [ροή εργασιών εισαγωγής με συνδυασμένα δικαιώματα](macos-code-signing-weaknesses-and-sandbox-escapes.md#no-library-validation--dyld-environment) και τους [περιορισμούς εισαγωγής DYLD](../macos-proces-abuse/macos-library-injection/#dyld_insert_libraries).

### <span class="translation-source-anchor" id="comappleprivatetccmanager-or-comapplerootlessstoragetcc"></span>`com.apple.private.tcc.manager` ή `com.apple.rootless.storage`.`TCC`

[**Σύμφωνα με αυτό το ιστολόγιο**](https://objective-see.org/blog/blog_0x4C.html) **και** [**αυτό το ιστολόγιο**](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/), αυτά τα δικαιώματα επιτρέπουν σε μια διεργασία να **τροποποιήσει** τη βάση δεδομένων **TCC** .<sup>[[6]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="authorization-rights-systeminstallapple-software-and-systeminstallapple-softwarestandard-user"></span>Δικαιώματα εξουσιοδότησης **`system.install.apple-software`** και **`system.install.apple-software.standard-user`**

Αυτά τα δικαιώματα των Authorization Services διέπουν την εγκατάσταση λογισμικού που παρέχεται από την Apple. Μια διεργασία που δικαιούται να τα αποκτήσει μπορεί να παρακάμψει τη συνήθη ροή εξουσιοδότησης, κάτι που μπορεί να είναι χρήσιμο για **κλιμάκωση προνομίων**.<sup>[[14]](#references)</sup>

### `com.apple.private.security.kext-management`

Δικαίωμα που απαιτείται για να ζητηθεί από τον **πυρήνα να φορτώσει μια επέκταση πυρήνα**.

### **`com.apple.private.icloud-account-access`**

Το δικαίωμα **`com.apple.private.icloud-account-access`** καθιστά δυνατή την επικοινωνία με την υπηρεσία XPC **`com.apple.iCloudHelper`** , η οποία θα **παρέχει διακριτικά πρόσβασης iCloud**.

Οι εφαρμογές **iMovie** και **Garageband** είχαν αυτό το δικαίωμα.

Για περισσότερες **πληροφορίες** σχετικά με την εκμετάλλευση που επιτρέπει την **απόκτηση διακριτικών πρόσβασης iCloud** μέσω αυτού του δικαιώματος, δείτε την ομιλία: [**#OBTS v5.0: «What Happens on your Mac, Stays on Apple's iCloud?!» - Wojciech Regula**](https://www.youtube.com/watch?v=_6e2LhmxVc0)<sup>[[8]](#references)</sup>

### `com.apple.private.tcc.manager.check-by-audit-token`

TODO: Δεν ξέρω τι επιτρέπει να γίνει αυτό

### `com.apple.private.apfs.revert-to-snapshot`

TODO: [**Αυτή η αναφορά**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) αναφέρει ότι αυτό το δικαίωμα θα μπορούσε να χρησιμοποιηθεί για την ενημέρωση περιεχομένου που προστατεύεται από SSV μετά από επανεκκίνηση. Αν ξέρετε πώς, υποβάλετε ένα PR!<sup>[[9]](#references)</sup>

### `com.apple.private.apfs.create-sealed-snapshot`

TODO: [**Η ίδια αναφορά**](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/) αναφέρει ότι η δημιουργία ενός σφραγισμένου στιγμιότυπου θα μπορούσε να χρησιμοποιηθεί για την ενημέρωση περιεχομένου που προστατεύεται από SSV μετά από επανεκκίνηση. Αν ξέρετε πώς, υποβάλετε ένα PR!<sup>[[9]](#references)</sup>

### `keychain-access-groups`

Αυτή η λίστα δικαιωμάτων εμφανίζει τις ομάδες **keychain** στις οποίες έχει πρόσβαση η εφαρμογή:

```xml
<key>keychain-access-groups</key>
<array>
        <string>ichat</string>
        <string>apple</string>
        <string>appleaccount</string>
        <string>InternetAccounts</string>
        <string>IMCore</string>
</array>
```

### **`kTCCServiceSystemPolicyAllFiles`**

Παρέχει δικαιώματα **Πλήρους πρόσβασης στον δίσκο** , ένα από τα υψηλότερα επίπεδα δικαιωμάτων TCC που μπορείτε να έχετε.

### **`kTCCServiceAppleEvents`**

Επιτρέπει στην εφαρμογή να στέλνει συμβάντα σε άλλες εφαρμογές, οι οποίες χρησιμοποιούνται συνήθως για την **αυτοματοποίηση εργασιών**. Ελέγχοντας άλλες εφαρμογές, μπορεί να καταχραστεί τα δικαιώματα που έχουν παραχωρηθεί σε αυτές.

Για παράδειγμα, μπορεί να τις κάνει να ζητήσουν από τον χρήστη τον κωδικό πρόσβασής του:

```bash
osascript -e 'tell app "App Store" to activate' -e 'tell app "App Store" to activate' -e 'tell app "App Store" to display dialog "App Store requires your password to continue." & return & return default answer "" with icon 1 with hidden answer with title "App Store Alert"'
```

Ή να τις κάνει να εκτελέσουν **αυθαίρετες ενέργειες**.

### **`kTCCServiceEndpointSecurityClient`**

Επιτρέπει, μεταξύ άλλων, την **εγγραφή στη βάση δεδομένων TCC του χρήστη**.

### **`kTCCServiceSystemPolicySysAdminFiles`**

Επιτρέπει την **αλλαγή** του χαρακτηριστικού **`NFSHomeDirectory`** ενός χρήστη, αλλάζοντας τη διαδρομή του αρχικού φακέλου του και επιτρέποντας έτσι την **παράκαμψη του TCC**.

### **`kTCCServiceSystemPolicyAppBundles`**

Επιτρέπει την τροποποίηση αρχείων μέσα στα πακέτα εφαρμογών (μέσα στο app.app), κάτι που **απαγορεύεται από προεπιλογή**.

<figure><img src="../../../images/image (31).png" alt=""><figcaption></figcaption></figure>

Μπορείτε να ελέγξετε ποιοι έχουν αυτήν την πρόσβαση στις _Ρυθμίσεις συστήματος_ > _Απόρρητο και ασφάλεια_ > _Διαχείριση εφαρμογών._

### `kTCCServiceAccessibility`

Η διεργασία θα μπορεί να **καταχραστεί τις δυνατότητες προσβασιμότητας του macOS**, πράγμα που σημαίνει ότι, για παράδειγμα, θα μπορεί να πατάει πλήκτρα. Έτσι, θα μπορούσε να ζητήσει άδεια για τον έλεγχο μιας εφαρμογής όπως το Finder και να εγκρίνει το παράθυρο διαλόγου με αυτήν την άδεια.

## <span class="translation-source-anchor" id="trustcachecdhash-related-entitlements"></span>Δικαιώματα entitlements σχετικά με Trustcache/CDhash

Υπάρχουν ορισμένα δικαιώματα entitlements που θα μπορούσαν να χρησιμοποιηθούν για την παράκαμψη των προστασιών Trustcache/CDhash, οι οποίες αποτρέπουν την εκτέλεση υποβαθμισμένων εκδόσεων των δυαδικών αρχείων της Apple.

## <span class="translation-source-anchor" id="medium"></span>Μεσαίος

### `com.apple.security.cs.allow-jit`

Αυτό το δικαίωμα entitlement επιτρέπει σε μια διεργασία να **δημιουργεί μνήμη εγγράψιμη και εκτελέσιμη** , περνώντας τη σημαία `MAP_JIT` στη συνάρτηση συστήματος `mmap()`. Δείτε [**αυτό για περισσότερες πληροφορίες**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit).<sup>[[10]](#references)</sup>

### `com.apple.security.cs.allow-unsigned-executable-memory`

Αυτό το δικαίωμα entitlement επιτρέπει την **παράκαμψη ή επιδιόρθωση κώδικα C**, τη χρήση του εδώ και καιρό καταργημένου **`NSCreateObjectFileImageFromMemory`** (το οποίο είναι εγγενώς ανασφαλές) ή τη χρήση του framework **DVDPlayback** . Δείτε [**αυτό για περισσότερες πληροφορίες**](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory).<sup>[[11]](#references)</sup>

> [!CAUTION]
> Η συμπερίληψη αυτού του δικαιώματος entitlement εκθέτει την εφαρμογή σας σε συνήθεις ευπάθειες που υπάρχουν σε γλώσσες προγραμματισμού με μη ασφαλή διαχείριση μνήμης. Εξετάστε προσεκτικά αν η εφαρμογή σας χρειάζεται αυτήν την εξαίρεση.

### `com.apple.security.cs.disable-executable-page-protection`

Αυτό το δικαίωμα απενεργοποιεί τις προστασίες υπογραφής κώδικα για εκτελέσιμη μνήμη, επιτρέποντας αλλαγές στα εκτελέσιμα αρχεία της εφαρμογής στον δίσκο **χωρίς τον συνήθη αναγκαστικό τερματισμό**. Περιλαμβάνει επίσης το `allow-unsigned-executable-memory`, αλλά **δεν απενεργοποιεί την επικύρωση βιβλιοθηκών**. Αντιμετωπίστε την τροποποίηση εκτελέσιμου κώδικα και τη φόρτωση ενός ξένου dylib ως ξεχωριστούς ελέγχους.<sup>[[12]](#references)</sup>

> [!CAUTION]
> Το δικαίωμα entitlement για την απενεργοποίηση της προστασίας εκτελέσιμης μνήμης είναι ένα ακραίο δικαίωμα που αφαιρεί μια θεμελιώδη προστασία ασφαλείας από την εφαρμογή σας, επιτρέποντας σε έναν εισβολέα να ξαναγράψει τον εκτελέσιμο κώδικα της εφαρμογής σας χωρίς να εντοπιστεί. Αν είναι δυνατόν, προτιμήστε δικαιώματα entitlement με πιο περιορισμένο πεδίο εφαρμογής.

### `com.apple.security.cs.allow-relative-library-loads`

ΠΡΟΣ ΥΛΟΠΟΙΗΣΗ

### `com.apple.private.nullfs_allow`

Αυτό το δικαίωμα entitlement επιτρέπει την προσάρτηση ενός συστήματος αρχείων nullfs (απαγορεύεται από προεπιλογή). Εργαλείο: [**mount_nullfs**](https://github.com/JamaicanMoose/mount_nullfs/tree/master).

### `kTCCServiceAll`

Σύμφωνα με αυτήν την ανάρτηση ιστολογίου, αυτή η άδεια TCC συνήθως εμφανίζεται με τη μορφή:

```
[Key] com.apple.private.tcc.allow-prompting
	[Value]
		[Array]
			[String] kTCCServiceAll
```

Επιτρέπει στη διεργασία να **ζητήσει όλες τις άδειες TCC**.

### **`kTCCServicePostEvent`**

Επιτρέπει **την εισαγωγή συνθετικών συμβάντων πληκτρολογίου και ποντικιού** σε όλο το σύστημα μέσω της `CGEventPost()`. Μια διεργασία με αυτήν την άδεια μπορεί να προσομοιώνει πατήματα πλήκτρων, κλικ του ποντικιού και συμβάντα κύλισης σε οποιαδήποτε εφαρμογή — παρέχοντας ουσιαστικά **απομακρυσμένο έλεγχο** της επιφάνειας εργασίας.

Αυτό είναι ιδιαίτερα επικίνδυνο σε συνδυασμό με τα `kTCCServiceAccessibility` ή `kTCCServiceListenEvent`, καθώς επιτρέπει τόσο την ανάγνωση ΟΣΟ ΚΑΙ την εισαγωγή δεδομένων εισόδου.

```objc
// Inject a keystroke (Enter key)
CGEventRef keyDown = CGEventCreateKeyboardEvent(NULL, kVK_Return, true);
CGEventPost(kCGSessionEventTap, keyDown);
```

### **`kTCCServiceListenEvent`**

Επιτρέπει **την υποκλοπή όλων των συμβάντων πληκτρολογίου και ποντικιού** σε όλο το σύστημα (παρακολούθηση εισόδου / καταγραφή πληκτρολόγησης). Μια διεργασία μπορεί να καταχωρίσει ένα `CGEventTap` για να καταγράφει κάθε πάτημα πλήκτρου σε οποιαδήποτε εφαρμογή, συμπεριλαμβανομένων κωδικών πρόσβασης, αριθμών πιστωτικών καρτών και ιδιωτικών μηνυμάτων.

Για λεπτομερείς τεχνικές εκμετάλλευσης, δείτε:

{{#ref}}
macos-input-monitoring-screen-capture-accessibility.md
{{#endref}}

### **`kTCCServiceScreenCapture`**

Επιτρέπει **την ανάγνωση της προσωρινής μνήμης της οθόνης** — τη λήψη στιγμιότυπων και την εγγραφή βίντεο της οθόνης οποιασδήποτε εφαρμογής, συμπεριλαμβανομένων ασφαλών πεδίων κειμένου. Σε συνδυασμό με OCR, μπορεί να εξαγάγει αυτόματα κωδικούς πρόσβασης και ευαίσθητα δεδομένα από την οθόνη.

> [!WARNING]
> Από το macOS Sonoma και μετά, η καταγραφή οθόνης εμφανίζει μια μόνιμη ένδειξη στη γραμμή μενού. Σε παλαιότερες εκδόσεις, η εγγραφή οθόνης μπορεί να γίνεται εντελώς αθόρυβα.

### **`kTCCServiceCamera`**

Επιτρέπει **τη λήψη φωτογραφιών και βίντεο** από την ενσωματωμένη κάμερα ή συνδεδεμένες κάμερες USB. Η εισαγωγή κώδικα σε ένα δυαδικό αρχείο με δικαίωμα πρόσβασης στην κάμερα επιτρέπει την αθόρυβη οπτική παρακολούθηση.

### **`kTCCServiceMicrophone`**

Επιτρέπει **την εγγραφή ήχου** από όλες τις συσκευές εισόδου. Οι δαίμονες παρασκηνίου με πρόσβαση στο μικρόφωνο επιτρέπουν τη συνεχή παρακολούθηση του περιβάλλοντος ήχου χωρίς ορατό παράθυρο εφαρμογής.

### **`kTCCServiceLocation`**

Επιτρέπει την αναζήτηση της **φυσικής τοποθεσίας** της συσκευής μέσω τριγωνισμού Wi-Fi ή φάρων Bluetooth. Η συνεχής παρακολούθηση αποκαλύπτει διευθύνσεις κατοικίας και εργασίας, μοτίβα μετακινήσεων και καθημερινές συνήθειες.

### **`kTCCServiceAddressBook`** / **`kTCCServiceCalendar`** / **`kTCCServicePhotos`**

Πρόσβαση στις **Επαφές** (ονόματα, email, τηλέφωνα — χρήσιμα για spear-phishing), στο **Ημερολόγιο** (προγράμματα συναντήσεων, λίστες συμμετεχόντων) και στις **Φωτογραφίες** (προσωπικές φωτογραφίες, στιγμιότυπα οθόνης που μπορεί να περιέχουν διαπιστευτήρια, μεταδεδομένα τοποθεσίας).

Για πλήρεις τεχνικές εκμετάλλευσης της κλοπής διαπιστευτηρίων μέσω δικαιωμάτων TCC, δείτε:

{{#ref}}
macos-tcc/macos-tcc-credential-and-data-theft.md
{{#endref}}

## <span class="translation-source-anchor" id="sandbox--code-signing-entitlements"></span>Δικαιώματα Sandbox και υπογραφής κώδικα

### `com.apple.security.temporary-exception.mach-lookup.global-name`

Οι **προσωρινές εξαιρέσεις Sandbox** αποδυναμώνουν το App Sandbox επιτρέποντας την επικοινωνία με υπηρεσίες Mach/XPC σε επίπεδο συστήματος, τις οποίες το sandbox κανονικά αποκλείει. Αυτός είναι ο **βασικός μηχανισμός διαφυγής από το sandbox** — μια παραβιασμένη εφαρμογή εντός sandbox μπορεί να χρησιμοποιήσει εξαιρέσεις mach-lookup για να αποκτήσει πρόσβαση σε προνομιούχους δαίμονες και να εκμεταλλευτεί τις διεπαφές XPC τους.

```bash
# Find apps with mach-lookup exceptions
find /Applications -name "*.app" -exec sh -c '
  binary="$1/Contents/MacOS/$(defaults read "$1/Contents/Info.plist" CFBundleExecutable 2>/dev/null)"
  [ -f "$binary" ] && codesign -d --entitlements - "$binary" 2>&1 | grep -q "mach-lookup" && echo "$(basename "$1")"
' _ {} \; 2>/dev/null
```

Για λεπτομερή αλυσίδα εκμετάλλευσης: εφαρμογή εντός sandbox → εξαίρεση mach-lookup → ευάλωτος δαίμονας → διαφυγή από το sandbox, δείτε:

{{#ref}}
macos-code-signing-weaknesses-and-sandbox-escapes.md
{{#endref}}

### `com.apple.developer.driverkit`

Αυτό το δικαίωμα, εγκεκριμένο από την Apple, επιτρέπει σε μια επέκταση να **εκτελείται ως πρόγραμμα οδήγησης στον χώρο χρήστη**· δεν παρέχει γενική πρόσβαση στον πυρήνα ή στο υλικό.<sup>[[17]](#references)</sup>

Εξετάστε ξεχωριστά τα δικαιώματα μεταφοράς USB και PCI, καθώς και τα λεξικά αντιστοίχισης συσκευών τους, προτού συμπεράνετε ότι υπάρχει πρόσβαση σε συγκεκριμένο υλικό.<sup>[[18]](#references)[[19]](#references)</sup>

Για την αξιολόγηση της επιφάνειας επίθεσης, διακρίνετε το **πρόγραμμα οδήγησης** από την **εφαρμογή-πελάτη**. Το `com.apple.developer.driverkit.userclient-access` παραθέτει τα προγράμματα οδήγησης στα οποία μπορεί να συνδεθεί ένας πελάτης. Ένα πρόγραμμα οδήγησης με το `com.apple.developer.driverkit.allow-any-userclient-access` επιτρέπει σε οποιαδήποτε εφαρμογή να συνδεθεί ως πελάτης χρήστη. Η δυνατότητα πρόσβασης από μόνη της δεν συνιστά εκμετάλλευση: εξετάστε τους εκτεθειμένους επιλογείς και την επικύρωση του πλήθους των βαθμωτών τιμών, των μεγεθών των δομών και των επανακλήσεων στην υλοποίηση του πελάτη χρήστη του προγράμματος οδήγησης. Το `IOConnectCallMethod` μπορεί να φτάσει σε ένα πρόγραμμα οδήγησης χώρου χρήστη του DriverKit, οπότε η παρουσία του δεν αποδεικνύει ότι μια κλήση στοχεύει κώδικα του πυρήνα.<sup>[[20]](#references)</sup>

```bash
# Find DriverKit binaries
find / -name "*.dext" -type d 2>/dev/null
systemextensionsctl list
```

Για λεπτομέρειες σχετικά με την εκμετάλλευση IOKit/DriverKit, δείτε:

{{#ref}}
../mac-os-architecture/macos-iokit.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [XNU — `bsd/sys/codesign.h` (λειτουργίες `CS_OPS_*` και `CLEAR_LV_ENTITLEMENT`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/codesign.h)
- [2] [XNU — `bsd/kern/kern_proc.c` (χειριστής `csops` / `CS_OPS_CLEAR_LV`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_proc.c)
- [3] [Apple Developer — Δικαίωμα εργαλείου εντοπισμού σφαλμάτων (`com.apple.security.cs.debugger`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_debugger)
- [4] [Apple Developer — Δικαίωμα απενεργοποίησης της επικύρωσης βιβλιοθηκών](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-library-validation)
- [5] [Apple Developer — Δικαίωμα αποδοχής μεταβλητών περιβάλλοντος DYLD](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-dyld-environment-variables)
- [6] [Objective-See — CVE-2020-9934: Παράκαμψη του TCC](https://objective-see.org/blog/blog_0x4C.html)
- [7] [Wojciech Reguła — Παίξτε μουσική και παρακάμψτε το TCC, γνωστό και ως CVE-2020-29621](https://wojciechregula.blog/post/play-the-music-and-bypass-tcc-aka-cve-2020-29621/)
- [8] [#OBTS v5.0: «Ό,τι συμβαίνει στο Mac σας, μένει στο iCloud της Apple;!» - Wojciech Regula (YouTube)](https://www.youtube.com/watch?v=_6e2LhmxVc0)
- [9] [Ο εφιάλτης της ενημέρωσης OTA της Apple: Παράκαμψη της επαλήθευσης υπογραφής και παραβίαση του πυρήνα](https://jhftss.github.io/The-Nightmare-of-Apple-OTA-Update/)
- [10] [Apple Developer — Δικαίωμα εκτέλεσης κώδικα μεταγλωττισμένου με JIT (`com.apple.security.cs.allow-jit`)](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-jit)
- [11] [Apple Developer — Δικαίωμα αποδοχής μη υπογεγραμμένης εκτελέσιμης μνήμης](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_allow-unsigned-executable-memory)
- [12] [Apple Developer — Δικαίωμα απενεργοποίησης της προστασίας εκτελέσιμης μνήμης](https://developer.apple.com/documentation/bundleresources/entitlements/com_apple_security_cs_disable-executable-page-protection)
- [13] [Apple Developer — Δικαιώματα](https://developer.apple.com/documentation/bundleresources/entitlements)
- [14] [Αρχείο Apple Developer — Οδηγός προγραμματισμού υπηρεσιών εξουσιοδότησης](https://developer.apple.com/library/archive/documentation/Security/Conceptual/authorization_concepts/01introduction/introduction.html)
- [15] [Apple Developer — TN3125: Εσωτερικά της υπογραφής κώδικα: Προφίλ παροχής](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles)
- [16] [AFINE — Να επιτρέπεται ή όχι το get-task-allow: Ανάλυση ασφάλειας του macOS](https://afine.com/to-allow-or-not-to-get-task-allow-that-is-the-question)
- [17] [Apple Developer — Δικαίωμα DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit)
- [18] [Apple Developer — Δικαίωμα μεταφοράς USB του DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.usb)
- [19] [Apple Developer — Δικαίωμα μεταφοράς PCI του DriverKit](https://developer.apple.com/documentation/bundleresources/entitlements/com.apple.developer.driverkit.transport.pci)
- [20] [Apple Developer — Επικοινωνία μεταξύ μιας επέκτασης DriverKit και μιας εφαρμογής-πελάτη](https://developer.apple.com/documentation/driverkit/communicating-between-a-driverkit-extension-and-a-client-app)
{{#include ../../../banners/hacktricks-training.md}}
