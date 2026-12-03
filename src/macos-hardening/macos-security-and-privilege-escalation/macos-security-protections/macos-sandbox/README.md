# <span class="translation-source-anchor" id="macos-sandbox"></span>Sandbox του macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το macOS Sandbox (αρχικά γνωστό ως Seatbelt) **περιορίζει τις εφαρμογές** που εκτελούνται μέσα στο sandbox στις **επιτρεπόμενες ενέργειες που ορίζονται στο προφίλ Sandbox** με το οποίο εκτελείται η εφαρμογή. Αυτό συμβάλλει στη διασφάλιση ότι **η εφαρμογή θα έχει πρόσβαση μόνο στους αναμενόμενους πόρους**.

Κάθε εφαρμογή με το **δικαίωμα** **`com.apple.security.app-sandbox`** εκτελείται μέσα στο sandbox. Τα **δυαδικά αρχεία της Apple** εκτελούνται συνήθως μέσα σε Sandbox, ενώ όλες οι εφαρμογές από το **App Store διαθέτουν αυτό το δικαίωμα**. Επομένως, αρκετές εφαρμογές θα εκτελούνται μέσα στο sandbox.<sup>[[4]](#references)</sup>

Για να ελέγχει τι μπορεί και τι δεν μπορεί να κάνει μια διεργασία, το **Sandbox διαθέτει hooks** για σχεδόν κάθε λειτουργία που μπορεί να επιχειρήσει μια διεργασία (συμπεριλαμβανομένων των περισσότερων κλήσεων συστήματος), χρησιμοποιώντας το **MACF**. Ωστόσο, **ανάλογα** με τα **δικαιώματα** της εφαρμογής, το Sandbox μπορεί να είναι πιο επιτρεπτικό απέναντι στη διεργασία.

Ορισμένα σημαντικά στοιχεία του Sandbox είναι:

- Η **επέκταση πυρήνα** `/System/Library/Extensions/Sandbox.kext`
- Το **ιδιωτικό framework** `/System/Library/PrivateFrameworks/AppSandbox.framework`
- Ένας **δαίμονας** που εκτελείται στο userland `/usr/libexec/sandboxd`
- Τα **containers** `~/Library/Containers`

### <span class="translation-source-anchor" id="containers"></span>Κοντέινερ

Κάθε εφαρμογή που βρίσκεται σε sandbox έχει το δικό της container στο `~/Library/Containers/{CFBundleIdentifier}` :

```bash
ls -l ~/Library/Containers
total 0
drwx------@ 4 username  staff  128 May 23 20:20 com.apple.AMPArtworkAgent
drwx------@ 4 username  staff  128 May 23 20:13 com.apple.AMPDeviceDiscoveryAgent
drwx------@ 4 username  staff  128 Mar 24 18:03 com.apple.AVConference.Diagnostic
drwx------@ 4 username  staff  128 Mar 25 14:14 com.apple.Accessibility-Settings.extension
drwx------@ 4 username  staff  128 Mar 25 14:10 com.apple.ActionKit.BundledIntentHandler
[...]
```

Μέσα σε κάθε φάκελο αναγνωριστικού bundle μπορείτε να βρείτε το **plist** και τον **κατάλογο δεδομένων** της εφαρμογής, με δομή που μιμείται τον φάκελο Home:

```bash
cd /Users/username/Library/Containers/com.apple.Safari
ls -la
total 104
drwx------@   4 username  staff    128 Mar 24 18:08 .
drwx------  348 username  staff  11136 May 23 20:57 ..
-rw-r--r--    1 username  staff  50214 Mar 24 18:08 .com.apple.containermanagerd.metadata.plist
drwx------   13 username  staff    416 Mar 24 18:05 Data

ls -l Data
total 0
drwxr-xr-x@  8 username  staff   256 Mar 24 18:08 CloudKit
lrwxr-xr-x   1 username  staff    19 Mar 24 18:02 Desktop -> ../../../../Desktop
drwx------   2 username  staff    64 Mar 24 18:02 Documents
lrwxr-xr-x   1 username  staff    21 Mar 24 18:02 Downloads -> ../../../../Downloads
drwx------  35 username  staff  1120 Mar 24 18:08 Library
lrwxr-xr-x   1 username  staff    18 Mar 24 18:02 Movies -> ../../../../Movies
lrwxr-xr-x   1 username  staff    17 Mar 24 18:02 Music -> ../../../../Music
lrwxr-xr-x   1 username  staff    20 Mar 24 18:02 Pictures -> ../../../../Pictures
drwx------   2 username  staff    64 Mar 24 18:02 SystemData
drwx------   2 username  staff    64 Mar 24 18:02 tmp
```

> [!CAUTION]
> Σημειώστε ότι, ακόμη κι αν υπάρχουν συμβολικοί σύνδεσμοι για να «διαφύγει» από το Sandbox και να αποκτήσει πρόσβαση σε άλλους φακέλους, η εφαρμογή εξακολουθεί να χρειάζεται **δικαιώματα** για να αποκτήσει πρόσβαση σε αυτούς. Αυτά τα δικαιώματα βρίσκονται στο **`.plist`** , στην ενότητα `RedirectablePaths`.

Το **`SandboxProfileData`** είναι τα δεδομένα CFData του μεταγλωττισμένου προφίλ sandbox, κωδικοποιημένα σε B64.

```bash
# Get container config
## You need FDA to access the file, not even just root can read it
plutil -convert xml1 .com.apple.containermanagerd.metadata.plist -o -

# Binary sandbox profile
<key>SandboxProfileData</key>
<data>
AAAhAboBAAAAAAgAAABZAO4B5AHjBMkEQAUPBSsGPwsgASABHgEgASABHwEf...

# In this file you can find the entitlements:
<key>Entitlements</key>
	<dict>
		<key>com.apple.MobileAsset.PhishingImageClassifier2</key>
		<true/>
		<key>com.apple.accounts.appleaccount.fullaccess</key>
		<true/>
		<key>com.apple.appattest.spi</key>
		<true/>
		<key>keychain-access-groups</key>
		<array>
			<string>6N38VWS5BX.ru.keepcoder.Telegram</string>
			<string>6N38VWS5BX.ru.keepcoder.TelegramShare</string>
		</array>
[...]

# Some parameters
<key>Parameters</key>
	<dict>
		<key>_HOME</key>
		<string>/Users/username</string>
		<key>_UID</key>
		<string>501</string>
		<key>_USER</key>
		<string>username</string>
[...]

# The paths it can access
<key>RedirectablePaths</key>
	<array>
		<string>/Users/username/Downloads</string>
		<string>/Users/username/Documents</string>
		<string>/Users/username/Library/Calendars</string>
		<string>/Users/username/Desktop</string>
<key>RedirectedPaths</key>
	<array/>
[...]
```

> [!WARNING]
> Οτιδήποτε δημιουργείται ή τροποποιείται από μια εφαρμογή που βρίσκεται σε sandbox αποκτά το **χαρακτηριστικό καραντίνας**. Αυτό μπορεί να αποτρέψει μια διαφυγή από το sandbox, ενεργοποιώντας το Gatekeeper αν η εφαρμογή επιχειρήσει να εκτελέσει κάτι με το **`open`**.

## <span class="translation-source-anchor" id="sandbox-profiles"></span>Προφίλ Sandbox

Τα προφίλ Sandbox είναι αρχεία διαμόρφωσης που υποδεικνύουν τι **επιτρέπεται/απαγορεύεται** σε αυτό το **Sandbox**. Χρησιμοποιούν τη **γλώσσα προφίλ Sandbox (SBPL)**, η οποία βασίζεται στη γλώσσα προγραμματισμού [**Scheme**](<https://en.wikipedia.org/wiki/Scheme_(programming_language)>).

Εδώ μπορείτε να δείτε ένα παράδειγμα:

```scheme
(version 1) ; First you get the version

(deny default) ; Then you should indicate the default action when no rule applies

(allow network*) ; You can use wildcards and allow everything

(allow file-read* ; You can specify where to apply the rule
    (subpath "/Users/username/")
    (literal "/tmp/afile")
    (regex #"^/private/etc/.*")
)

(allow mach-lookup
    (global-name "com.apple.analyticsd")
)
```

> [!TIP]
> Δείτε αυτή την [**έρευνα**](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/) **για περισσότερες ενέργειες που θα μπορούσαν να επιτραπούν ή να απαγορευτούν.**<sup>[[5]](#references)</sup>
>
> Σημειώστε ότι στη μεταγλωττισμένη έκδοση ενός προφίλ, τα ονόματα των λειτουργιών αντικαθίστανται από τις αντίστοιχες καταχωρίσεις τους σε έναν πίνακα που είναι γνωστός στη dylib και στο kext, καθιστώντας τη μεταγλωττισμένη έκδοση συντομότερη και δυσκολότερη στην ανάγνωση.

Σημαντικές **υπηρεσίες συστήματος** εκτελούνται επίσης μέσα στο δικό τους προσαρμοσμένο **sandbox** , όπως η υπηρεσία `mdnsresponder`. Μπορείτε να δείτε αυτά τα προσαρμοσμένα **προφίλ sandbox** στη διεύθυνση:

- **`/usr/share/sandbox`**
- **`/System/Library/Sandbox/Profiles`**
- Μπορείτε να ελέγξετε άλλα προφίλ sandbox στο [https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles](https://github.com/s7ephen/OSX-Sandbox--Seatbelt--Profiles).
- Στο iOS, τα προφίλ της πλατφόρμας βρίσκονται μέσα στο sandbox `.kext`, στο `_platform_profile_data`, μέσα στο δυαδικό αρχείο.

Οι εφαρμογές του **App Store** χρησιμοποιούν το **προφίλ** **`/System/Library/Sandbox/Profiles/application.sb`**. Μπορείτε να ελέγξετε σε αυτό το προφίλ πώς δικαιώματα, όπως το **`com.apple.security.network.server`** , επιτρέπουν σε μια διεργασία να χρησιμοποιεί το δίκτυο.

Έπειτα, ορισμένες **υπηρεσίες δαιμόνων της Apple** χρησιμοποιούν διαφορετικά προφίλ, τα οποία βρίσκονται στα `/System/Library/Sandbox/Profiles/*.sb` ή `/usr/share/sandbox/*.sb`. Αυτά τα sandbox εφαρμόζονται στην κύρια συνάρτηση που καλεί το API `sandbox_init_XXX`.<sup>[[3]](#references)</sup>

Το **SIP** είναι ένα προφίλ sandbox με την ονομασία platform_profile, στο `/System/Library/Sandbox/rootless.conf`.

### <span class="translation-source-anchor" id="sandbox-profile-examples"></span>Παραδείγματα προφίλ sandbox

Για να εκκινήσετε μια εφαρμογή με ένα **συγκεκριμένο προφίλ sandbox** , μπορείτε να χρησιμοποιήσετε:

```bash
sandbox-exec -f example.sb /Path/To/The/Application
sandbox-exec -n no-internet ping 8.8.8.8
```

{{#tabs}}
{{#tab name="touch"}}

```scheme:touch.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
```

```bash
# This will fail because default is denied, so it cannot execute touch
sandbox-exec -f touch.sb touch /tmp/hacktricks.txt
# Check logs
log show --style syslog --predicate 'eventMessage contains[c] "sandbox"' --last 30s
[...]
2023-05-26 13:42:44.136082+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) process-exec* /usr/bin/touch
2023-05-26 13:42:44.136100+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /usr/bin/touch
2023-05-26 13:42:44.136321+0200  localhost kernel[0]: (Sandbox) Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
2023-05-26 13:42:52.701382+0200  localhost kernel[0]: (Sandbox) 5 duplicate reports for Sandbox: sandbox-exec(41398) deny(1) file-read-metadata /var
[...]
```

```scheme:touch2.sb
(version 1)
(deny default)
(allow file* (literal "/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
; This will also fail because:
; 2023-05-26 13:44:59.840002+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/bin/touch
; 2023-05-26 13:44:59.840016+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin/touch
; 2023-05-26 13:44:59.840028+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /usr/bin
; 2023-05-26 13:44:59.840034+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-metadata /usr/lib/dyld
; 2023-05-26 13:44:59.840050+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) sysctl-read kern.bootargs
; 2023-05-26 13:44:59.840061+0200  localhost kernel[0]: (Sandbox) Sandbox: touch(41575) deny(1) file-read-data /
```

```scheme:touch3.sb
(version 1)
(deny default)
(allow file* (literal "/private/tmp/hacktricks.txt"))
(allow process* (literal "/usr/bin/touch"))
(allow file-read-data (literal "/"))
; This one will work
```

{{#endtab}}
{{#endtabs}}

> [!TIP]
> Σημειώστε ότι το **λογισμικό** **που έχει δημιουργήσει η Apple** και εκτελείται στα **Windows** **δεν διαθέτει πρόσθετες προφυλάξεις ασφαλείας**, όπως η απομόνωση εφαρμογών σε sandbox.

Παραδείγματα παρακάμψεων:

- [https://lapcatsoftware.com/articles/sandbox-escape.html](https://lapcatsoftware.com/articles/sandbox-escape.html)<sup>[[6]](#references)</sup>
- [https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c) (έχουν τη δυνατότητα να γράφουν αρχεία εκτός του sandbox, των οποίων τα ονόματα αρχίζουν με `~$`).<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="sandbox-tracing"></span>Ανίχνευση sandbox

#### <span class="translation-source-anchor" id="via-profile"></span>Μέσω προφίλ

Μπορείτε να ανιχνεύσετε όλους τους ελέγχους που εκτελεί το sandbox κάθε φορά που ελέγχεται μια ενέργεια. Για να το κάνετε αυτό, δημιουργήστε το ακόλουθο προφίλ:

```scheme:trace.sb
(version 1)
(trace /tmp/trace.out)
```

Στη συνέχεια, απλώς εκτελέστε κάτι χρησιμοποιώντας αυτό το προφίλ:

```bash
sandbox-exec -f /tmp/trace.sb /bin/ls
```

Στο `/tmp/trace.out` θα μπορείτε να δείτε κάθε έλεγχο sandbox που εκτελέστηκε κάθε φορά που κλήθηκε (οπότε θα υπάρχουν πολλές διπλότυπες καταχωρίσεις).

Μπορείτε επίσης να ανιχνεύσετε το sandbox χρησιμοποιώντας την παράμετρο **`-t`** : `sandbox-exec -t /path/trace.out -p "(version 1)" /bin/ls`

#### <span class="translation-source-anchor" id="via-api"></span>Μέσω API

Η συνάρτηση `sandbox_set_trace_path`, που εξάγεται από το `libsystem_sandbox.dylib`, επιτρέπει να ορίσετε ένα όνομα αρχείου για το ίχνος, στο οποίο θα καταγράφονται οι έλεγχοι του sandbox.\
Μπορείτε επίσης να κάνετε κάτι παρόμοιο καλώντας το `sandbox_vtrace_enable()` και έπειτα να λάβετε τα μηνύματα σφάλματος από την ενδιάμεση μνήμη καλώντας το `sandbox_vtrace_report()`.

### <span class="translation-source-anchor" id="sandbox-inspection"></span>Επιθεώρηση sandbox

Το `libsandbox.dylib` εξάγει μια συνάρτηση με την ονομασία sandbox_inspect_pid, η οποία επιστρέφει μια λίστα με την κατάσταση sandbox μιας διεργασίας (συμπεριλαμβανομένων των επεκτάσεων). Ωστόσο, μόνο δυαδικά αρχεία της πλατφόρμας μπορούν να χρησιμοποιήσουν αυτήν τη συνάρτηση.

### <span class="translation-source-anchor" id="macos--ios-sandbox-profiles"></span>Προφίλ sandbox σε macOS και iOS

Το macOS αποθηκεύει τα προφίλ sandbox του συστήματος σε δύο τοποθεσίες: **/usr/share/sandbox/** και **/System/Library/Sandbox/Profiles**.

Και αν μια εφαρμογή τρίτου κατασκευαστή έχει το δικαίωμα _**com.apple.security.app-sandbox**_ , το σύστημα εφαρμόζει σε αυτήν τη διεργασία το προφίλ **/System/Library/Sandbox/Profiles/application.sb** .

Στο iOS, το προεπιλεγμένο προφίλ ονομάζεται **container** και δεν έχουμε την αναπαράστασή του σε μορφή κειμένου SBPL. Στη μνήμη, αυτό το sandbox αναπαρίσταται ως δυαδικό δέντρο Allow/Deny για κάθε δικαίωμα του sandbox.

### <span class="translation-source-anchor" id="custom-sbpl-in-app-store-apps"></span>Προσαρμοσμένο SBPL σε εφαρμογές του App Store

Οι εταιρείες ενδέχεται να μπορούν να κάνουν τις εφαρμογές τους να εκτελούνται **με προσαρμοσμένα προφίλ Sandbox** (αντί για το προεπιλεγμένο). Πρέπει να χρησιμοποιήσουν το entitlement **`com.apple.security.temporary-exception.sbpl`** , το οποίο πρέπει να εγκριθεί από την Apple.

Μπορείτε να ελέγξετε τον ορισμό αυτού του entitlement στο **`/System/Library/Sandbox/Profiles/application.sb:`**

```scheme
(sandbox-array-entitlement
  "com.apple.security.temporary-exception.sbpl"
  (lambda (string)
    (let* ((port (open-input-string string)) (sbpl (read port)))
      (with-transparent-redirection (eval sbpl)))))
```

Αυτό θα **αξιολογήσει τη συμβολοσειρά που ακολουθεί αυτό το entitlement** ως προφίλ Sandbox.

### <span class="translation-source-anchor" id="compiling--decompiling-a-sandbox-profile"></span>Μεταγλώττιση και απομεταγλώττιση προφίλ Sandbox

Το εργαλείο **`sandbox-exec`** χρησιμοποιεί τις συναρτήσεις `sandbox_compile_*` από τη βιβλιοθήκη `libsandbox.dylib`. Οι κύριες συναρτήσεις που εξάγονται είναι οι εξής: `sandbox_compile_file` (δέχεται διαδρομή αρχείου, παράμετρος `-f`), `sandbox_compile_string` (δέχεται συμβολοσειρά, παράμετρος `-p`), `sandbox_compile_name` (δέχεται όνομα container, παράμετρος `-n`), `sandbox_compile_entitlements` (δέχεται plist entitlements).

Αυτή η αντίστροφη και [**ανοιχτού κώδικα έκδοση του εργαλείου sandbox-exec**](https://newosxbook.com/src.jl?tree=listings&file=/sandbox_exec.c) επιτρέπει στο **`sandbox-exec`** να γράψει το μεταγλωττισμένο προφίλ sandbox σε ένα αρχείο.

Επιπλέον, για να περιορίσει μια διεργασία μέσα σε ένα container, μπορεί να καλέσει το `sandbox_spawnattrs_set[container/profilename]` και να περάσει ένα container ή ένα ήδη υπάρχον προφίλ.

## <span class="translation-source-anchor" id="debug--bypass-sandbox"></span>Αποσφαλμάτωση και παράκαμψη του Sandbox

Στο macOS, σε αντίθεση με το iOS όπου οι διεργασίες απομονώνονται από τον πυρήνα εξαρχής, **οι διεργασίες πρέπει να επιλέξουν οι ίδιες να χρησιμοποιήσουν το sandbox**. Αυτό σημαίνει ότι στο macOS μια διεργασία δεν περιορίζεται από το sandbox μέχρι να αποφασίσει ενεργά να εισέλθει σε αυτό, αν και οι εφαρμογές του App Store βρίσκονται πάντα σε sandbox.

Οι διεργασίες τίθενται αυτόματα σε sandbox από τον χώρο χρήστη κατά την εκκίνησή τους, εφόσον διαθέτουν το entitlement: `com.apple.security.app-sandbox`. Για λεπτομερή εξήγηση αυτής της διαδικασίας, δείτε:


{{#ref}}
macos-sandbox-debug-and-bypass/
{{#endref}}

## <span class="translation-source-anchor" id="sandbox-extensions"></span>**Επεκτάσεις Sandbox**

Οι επεκτάσεις επιτρέπουν την παροχή πρόσθετων προνομίων σε ένα αντικείμενο και χορηγούνται με την κλήση μίας από τις συναρτήσεις:

- `sandbox_issue_extension`
- `sandbox_extension_issue_file[_with_new_type]`
- `sandbox_extension_issue_mach`
- `sandbox_extension_issue_iokit_user_client_class`
- `sandbox_extension_issue_iokit_registry_rentry_class`
- `sandbox_extension_issue_generic`
- `sandbox_extension_issue_posix_ipc`

Οι επεκτάσεις αποθηκεύονται στη δεύτερη θέση ετικέτας MACF, στην οποία είναι δυνατή η πρόσβαση μέσω των διαπιστευτηρίων της διεργασίας. Το ακόλουθο **`sbtool`** μπορεί να έχει πρόσβαση σε αυτές τις πληροφορίες.

Σημειώστε ότι οι επεκτάσεις συνήθως χορηγούνται από διεργασίες με σχετική άδεια. Για παράδειγμα, το `tccd` χορηγεί το διακριτικό επέκτασης `com.apple.tcc.kTCCServicePhotos` όταν μια διεργασία επιχειρεί να αποκτήσει πρόσβαση στις φωτογραφίες και η πρόσβαση εγκρίνεται σε ένα μήνυμα XPC. Στη συνέχεια, η διεργασία πρέπει να καταναλώσει το διακριτικό επέκτασης, ώστε αυτό να προστεθεί σε αυτήν.\
Σημειώστε ότι τα διακριτικά επέκτασης είναι μεγάλες δεκαεξαδικές τιμές που κωδικοποιούν τα δικαιώματα που έχουν χορηγηθεί. Ωστόσο, δεν έχουν ενσωματωμένο τον PID στον οποίο επιτρέπεται η χρήση τους, πράγμα που σημαίνει ότι οποιαδήποτε διεργασία έχει πρόσβαση στο διακριτικό μπορεί να το **καταναλώσει σε πολλές διεργασίες**.

Σημειώστε επίσης ότι οι επεκτάσεις σχετίζονται στενά με τα entitlements, επομένως ορισμένα entitlements ενδέχεται να χορηγούν αυτόματα συγκεκριμένες επεκτάσεις.

### <span class="translation-source-anchor" id="check-pid-privileges"></span>**Έλεγχος προνομίων PID**

[**Σύμφωνα με αυτό**](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s), οι συναρτήσεις **`sandbox_check`** (πρόκειται για `__mac_syscall`) μπορούν να ελέγξουν **αν μια λειτουργία επιτρέπεται ή όχι** από το sandbox σε ένα συγκεκριμένο PID, διακριτικό ελέγχου ή μοναδικό αναγνωριστικό.<sup>[[8]](#references)</sup>

Το [**εργαλείο sbtool**](http://newosxbook.com/src.jl?tree=listings&file=sbtool.c) (μπορείτε να το βρείτε [μεταγλωττισμένο εδώ](https://newosxbook.com/articles/hitsb.html)) μπορεί να ελέγξει αν μια PID μπορεί να εκτελέσει συγκεκριμένες ενέργειες:

```bash
sbtool <pid> mach #Check mac-ports (got from launchd with an api)
sbtool <pid> file /tmp #Check file access
sbtool <pid> inspect #Gives you an explanation of the sandbox profile and extensions
sbtool <pid> all
```

### <span class="translation-source-anchor" id="unsuspend"></span>\[αναστολή]αναίρεση αναστολής

Είναι επίσης δυνατό να αναστείλετε και να επαναφέρετε το sandbox χρησιμοποιώντας τις συναρτήσεις `sandbox_suspend` και `sandbox_unsuspend` από τη `libsystem_sandbox.dylib`.

Σημειώστε ότι, για να καλέσετε τη συνάρτηση αναστολής, ελέγχονται ορισμένα δικαιώματα, ώστε να εξουσιοδοτηθεί ο καλών να την καλέσει, όπως:

- com.apple.private.security.sandbox-manager
- com.apple.security.print
- com.apple.security.temporary-exception.audio-unit-host

## mac_syscall

Αυτή η κλήση συστήματος (#381) αναμένει ως πρώτο όρισμα μια συμβολοσειρά που υποδεικνύει τη μονάδα προς εκτέλεση και, στη συνέχεια, ως δεύτερο όρισμα έναν κωδικό που υποδεικνύει τη συνάρτηση προς εκτέλεση. Το τρίτο όρισμα εξαρτάται από τη συνάρτηση που εκτελείται.<sup>[[2]](#references)</sup>

Η κλήση της συνάρτησης `___sandbox_ms` περιτυλίγει την `mac_syscall`, ορίζοντας στο πρώτο όρισμα την τιμή `"Sandbox"`, όπως ακριβώς η `___sandbox_msp` περιτυλίγει την `mac_set_proc` (#387). Στη συνέχεια, ορισμένοι από τους υποστηριζόμενους κωδικούς της `___sandbox_ms` παρατίθενται στον ακόλουθο πίνακα:

- **set_profile (#0)**: Εφαρμογή ενός μεταγλωττισμένου ή επώνυμου προφίλ σε μια διεργασία.
- **platform_policy (#1)**: Επιβολή ελέγχων πολιτικής για συγκεκριμένη πλατφόρμα (διαφέρουν μεταξύ macOS και iOS).
- **check_sandbox (#2)**: Εκτέλεση μη αυτόματου ελέγχου μιας συγκεκριμένης λειτουργίας sandbox.
- **note (#3)**: Προσθήκη σχολιασμού σε ένα Sandbox.
- **container (#4)**: Επισύναψη σχολιασμού σε ένα sandbox, συνήθως για εντοπισμό σφαλμάτων ή αναγνώριση.
- **extension_issue (#5)**: Δημιουργία νέας επέκτασης για μια διεργασία.
- **extension_consume (#6)**: Κατανάλωση μιας δεδομένης επέκτασης.
- **extension_release (#7)**: Απελευθέρωση της μνήμης που συνδέεται με μια επέκταση που έχει καταναλωθεί.
- **extension_update_file (#8)**: Τροποποίηση παραμέτρων μιας υπάρχουσας επέκτασης αρχείου μέσα στο sandbox.
- **extension_twiddle (#9)**: Προσαρμογή ή τροποποίηση μιας υπάρχουσας επέκτασης αρχείου (π.χ. TextEdit, rtf, rtfd).
- **suspend (#10)**: Προσωρινή αναστολή όλων των ελέγχων sandbox (απαιτούνται τα κατάλληλα δικαιώματα).
- **unsuspend (#11)**: Συνέχιση όλων των ελέγχων sandbox που είχαν προηγουμένως ανασταλεί.
- **passthrough_access (#12)**: Επιτρέπει άμεση πρόσβαση passthrough σε έναν πόρο, παρακάμπτοντας τους ελέγχους sandbox.
- **set_container_path (#13)**: (μόνο iOS) Ορισμός διαδρομής container για μια ομάδα εφαρμογών ή ένα αναγνωριστικό υπογραφής.
- **container_map (#14)**: (μόνο iOS) Ανάκτηση διαδρομής container από το `containermanagerd`.
- **sandbox_user_state_item_buffer_send (#15)**: (iOS 10+) Ορισμός μεταδεδομένων λειτουργίας χρήστη στο sandbox.
- **inspect (#16)**: Παροχή πληροφοριών αποσφαλμάτωσης σχετικά με μια διεργασία σε sandbox.
- **dump (#18)**: (macOS 11) Απόρριψη του τρέχοντος προφίλ ενός sandbox για ανάλυση.
- **vtrace (#19)**: Καταγραφή των λειτουργιών του sandbox για παρακολούθηση ή αποσφαλμάτωση.
- **builtin_profile_deactivate (#20)**: (macOS < 11) Απενεργοποίηση καθορισμένων προφίλ (π.χ. `pe_i_can_has_debugger`).
- **check_bulk (#21)**: Εκτέλεση πολλαπλών λειτουργιών `sandbox_check` σε μία κλήση.
- **reference_retain_by_audit_token (#28)**: Δημιουργία αναφοράς για ένα audit token, για χρήση σε ελέγχους sandbox.
- **reference_release (#29)**: Αποδέσμευση μιας αναφοράς audit token που είχε διατηρηθεί προηγουμένως.
- **rootless_allows_task_for_pid (#30)**: Έλεγχος αν επιτρέπεται το `task_for_pid` (παρόμοια με τους ελέγχους `csr`).
- **rootless_whitelist_push (#31)**: (macOS) Εφαρμογή ενός αρχείου manifest του System Integrity Protection (SIP).
- **rootless_whitelist_check (preflight) (#32)**: Έλεγχος του αρχείου manifest SIP πριν από την εκτέλεση.
- **rootless_protected_volume (#33)**: (macOS) Εφαρμογή των προστασιών SIP σε έναν δίσκο ή διαμέρισμα.
- **rootless_mkdir_protected (#34)**: Εφαρμογή προστασίας SIP/DataVault στη διαδικασία δημιουργίας καταλόγου.

## Sandbox.kext

Σημειώστε ότι στο iOS η επέκταση πυρήνα περιέχει **όλα τα προφίλ hardcoded** μέσα στο τμήμα `__TEXT.__const`, ώστε να μην είναι δυνατή η τροποποίησή τους. Ακολουθούν ορισμένες ενδιαφέρουσες συναρτήσεις της επέκτασης πυρήνα:

- **`hook_policy_init`**: Κάνει hook στη `mpo_policy_init` και καλείται μετά τη `mac_policy_register`. Εκτελεί τις περισσότερες αρχικοποιήσεις του Sandbox. Αρχικοποιεί επίσης το SIP.
- **`hook_policy_initbsd`**: Ρυθμίζει τη διεπαφή sysctl, καταχωρίζοντας τα `security.mac.sandbox.sentinel`, `security.mac.sandbox.audio_active` και `security.mac.sandbox.debug_mode` (αν έγινε εκκίνηση με το `PE_i_can_has_debugger`).
- **`hook_policy_syscall`**: Καλείται από τη `mac_syscall` με πρώτο όρισμα το "Sandbox" και δεύτερο έναν κωδικό που υποδεικνύει τη λειτουργία. Χρησιμοποιείται μια εντολή switch για να βρεθεί ο κώδικας που θα εκτελεστεί, ανάλογα με τον ζητούμενο κωδικό.

### <span class="translation-source-anchor" id="macf-hooks"></span>Άγκιστρα MACF

Το **`Sandbox.kext`** χρησιμοποιεί περισσότερα από εκατό άγκιστρα μέσω του MACF. Τα περισσότερα άγκιστρα απλώς ελέγχουν ορισμένες απλές περιπτώσεις που επιτρέπουν την εκτέλεση της ενέργειας· αν όχι, καλούν τη **`cred_sb_evalutate`** με τα **διαπιστευτήρια** από το MACF, έναν αριθμό που αντιστοιχεί στην **ενέργεια** προς εκτέλεση και ένα **buffer** για την έξοδο.<sup>[[1]](#references)</sup>

Ένα καλό παράδειγμα είναι η συνάρτηση **`_mpo_file_check_mmap`** , η οποία κάνει hook στη **`mmap`** και αρχίζει ελέγχοντας αν η νέα μνήμη θα είναι εγγράψιμη (και, αν δεν είναι, επιτρέπει την εκτέλεση), έπειτα ελέγχει αν χρησιμοποιείται για την κοινόχρηστη cache dyld και, αν ναι, επιτρέπει την εκτέλεση· τέλος, καλεί τη **`sb_evaluate_internal`** (ή κάποιο από τα περιτυλίγματά της) για να πραγματοποιήσει περαιτέρω ελέγχους αδειοδότησης.

Επιπλέον, από τα εκατοντάδες άγκιστρα που χρησιμοποιεί το Sandbox, υπάρχουν 3 ιδιαίτερα ενδιαφέροντα:

- `mpo_proc_check_for`: Εφαρμόζει το προφίλ, αν χρειάζεται και αν δεν είχε εφαρμοστεί προηγουμένως.
- `mpo_vnode_check_exec`: Καλείται όταν μια διεργασία φορτώνει το αντίστοιχο δυαδικό αρχείο· στη συνέχεια γίνεται έλεγχος προφίλ, καθώς και έλεγχος που απαγορεύει τις εκτελέσεις SUID/SGID.
- `mpo_cred_label_update_execve`: Καλείται όταν εκχωρείται η ετικέτα. Είναι η μεγαλύτερη συνάρτηση, καθώς καλείται όταν το δυαδικό αρχείο έχει φορτωθεί πλήρως αλλά δεν έχει ακόμη εκτελεστεί. Εκτελεί ενέργειες όπως τη δημιουργία του αντικειμένου sandbox, την προσάρτηση της δομής sandbox στα διαπιστευτήρια kauth, την κατάργηση της πρόσβασης σε θύρες mach...

Σημειώστε ότι το **`_cred_sb_evalutate`** είναι ένα περιτύλιγμα γύρω από το **`sb_evaluate_internal`** και αυτή η συνάρτηση λαμβάνει τα διαπιστευτήρια που της περνούν και στη συνέχεια εκτελεί την αξιολόγηση χρησιμοποιώντας τη συνάρτηση **`eval`** , η οποία συνήθως αξιολογεί το **προφίλ πλατφόρμας** , το οποίο εφαρμόζεται από προεπιλογή σε όλες τις διεργασίες, και στη συνέχεια το **ειδικό προφίλ διεργασίας**. Σημειώστε ότι το προφίλ πλατφόρμας είναι ένα από τα κύρια στοιχεία του **SIP** στο macOS.

## Sandboxd

Το Sandbox διαθέτει επίσης έναν δαίμονα χρήστη που εκτελείται και εκθέτει την υπηρεσία XPC Mach `com.apple.sandboxd`, ενώ δεσμεύει την ειδική θύρα 14 (`HOST_SEATBELT_PORT`), την οποία χρησιμοποιεί η επέκταση πυρήνα για να επικοινωνεί μαζί του. Εκθέτει ορισμένες συναρτήσεις μέσω MIG.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [XNU — `security/mac_policy.h` (άγκιστρα MACF που καταχωρίζει το kext του Sandbox)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`__mac_syscall`, το σημείο εισόδου πίσω από το `__sandbox_ms`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [σελίδα man του `sandbox_init(3)`](https://keith.github.io/xcode-man-pages/sandbox_init.3.html)
- [4] [Apple Developer — Απομόνωση εφαρμογών](https://developer.apple.com/documentation/security/app-sandbox)
- [5] [Οδηγός Apple Sandbox v1.0](https://reverse.put.as/2011/09/14/apple-sandbox-guide-v1-0/)
- [6] [Διαφυγή από το sandbox του Mac](https://lapcatsoftware.com/articles/sandbox-escape.html)
- [7] [Διαφυγή από το sandbox του Office365 για MacOS](https://desi-jarvis.medium.com/office365-macos-sandbox-escape-fcce4fa4123c)
- [8] [HITBGSEC 2016 SG - Το Apple Sandbox: βαθύτερα στον βάλτο - Jonathan Levin](https://www.youtube.com/watch?v=mG715HcDgO8&t=3011s)

{{#include ../../../../banners/hacktricks-training.md}}
