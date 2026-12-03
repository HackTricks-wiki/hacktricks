# <span class="translation-source-anchor" id="macos-nvram"></span>NVRAM του macOS

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Η **NVRAM** (Μη πτητική μνήμη τυχαίας προσπέλασης) αποθηκεύει το υλικολογισμικό και την κατάσταση της πρώιμης εκκίνησης εκτός του κανονικού συστήματος αρχείων του macOS. Οι επιπτώσεις της στην ασφάλεια εξαρτώνται τόσο από τη μεταβλητή όσο και από την αρχιτεκτονική εκκίνησης:

| Μεταβλητή | Σκοπός / σημασία για την ασφάλεια |
|---|---|
| `boot-args` | Ορίσματα που παρέχονται στον πυρήνα. Τα ορίσματα αποσφαλμάτωσης ή όσα μειώνουν την ασφάλεια φιλτράρονται, εκτός αν τα επιτρέπει η πολιτική εκκίνησης. |
| `csr-active-config` | Μάσκα bit SIP σε Mac με Intel. Στο Apple silicon, η αντίστοιχη πολιτική περιλαμβάνεται στο `LocalPolicy` ανά τόμο και δεν θεωρείται αξιόπιστη απευθείας από αυτήν τη μεταβλητή. |
| `efi-boot-device` / `efi-boot-device-data` | Προορισμός εκκίνησης EFI για Intel. |
| `boot-volume` | Κατάσταση επιλογής τόμου εκκίνησης για Apple silicon. |
| `SystemAudioVolume`, `prev-lang:kbd` | Παραδείγματα συνήθων μόνιμων ρυθμίσεων. |

Η σημαντική διάκριση είναι ανάμεσα στα **δεδομένα που είναι αποθηκευμένα στην NVRAM** και σε μια **πολιτική ασφάλειας που γίνεται αποδεκτή από την αλυσίδα εκκίνησης**. Στο Apple silicon, το Secure Enclave υπογράφει ένα `LocalPolicy` για κάθε ομάδα τόμων εκκίνησης· ένα nonce που διατηρείται στο Secure Storage Component παρέχει προστασία από επιθέσεις επανάληψης. Κατά συνέπεια, η αλλαγή μιας ιδιότητας NVRAM με παρόμοιο όνομα δεν τροποποιεί από μόνη της την αποδεκτή πολιτική εκκίνησης.<sup>[[1]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="nvram-access-from-user-space"></span>Πρόσβαση στην NVRAM από τον χώρο χρήστη

### <span class="translation-source-anchor" id="reading-and-baseline-collection"></span>Ανάγνωση και συλλογή δεδομένων βάσης

```bash
# List variables (values are separated from names by a tab)
nvram -p

# Read individual variables. Absence is normal on many configurations.
nvram boot-args
nvram csr-active-config

# Export typed values as an XML plist; useful for diffing two acquisitions
nvram -xp > "nvram-$(date +%Y%m%d-%H%M%S).plist"

# The same properties as exposed through the IODeviceTree plane
ioreg -lw0 -p IODeviceTree -n options

# Effective SIP status
csrutil status
```

Μην χαρακτηρίζετε κάθε άγνωστο κλειδί ως κακόβουλο. Το υλικό, το recoveryOS, οι ενημερώσεις, η Εύρεση και οι αποτυχίες εκκίνησης δημιουργούν μεταβλητές που εξαρτώνται από το μοντέλο και την έκδοση. Συγκρίνετε μια καταγραφή με μια παλαιότερη γραμμή βάσης από το **ίδιο Mac** και αντιμετωπίζετε τα απροσδόκητα δυαδικά δεδομένα, την αλλαγμένη επιλογή εκκίνησης ή τα ορίσματα που μειώνουν την ασφάλεια ως ενδείξεις προς διερεύνηση και όχι ως απόδειξη παραβίασης.

### <span class="translation-source-anchor" id="writing-nvram"></span>Εγγραφή στην NVRAM

Ο root μπορεί να δημιουργεί ή να αλλάζει πολλές συνήθεις μεταβλητές, αλλά οι προστατευμένες μεταβλητές εξαρτώνται επιπλέον από τον χώρο ονομάτων της μεταβλητής, το SIP, τους κανόνες του πυρήνα για κάθε μεταβλητή και τους περιορισμένους δικαιωματικούς τίτλους της Apple. Επομένως, το ότι η `sudo` ολοκληρώνεται με επιτυχία για ένα ακίνδυνο προσαρμοσμένο κλειδί **δεν** αποδεικνύει ότι η διεργασία μπορεί να τροποποιήσει το `boot-args`, το SIP ή μεταβλητές της περιοχής συστήματος.

```bash
# Harmless test variable (perform only on a disposable test host)
sudo nvram HTTest='persistence-value'
nvram HTTest
sudo nvram -d HTTest

# Delete one variable
sudo nvram -d variable-name
```

> [!CAUTION]
> Αποφύγετε την `nvram -c` κατά τη διάρκεια των δοκιμών: ζητά τη διαγραφή όλων των μεταβλητών που μπορούν να διαγραφούν και μπορεί να αλλάξει τη συμπεριφορά εκκίνησης/ανάκτησης. Ορισμένες μεταβλητές είναι διαθέσιμες μόνο στον πυρήνα, προστατεύονται από δικαιωματικούς τίτλους, αποκρύπτονται κατά την ανάγνωση ή μπορούν να διαγραφούν μόνο κατά την επαναφορά της NVRAM.

## <span class="translation-source-anchor" id="nvram-entitlements-and-cs_nvram_unrestricted"></span>Δικαιωματικοί τίτλοι NVRAM και `CS_NVRAM_UNRESTRICTED`

Κατά την εκτέλεση, το XNU αντιστοιχίζει το `com.apple.rootless.restricted-nvram-variables.heritable` στη σημαία διεργασίας **`CS_NVRAM_UNRESTRICTED`** (`0x00008000`). Αυτό δεν ισοδυναμεί με τον συνήθη έλεγχο του ενεργού UID 0. Υπάρχουν επίσης πιο περιορισμένοι ιδιωτικοί δικαιωματικοί τίτλοι για συγκεκριμένες μεταβλητές ή λειτουργίες.

Ελέγξτε τους δικαιωματικούς τίτλους αντί να βασίζεστε στη γενική γραμμή σημαιών που εμφανίζει το `codesign`:

```bash
# Static entitlements embedded in a Mach-O signature
codesign -d --entitlements :- /path/to/binary 2>&1

# Quickly highlight NVRAM-related entitlements
codesign -d --entitlements :- /path/to/binary 2>&1 |
  grep -Ei 'nvram|restricted-nvram'

# The nvram CLI itself normally asks the IOKit service to enforce the caller's
# privilege; possession of /usr/sbin/nvram is not an entitlement bypass.
codesign -d --entitlements :- /usr/sbin/nvram 2>&1
```

Κατά τον έλεγχο ενός προνομιακού βοηθητικού προγράμματος, ιχνηλατήστε την **πραγματική ταυτότητα του πελάτη και τη διαδρομή του αιτήματος**. Ένα σφάλμα σύγχυσης εξουσιοδοτήσεων σε μια υπηρεσία με δικαιώματα μπορεί να είναι πιο χρήσιμο από την απευθείας κλήση του `nvram`, αλλά η προσβάσιμη μεταβλητή/λειτουργία μπορεί και πάλι να περιορίζεται από το XNU.

## <span class="translation-source-anchor" id="intel-sip-state-vs-apple-silicon-localpolicy"></span>Κατάσταση SIP σε Intel έναντι `LocalPolicy` σε Apple Silicon

### Intel: `csr-active-config`

Στους υπολογιστές Intel, το `csr-active-config` κωδικοποιεί τις εξαιρέσεις `CSR_ALLOW_*`. Οι θέσεις bit που συνήθως έχουν σημασία είναι οι εξής:

```text
0x001  untrusted kexts                 0x002  unrestricted filesystem
0x004  task_for_pid                    0x008  kernel debugger
0x010  Apple-internal behavior         0x020  unrestricted DTrace
0x040  unrestricted NVRAM              0x080  device configuration
0x100  any recovery OS                 0x200  unapproved kexts
0x400  executable-policy override      0x800  unauthenticated root (SSV)
```

Διαβάστε την ενεργή ρύθμιση με το `csrutil status`· η ακατέργαστη έξοδος του `nvram` μπορεί να χρησιμοποιεί little-endian byte με κωδικοποίηση ποσοστού. Ανατρέξτε στο [SIP του macOS](../macos-security-protections/macos-sip.md) για τις επιπτώσεις στην προστασία και την παράκαμψη.

```bash
nvram csr-active-config 2>/dev/null
csrutil status
```

### <span class="translation-source-anchor" id="apple-silicon-inspect-the-accepted-boot-policy"></span>Apple Silicon: ελέγξτε την αποδεκτή πολιτική εκκίνησης

Στο Apple silicon, το `sip0` στο `LocalPolicy`, που υπογράφεται από το Secure Enclave, περιέχει τα bit πολιτικής SIP που παλαιότερα αποθηκεύονταν στο NVRAM. Τα άλλα σχετικά πεδία πολιτικής είναι τα `sip1` (επιτρέπει αποτυχία επαλήθευσης του κατακερματισμού ρίζας SSV), `sip2` (να μη κλειδώνεται η μνήμη του πυρήνα με CTRR) και `sip3` (απενεργοποιεί τη λίστα επιτρεπόμενων του iBoot για το `boot-args`). Τα πεδία αυτά μπορούν να τροποποιηθούν μόνο από αντιστοιχισμένο One True recoveryOS (1TR)· για να ενεργοποιηθεί το `sip3` απαιτείται επίσης υποβάθμιση σε Permissive Security.<sup>[[4]](#references)</sup>

Κατά την απαρίθμηση, χρησιμοποιείτε μόνο τις λειτουργίες εμφάνισης:

```bash
# Apple silicon: show the selected volume group's LocalPolicy
sudo bputil -d

# Machine-readable display, or display every bootable OS policy
sudo bputil -d -j
sudo bputil -e -j

# Map policy output to APFS volume groups when multiple OSes are installed
diskutil apfs listVolumeGroups
```

> [!WARNING]
> Μην χρησιμοποιείτε επιλογές του `bputil` που αλλάζουν την πολιτική κατά τη διάρκεια ενός ελέγχου. Μια συνήθης παραβίαση του macOS δεν θα πρέπει να μπορεί να ενεργοποιεί σιωπηρά τα παραπάνω πεδία: η διαδρομή υποβάθμισης απαιτεί σκόπιμα φυσική είσοδο στο αντιστοιχισμένο 1TR και έλεγχο ταυτότητας του κατόχου.<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="security-implications"></span>Επιπτώσεις στην ασφάλεια

### <span class="translation-source-anchor" id="boot-args-as-a-post-compromise-amplifier"></span>Το `boot-args` ως ενισχυτής μετά την παραβίαση

Ορίσματα όπως οι επιλογές αποσφαλμάτωσης του πυρήνα, τα `kcsuffix=development` ή το `amfi_get_out_of_my_way=1` μπορούν να αποδυναμώσουν τα επόμενα στάδια εκκίνησης, αλλά μόνο όταν η πλατφόρμα τα αποδέχεται. Σε Apple silicon με Full ή Reduced Security, το iBoot φιλτράρει ορίσματα που μειώνουν την ασφάλεια· για ορίσματα χωρίς περιορισμούς απαιτείται η υποβάθμιση πολιτικής `sip3` που περιγράφηκε παραπάνω. Στους υπολογιστές Intel, ο περιορισμός NVRAM του SIP αποτρέπει αντίστοιχα την αντιμετώπιση ενός κελύφους root ως αυτόματου ελέγχου του `boot-args`.

```bash
# Enumerate, do not assume that a value shown here was accepted by iBoot
nvram boot-args 2>/dev/null

# Confirm what the running kernel reports it received
sysctl kern.bootargs

# Search for common security-reducing/debug strings
{ nvram boot-args 2>/dev/null; sysctl -n kern.bootargs 2>/dev/null; } |
  grep -Ei 'amfi|cs_enforcement|debug|kcsuffix|keepsyms|ktrace|rc\.trampoline'
```

Ανατρέξτε στα [AMFI](../macos-security-protections/macos-amfi-applemobilefileintegrity.md) και [την αποσφαλμάτωση του πυρήνα](macos-kernel-extensions.md) αντί να υποθέτετε ότι ένα ιστορικό όρισμα λειτουργεί με τον ίδιο τρόπο σε κάθε έκδοση του macOS.

### <span class="translation-source-anchor" id="nvram-backed-rctrampoline-execution"></span>Εκτέλεση του `rc.trampoline` με δεδομένα από το NVRAM

Πρόσφατη έρευνα κατέγραψε έναν συγκεκριμένο καταναλωτή δεδομένων NVRAM: το δυαδικό αρχείο της πλατφόρμας Apple `/System/Library/CoreServices/rc.trampoline`. Όταν το launchd εντοπίσει το όρισμα εκκίνησης `rc.trampoline=1`, αυτή η εργασία εκκίνησης διαβάζει την ιδιότητα `apple-trusted-trampoline` από το `IODeviceTree:/options`, την εγγράφει σε ένα προσωρινό εκτελέσιμο αρχείο, το εκκινεί σε αναστολή, ελέγχει την κατάσταση υπογραφής κώδικά του, καταργεί τον σύνδεσμό του και έπειτα συνεχίζει την εκτέλεσή του. Η εργασία εκκίνησης μπλοκάρει το launchd μέχρι να τερματιστεί η θυγατρική διεργασία.<sup>[[5]](#references)</sup>

Αυτό αποτελεί **μηχανισμό διατήρησης της πρόσβασης μετά την υποβάθμιση, όχι παράκαμψη του SIP**. Η διαδρομή που παρουσιάστηκε απαιτούσε απενεργοποίηση του SIP, ώστε να εκτελεστεί η εργασία εκκίνησης και να μπορεί να οριστεί το `boot-args`. Η έρευνα διαπίστωσε επίσης ένα ανώτατο όριο μεγέθους τιμής περίπου 390 KB. Η αξία του είναι ότι τα εκτελέσιμα byte μπορούν να βρίσκονται εκτός του κανονικού συστήματος αρχείων και να δημιουργούνται κατά την εκκίνηση, αφού ο εισβολέας έχει ήδη επιτύχει την απαιτούμενη υποβάθμιση ασφαλείας.<sup>[[5]](#references)</sup>

Αναζητήστε και τα δύο απαιτούμενα τεχνουργήματα και το συμβάν του launchd:

```bash
# Print names only so a large binary value is not dumped to the terminal
nvram -p | cut -f1 | grep -E '^(apple-trusted-trampoline|boot-args)$'
nvram boot-args 2>/dev/null | grep -F 'rc.trampoline='

# The research-observed execution produces an rc.trampoline boot-task event
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"'
```

Οι αυθαίρετες προσαρμοσμένες μεταβλητές NVRAM είναι διαφορετικά απλώς **χώρος αποθήκευσης**: δεν εκτελούν τίποτα, εκτός αν τις χρησιμοποιήσει το υλικολογισμικό, ένα στοιχείο εκκίνησης της Apple ή ένας ξεχωριστός μηχανισμός διατήρησης. Αυτή η διάκριση αποτρέπει την υπερβολική παρουσίαση ενός δείκτη όπως το `nvram attacker-config=...` ως εκτέλεσης κώδικα υλικολογισμικού.

## <span class="translation-source-anchor" id="enumeration-script"></span>Σενάριο απαρίθμησης

<details>
<summary>Έλεγχος NVRAM και πολιτικής εκκίνησης σε Apple silicon</summary>

```bash
#!/bin/bash
set -u

echo '=== NVRAM / boot-policy audit ==='
echo '[*] Architecture:'
uname -m

echo '[*] Effective SIP:'
csrutil status 2>&1

echo '[*] Stored and effective boot arguments:'
nvram boot-args 2>/dev/null || echo 'boot-args: <not set/readable>'
sysctl kern.bootargs 2>/dev/null || true

echo '[*] Intel SIP variable (absence on Apple silicon is expected):'
nvram csr-active-config 2>/dev/null || echo 'csr-active-config: <not set/readable>'

echo '[*] High-signal NVRAM names:'
nvram -p 2>/dev/null | cut -f1 |
  grep -E '^(apple-trusted-trampoline|boot-args|csr-active-config|efi-boot-device(-data)?|boot-volume)$' || true

echo '[*] rc.trampoline log evidence:'
log show --last 30d --style compact \
  --predicate 'eventMessage CONTAINS[c] "rc.trampoline"' 2>/dev/null | tail -20

if [[ "$(uname -m)" == 'arm64' ]] && command -v bputil >/dev/null; then
  echo '[*] Apple silicon LocalPolicy (read-only display):'
  bputil -d -j 2>&1
fi
```

</details>



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οδηγός ασφάλειας πλατφορμών Apple — Διαδικασία εκκίνησης](https://support.apple.com/guide/security/boot-process-secac71d5623/web)
- [2] [Ενημερώσεις ασφαλείας Apple — CVE που σχετίζονται με το NVRAM](https://support.apple.com/en-us/HT201222)
- [3] [Duo Labs — Ασφάλεια Apple T2](https://duo.com/labs/research/apple-t2-xpc)
- [4] [Ασφάλεια πλατφορμών Apple — Περιεχόμενα ενός αρχείου LocalPolicy για Mac με Apple silicon](https://support.apple.com/guide/security/contents-a-localpolicy-file-mac-apple-silicon-secc745a0845/web)
- [5] [Πέρα από τους κλασικούς LaunchAgents — Διατήρηση μέσω NVRAM με το apple-trusted-trampoline](https://theevilbit.github.io/beyond/beyond_0035/)
{{#include ../../../banners/hacktricks-training.md}}
