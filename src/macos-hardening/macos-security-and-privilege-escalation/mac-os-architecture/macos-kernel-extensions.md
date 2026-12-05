# <span class="translation-source-anchor" id="macos-kernel-extensions--kernelcaches"></span>Επεκτάσεις πυρήνα macOS & kernelcaches

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Οι επεκτάσεις πυρήνα (Kexts) είναι **πακέτα** με επέκταση **`.kext`** , τα οποία **φορτώνονται απευθείας στον χώρο πυρήνα του macOS**, παρέχοντας πρόσθετη λειτουργικότητα στο κύριο λειτουργικό σύστημα.

### <span class="translation-source-anchor" id="deprecation-status--driverkit--system-extensions"></span>Κατάσταση κατάργησης & DriverKit / επεκτάσεις συστήματος  
Με το **macOS Catalina (10.15)** , η Apple χαρακτήρισε ως *παρωχημένους* τους περισσότερους παλαιούς KPI και εισήγαγε τα πλαίσια **System Extensions & DriverKit** , τα οποία εκτελούνται στον **χώρο χρήστη**. Από το **macOS Big Sur (11)** , το λειτουργικό σύστημα θα *αρνείται να φορτώσει* kext τρίτων που βασίζονται σε παρωχημένους KPI, εκτός αν ο υπολογιστής εκκινηθεί σε λειτουργία **Μειωμένης ασφάλειας** . Στο Apple Silicon, για την ενεργοποίηση των kext απαιτείται επιπλέον από τον χρήστη να:

1. Επανεκκινήσει σε **Ανάκτηση** → *Βοηθητικό πρόγραμμα ασφάλειας εκκίνησης*.
2. Επιλέξει **Μειωμένη ασφάλεια** και να επιλέξει **«Να επιτρέπεται η διαχείριση επεκτάσεων πυρήνα από τον χρήστη για αναγνωρισμένους προγραμματιστές»**.
3. Να επανεκκινήσει και να εγκρίνει το kext από τις **Ρυθμίσεις συστήματος → Απόρρητο και ασφάλεια**.

Τα προγράμματα οδήγησης χώρου χρήστη που έχουν γραφτεί με DriverKit/System Extensions **μειώνουν σημαντικά την επιφάνεια επίθεσης** , επειδή οι καταρρεύσεις ή η αλλοίωση μνήμης περιορίζονται σε μια διεργασία σε sandbox και όχι στον χώρο του πυρήνα.<sup>[[1]](#references)</sup>  

> 📝 Από το macOS Sequoia (15), η Apple έχει καταργήσει πλήρως αρκετούς παλαιούς KPI δικτύωσης και USB – η μόνη λύση συμβατή με μελλοντικές εκδόσεις για τους προμηθευτές είναι η μετάβαση σε System Extensions.

### <span class="translation-source-anchor" id="requirements"></span>Απαιτήσεις

Όπως είναι προφανές, αυτό είναι τόσο ισχυρό, ώστε **η φόρτωση μιας επέκτασης πυρήνα είναι περίπλοκη**. Αυτές είναι οι **προϋποθέσεις** που πρέπει να πληροί μια επέκταση πυρήνα για να φορτωθεί:

- Κατά την **είσοδο σε λειτουργία ανάκτησης**, πρέπει να **επιτρέπεται η φόρτωση των επεκτάσεων πυρήνα** :

<figure><img src="../../../images/image (327).png" alt=""><figcaption></figcaption></figure>

- Η επέκταση πυρήνα πρέπει να είναι **υπογεγραμμένη με πιστοποιητικό υπογραφής κώδικα πυρήνα**, το οποίο μπορεί να **χορηγηθεί μόνο από την Apple**. Η Apple θα εξετάσει λεπτομερώς την εταιρεία και τους λόγους για τους οποίους είναι απαραίτητο.
- Η επέκταση πυρήνα πρέπει επίσης να είναι **επικυρωμένη**, ώστε η Apple να μπορεί να ελέγξει αν περιέχει κακόβουλο λογισμικό.
- Στη συνέχεια, ο χρήστης **root** είναι αυτός που μπορεί να **φορτώσει την επέκταση πυρήνα** , ενώ τα αρχεία μέσα στο πακέτο πρέπει να **ανήκουν στον root**.
- Κατά τη διαδικασία μεταφόρτωσης, το πακέτο πρέπει να προετοιμαστεί σε μια **προστατευμένη θέση που δεν ανήκει στον root**: `/Library/StagedExtensions` (απαιτείται η εξουσιοδότηση `com.apple.rootless.storage.KernelExtensionManagement`).
- Τέλος, όταν ο χρήστης επιχειρήσει να τη φορτώσει, θα [**λάβει αίτημα επιβεβαίωσης**](https://developer.apple.com/library/archive/technotes/tn2459/_index.html) και, αν το αποδεχτεί, πρέπει να γίνει **επανεκκίνηση** του υπολογιστή για να φορτωθεί.

### <span class="translation-source-anchor" id="loading-process"></span>Διαδικασία φόρτωσης

Στο Catalina γινόταν ως εξής: Αξίζει να σημειωθεί ότι η διαδικασία **επαλήθευσης** πραγματοποιείται στον **χώρο χρήστη**. Ωστόσο, μόνο εφαρμογές με την εξουσιοδότηση **`com.apple.private.security.kext-management`** μπορούν να **ζητήσουν από τον πυρήνα να φορτώσει μια επέκταση**: `kextcache`, `kextload`, `kextutil`, `kextd`, `syspolicyd`

1. Το CLI **`kextutil`** **εκκινεί** τη διαδικασία **επαλήθευσης** για τη φόρτωση μιας επέκτασης
   - Θα επικοινωνήσει με το **`kextd`** στέλνοντας ένα **Mach service**.
2. Το **`kextd`** θα ελέγξει διάφορα πράγματα, όπως την **υπογραφή**
   - Θα επικοινωνήσει με το **`syspolicyd`** για να **ελέγξει** αν μπορεί να **φορτωθεί** η επέκταση.
3. Το **`syspolicyd`** θα **ζητήσει επιβεβαίωση** από τον **χρήστη** αν η επέκταση δεν έχει φορτωθεί προηγουμένως.
   - Το **`syspolicyd`** θα αναφέρει το αποτέλεσμα στο **`kextd`**
4. Το **`kextd`** θα μπορεί τελικά να **δώσει εντολή στον πυρήνα να φορτώσει** την επέκταση

Αν το **`kextd`** δεν είναι διαθέσιμο, το **`kextutil`** μπορεί να εκτελέσει τους ίδιους ελέγχους.

### <span class="translation-source-anchor" id="enumeration--management-loaded-kexts"></span>Απαρίθμηση και διαχείριση (φορτωμένα kext)

Το `kextstat` ήταν το παλαιότερο εργαλείο, αλλά έχει **καταργηθεί** σε πρόσφατες εκδόσεις του macOS. Η σύγχρονη διεπαφή είναι το **`kmutil`**:

```bash
# List every extension currently linked in the kernel, sorted by load address
sudo kmutil showloaded --sort

# Show only third-party / auxiliary collections
sudo kmutil showloaded --collection aux

# Unload a specific bundle
sudo kmutil unload -b com.example.mykext
```

Η παλαιότερη σύνταξη εξακολουθεί να είναι διαθέσιμη για αναφορά:

```bash
# (Deprecated) Get loaded kernel extensions
kextstat

# (Deprecated) Get dependencies of the kext number 22
kextstat | grep " 22 " | cut -c2-5,50- | cut -d '(' -f1
```

Το `kmutil inspect` μπορεί επίσης να χρησιμοποιηθεί για να **εξαγάγει τα περιεχόμενα μιας Συλλογής Πυρήνα (KC)** ή να επαληθεύσει ότι ένα kext επιλύει όλες τις εξαρτήσεις συμβόλων:

```bash
# List fileset entries contained in the boot KC
kmutil inspect -B /System/Library/KernelCollections/BootKernelExtensions.kc --show-fileset-entries

# Check undefined symbols of a 3rd party kext before loading
kmutil libraries -p /Library/Extensions/FancyUSB.kext --undef-symbols
```

## Kernelcache

> [!CAUTION]
> Παρόλο που οι επεκτάσεις πυρήνα αναμένεται να βρίσκονται στο `/System/Library/Extensions/`, αν μεταβείτε σε αυτόν τον φάκελο **δεν θα βρείτε κανένα δυαδικό αρχείο**. Αυτό οφείλεται στο **kernelcache** και, για να αναστρέψετε ένα `.kext`, πρέπει να βρείτε τρόπο να το αποκτήσετε.

Το **kernelcache** είναι μια **προμεταγλωττισμένη και προ-συνδεδεμένη έκδοση του πυρήνα XNU**, μαζί με βασικά **προγράμματα οδήγησης** συσκευών και **επεκτάσεις πυρήνα**. Αποθηκεύεται σε **συμπιεσμένη** μορφή και αποσυμπιέζεται στη μνήμη κατά τη διαδικασία εκκίνησης. Το kernelcache επιτρέπει **ταχύτερη εκκίνηση** , καθώς παρέχει μια έτοιμη προς εκτέλεση έκδοση του πυρήνα και κρίσιμων προγραμμάτων οδήγησης, μειώνοντας τον χρόνο και τους πόρους που διαφορετικά θα απαιτούνταν για τη δυναμική φόρτωση και σύνδεση αυτών των στοιχείων κατά την εκκίνηση.

Τα κύρια οφέλη του kernelcache είναι η **ταχύτητα φόρτωσης** και το ότι όλες οι μονάδες είναι προ-συνδεδεμένες (χωρίς καθυστέρηση κατά τη φόρτωση). Και μόλις προ-συνδεθούν όλες οι μονάδες, το KXLD μπορεί να αφαιρεθεί από τη μνήμη, οπότε το **XNU δεν μπορεί να φορτώσει νέα KEXT.**

> [!TIP]
> Το εργαλείο [https://github.com/dhinakg/aeota](https://github.com/dhinakg/aeota) αποκρυπτογραφεί τα κοντέινερ AEA (Apple Encrypted Archive / στοιχείο AEA) της Apple — τη μορφή κρυπτογραφημένου κοντέινερ που χρησιμοποιεί η Apple για στοιχεία OTA και ορισμένα τμήματα IPSW — και μπορεί να δημιουργήσει το υποκείμενο αρχείο .dmg/αρχειοθήκη στοιχείου, το οποίο μπορείτε στη συνέχεια να εξαγάγετε με τα παρεχόμενα εργαλεία aastuff.


### <span class="translation-source-anchor" id="local-kerlnelcache"></span>Τοπικό kernelcache
  
Στο iOS βρίσκεται στο **`/System/Library/Caches/com.apple.kernelcaches/kernelcache`** . Στο macOS μπορείτε να το βρείτε με: **`find / -name "kernelcache" 2>/dev/null`** \
Στη δική μου περίπτωση, στο macOS το βρήκα εδώ:

- `/System/Volumes/Preboot/1BAEB4B5-180B-4C46-BD53-51152B7D92DA/boot/DAD35E7BC0CDA79634C20BD1BD80678DFB510B2AAD3D25C1228BB34BCD0A711529D3D571C93E29E1D0C1264750FA043F/System/Library/Caches/com.apple.kernelcaches/kernelcache`

Βρείτε επίσης εδώ το [**kernelcache της έκδοσης 14 με σύμβολα**](https://x.com/tihmstar/status/1295814618242318337?lang=en).

#### <span class="translation-source-anchor" id="img4--bvx2-lzfse-compressed"></span>Συμπιεσμένο IMG4 / BVX2 (LZFSE)

Η μορφή αρχείου IMG4 είναι μια μορφή κοντέινερ που χρησιμοποιεί η Apple στις συσκευές iOS και macOS για την ασφαλή **αποθήκευση και επαλήθευση στοιχείων υλικολογισμικού** (όπως το **kernelcache**). Η μορφή IMG4 περιλαμβάνει μια κεφαλίδα και αρκετές ετικέτες που περικλείουν διαφορετικά τμήματα δεδομένων, όπως το ίδιο το payload (π.χ. έναν πυρήνα ή έναν bootloader), μια υπογραφή και ένα σύνολο ιδιοτήτων manifest. Η μορφή υποστηρίζει κρυπτογραφική επαλήθευση, επιτρέποντας στη συσκευή να επιβεβαιώνει τη γνησιότητα και την ακεραιότητα του στοιχείου υλικολογισμικού πριν από την εκτέλεσή του.

Συνήθως αποτελείται από τα ακόλουθα στοιχεία:

- **Φορτίο (IM4P)**:
  - Συχνά συμπιεσμένο (LZFSE4, LZSS, …)
  - Προαιρετικά κρυπτογραφημένο
- **Δηλωτικό (IM4M)**:
  - Περιέχει υπογραφή
  - Πρόσθετο λεξικό κλειδιού/τιμής
- **Πληροφορίες επαναφοράς (IM4R)**:
  - Γνωστό και ως APNonce
  - Αποτρέπει την επανάληψη ορισμένων ενημερώσεων
  - ΠΡΟΑΙΡΕΤΙΚΟ: Συνήθως δεν υπάρχει

Αποσυμπίεση του Kernelcache:

```bash
# img4tool (https://github.com/tihmstar/img4tool)
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# pyimg4 (https://github.com/m1stadev/PyIMG4)
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e

# imjtool (https://newandroidbook.com/tools/imjtool.html)
imjtool _img_name_ [extract]

# disarm (you can use it directly on the IMG4 file) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -L kernelcache.release.v57 # From unzip ipsw

# disamer (extract specific parts, e.g. filesets) - [https://newandroidbook.com/tools/disarm.html](https://newandroidbook.com/tools/disarm.html)
disarm -e filesets kernelcache.release.d23 
```

#### <span class="translation-source-anchor" id="disarm-symbols-for-the-kernel"></span>Αποσυμβολίζει τον πυρήνα με το Disarm

Το **`Disarm`** επιτρέπει τη συμβολική αντιστοίχιση συναρτήσεων από το kernelcache με χρήση αντιστοιχιστών. Αυτοί οι αντιστοιχιστές είναι απλοί κανόνες μοτίβων (γραμμές κειμένου) που υποδεικνύουν στο disarm πώς να αναγνωρίζει και να αντιστοιχίζει αυτόματα σύμβολα συναρτήσεων, ορισμάτων και συμβολοσειρών panic/log μέσα σε ένα δυαδικό αρχείο.

Με λίγα λόγια, υποδεικνύετε τη συμβολοσειρά που χρησιμοποιεί μια συνάρτηση και το disarm θα τη βρει και θα **της αντιστοιχίσει σύμβολα**.

Μπορείτε να βρείτε ορισμένα `xnu.matchers` στο [https://newosxbook.com/tools/disarm.html](https://newosxbook.com/tools/disarm.html), στην ενότητα **`Matchers`** . Μπορείτε επίσης να δημιουργήσετε τους δικούς σας αντιστοιχιστές.

```bash
# Go to /tmp/extracted where disarm extracted the filesets
disarm -e filesets kernelcache.release.d23 # Always extract to /tmp/extracted
cd /tmp/extracted
JMATCHERS=xnu.matchers disarm --analyze kernel.rebuilt  # Note that xnu.matchers is actually a file with the matchers
```

### <span class="translation-source-anchor" id="download"></span>Λήψη

Ένα **IPSW (Λογισμικό iPhone/iPad)** είναι η μορφή πακέτου υλικολογισμικού της Apple που χρησιμοποιείται για επαναφορά συσκευών, ενημερώσεις και πλήρη πακέτα υλικολογισμικού. Μεταξύ άλλων, περιέχει το **kernelcache**.

- [**GitHub του KernelDebugKit**](https://github.com/dortania/KdkSupportPkg/releases)

Στο [https://github.com/dortania/KdkSupportPkg/releases](https://github.com/dortania/KdkSupportPkg/releases) μπορείτε να βρείτε όλα τα κιτ αποσφαλμάτωσης πυρήνα. Μπορείτε να το κατεβάσετε, να το προσαρτήσετε, να το ανοίξετε με το εργαλείο [Suspicious Package](https://www.mothersruin.com/software/SuspiciousPackage/get.html), να αποκτήσετε πρόσβαση στον φάκελο **`.kext`** και να **εξαγάγετε τα περιεχόμενά του**.

Ελέγξτε το για σύμβολα με:

```bash
nm -a ~/Downloads/Sandbox.kext/Contents/MacOS/Sandbox | wc -l
```

- [**theapplewiki.com**](https://theapplewiki.com/wiki/Firmware/Mac/14.x), [**ipsw.me**](https://ipsw.me/), [**theiphonewiki.com**](https://www.theiphonewiki.com/)

Κάποιες φορές η Apple κυκλοφορεί **kernelcache** με **σύμβολα**. Μπορείτε να κατεβάσετε ορισμένα firmware με σύμβολα ακολουθώντας τους συνδέσμους σε αυτές τις σελίδες. Τα firmware θα περιέχουν το **kernelcache** μεταξύ άλλων αρχείων.

Για να **εξαγάγετε** την προσωρινή μνήμη του πυρήνα, μπορείτε να κάνετε τα εξής:

```bash
# Install ipsw tool
brew install blacktop/tap/ipsw

# Extract only the kernelcache from the IPSW
ipsw extract --kernel /path/to/YourFirmware.ipsw -o out/

# You should get something like:
#   out/Firmware/kernelcache.release.iPhoneXX
#   or an IMG4 payload: out/Firmware/kernelcache.release.iPhoneXX.im4p

# If you get an IMG4 payload:
ipsw img4 im4p extract out/Firmware/kernelcache*.im4p -o kcache.raw
```

Μια άλλη επιλογή για να **εξαγάγετε** τα αρχεία είναι να αλλάξετε πρώτα την επέκταση από `.ipsw` σε `.zip` και να το **αποσυμπιέσετε** .

Μετά την εξαγωγή του firmware θα λάβετε ένα αρχείο όπως: **`kernelcache.release.iphone14`**. Είναι σε μορφή **IMG4**· μπορείτε να εξαγάγετε τις πληροφορίες που σας ενδιαφέρουν με:

[**pyimg4**](https://github.com/m1stadev/PyIMG4):

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

```bash
pyimg4 im4p extract -i kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

[**img4tool**](https://github.com/tihmstar/img4tool):

```bash
img4tool -e kernelcache.release.iphone14 -o kernelcache.release.iphone14.e
```

### <span class="translation-source-anchor" id="inspecting-kernelcache"></span>Επιθεώρηση του kernelcache

Ελέγξτε αν το kernelcache έχει σύμβολα με την εντολή

```bash
nm -a kernelcache.release.iphone14.e | wc -l
```

Με αυτό μπορούμε πλέον να **εξαγάγουμε όλες τις επεκτάσεις** ή τη **μία που σας ενδιαφέρει:**

```bash
# List all extensions
kextex -l kernelcache.release.iphone14.e
## Extract com.apple.security.sandbox
kextex -e com.apple.security.sandbox kernelcache.release.iphone14.e

# Extract all
kextex_all kernelcache.release.iphone14.e

# Check the extension for symbols
nm -a binaries/com.apple.security.sandbox | wc -l
```


## <span class="translation-source-anchor" id="recent-vulnerabilities--exploitation-techniques"></span>Πρόσφατες ευπάθειες και τεχνικές εκμετάλλευσης

| Έτος | CVE | Σύνοψη |
|------|-----|---------|
| 2024 | **CVE-2024-44243** | Ένα λογικό σφάλμα στο **`storagekitd`** επέτρεψε σε έναν εισβολέα με δικαιώματα *root* να καταχωρίσει ένα κακόβουλο πακέτο συστήματος αρχείων, το οποίο τελικά φόρτωσε ένα **kext χωρίς υπογραφή**, **παρακάμπτοντας την Προστασία Ακεραιότητας Συστήματος (SIP)** και επιτρέποντας την εγκατάσταση rootkit με μόνιμη παρουσία. Διορθώθηκε στα macOS 14.2 / 15.2. <sup>[[2]](#references)</sup>  |
| 2021 | **CVE-2021-30892** (*Shrootless*) | Ο δαίμονας εγκατάστασης με το δικαίωμα `com.apple.rootless.install` μπορούσε να αποτελέσει αντικείμενο κατάχρησης για την εκτέλεση αυθαίρετων σεναρίων μετά την εγκατάσταση, την απενεργοποίηση του SIP και τη φόρτωση αυθαίρετων kext. <sup>[[3]](#references)</sup> |

**Βασικά συμπεράσματα για red teamers**

1. **Αναζητήστε δαίμονες με δικαιώματα (`codesign -dvv /path/bin | grep entitlements`) που αλληλεπιδρούν με το Disk Arbitration, το Installer ή τη διαχείριση Kext.**  
2. **Η κατάχρηση παρακάμψεων του SIP σχεδόν πάντα παρέχει τη δυνατότητα φόρτωσης ενός kext → εκτέλεση κώδικα στον πυρήνα**.

**Συμβουλές προστασίας**

*Διατηρήστε ενεργοποιημένο το SIP*, παρακολουθείτε για κλήσεις των `kmutil load`/`kmutil create -n aux` από δυαδικά αρχεία που δεν προέρχονται από την Apple και ειδοποιείτε για κάθε εγγραφή στο `/Library/Extensions`. Τα συμβάντα Endpoint Security `ES_EVENT_TYPE_NOTIFY_KEXTLOAD` παρέχουν σχεδόν άμεση ορατότητα.

## <span class="translation-source-anchor" id="debugging-macos-kernel--kexts"></span>Αποσφαλμάτωση πυρήνα και kext του macOS

Η συνιστώμενη ροή εργασιών της Apple είναι να δημιουργήσετε ένα **Kernel Debug Kit (KDK)** που αντιστοιχεί στην τρέχουσα έκδοση και, στη συνέχεια, να συνδεθείτε με το **LLDB** μέσω μιας δικτυακής συνεδρίας **KDP (Kernel Debugging Protocol)** .

### <span class="translation-source-anchor" id="one-shot-local-debug-of-a-panic"></span>Τοπική αποσφαλμάτωση πανικού με μία εκτέλεση

```bash
# Create a symbolication bundle for the latest panic
sudo kdpwrit dump latest.kcdata
kmutil analyze-panic latest.kcdata -o ~/panic_report.txt
```

### <span class="translation-source-anchor" id="live-remote-debugging-from-another-mac"></span>Απομακρυσμένη αποσφαλμάτωση σε πραγματικό χρόνο από άλλο Mac

1. Κατεβάστε και εγκαταστήστε την ακριβή έκδοση **KDK** για το μηχάνημα-στόχο.
2. Συνδέστε το Mac-στόχο και το Mac-κεντρικό σύστημα με καλώδιο **USB-C ή Thunderbolt**.
3. Στο **μηχάνημα-στόχο**:

```bash
sudo nvram boot-args="debug=0x100 kdp_match_name=macbook-target"
reboot
```

4. Στο **κεντρικό σύστημα**:

```bash
lldb
(lldb) kdp-remote "udp://macbook-target"
(lldb) bt  # get backtrace in kernel context
```

### <span class="translation-source-anchor" id="attaching-lldb-to-a-specific-loaded-kext"></span>Σύνδεση του LLDB σε συγκεκριμένο φορτωμένο kext

```bash
# Identify load address of the kext
ADDR=$(kmutil showloaded --bundle-identifier com.example.driver | awk '{print $4}')

# Attach
sudo lldb -n kernel_task -o "target modules load --file /Library/Extensions/Example.kext/Contents/MacOS/Example --slide $ADDR"
```

> ℹ️  Το KDP παρέχει μόνο μια διεπαφή **μόνο για ανάγνωση** . Για δυναμική ανάλυση θα χρειαστεί να τροποποιήσετε το δυαδικό αρχείο στον δίσκο, να αξιοποιήσετε την **παρεμβολή σε συναρτήσεις του πυρήνα** (π.χ. `mach_override`) ή να μεταφέρετε το πρόγραμμα οδήγησης σε έναν **υπερεπόπτη** για πλήρη πρόσβαση ανάγνωσης και εγγραφής.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ασφάλεια του DriverKit για macOS - Οδηγός ασφάλειας πλατφορμών Apple](https://support.apple.com/guide/security/driverkit-security-seca48c92d43/web)
- [2] [Ανάλυση του CVE-2024-44243, μιας παράκαμψης της Προστασίας ακεραιότητας συστήματος μέσω επεκτάσεων πυρήνα στο macOS - Ιστολόγιο ασφάλειας της Microsoft](https://www.microsoft.com/en-us/security/blog/2025/01/13/analyzing-cve-2024-44243-a-macos-system-integrity-protection-bypass-through-kernel-extensions/)
- [3] [Η Microsoft εντοπίζει νέα ευπάθεια στο macOS, την Shrootless, που θα μπορούσε να παρακάμψει την Προστασία ακεραιότητας συστήματος - Ιστολόγιο ασφάλειας της Microsoft](https://www.microsoft.com/en-us/security/blog/2021/10/28/microsoft-finds-new-macos-vulnerability-shrootless-that-could-bypass-system-integrity-protection/)

{{#include ../../../banners/hacktricks-training.md}}
