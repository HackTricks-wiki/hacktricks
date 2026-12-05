# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το I/O Kit είναι ένα πλαίσιο **προγραμμάτων οδήγησης συσκευών** ανοιχτού κώδικα και αντικειμενοστραφές, ενσωματωμένο στον πυρήνα XNU, το οποίο διαχειρίζεται **δυναμικά φορτωμένα προγράμματα οδήγησης συσκευών**. Επιτρέπει την άμεση προσθήκη αρθρωτού κώδικα στον πυρήνα, υποστηρίζοντας ποικίλο υλικό.

Τα προγράμματα οδήγησης IOKit ουσιαστικά **εξάγουν συναρτήσεις από τον πυρήνα**. Οι **τύποι** των παραμέτρων αυτών των συναρτήσεων είναι **προκαθορισμένοι** και επαληθεύονται. Επιπλέον, όπως και το XPC, το IOKit είναι απλώς ένα ακόμη επίπεδο **πάνω από τα μηνύματα Mach**.

Ο **κώδικας του πυρήνα XNU του IOKit** είναι διαθέσιμος ως ανοικτός κώδικας από την Apple στο [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Επιπλέον, τα στοιχεία του IOKit στον χώρο χρήστη είναι επίσης διαθέσιμα ως ανοικτός κώδικας [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Ωστόσο, **κανένα πρόγραμμα οδήγησης IOKit** δεν είναι ανοικτού κώδικα. Παρ' όλα αυτά, κατά καιρούς μια έκδοση ενός προγράμματος οδήγησης μπορεί να συνοδεύεται από σύμβολα που διευκολύνουν τον εντοπισμό σφαλμάτων. Δείτε εδώ πώς να [**εξαγάγετε τις επεκτάσεις προγραμμάτων οδήγησης από το υλικολογισμικό**](macos-kernel-extensions.md#download).

Είναι γραμμένο σε **C++**. Μπορείτε να λάβετε αποδιαμορφωμένα σύμβολα C++ με:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Οι **εκτεθειμένες συναρτήσεις** του IOKit θα μπορούσαν να εκτελούν **πρόσθετους ελέγχους ασφαλείας** όταν ένας πελάτης προσπαθεί να καλέσει μια συνάρτηση, αλλά σημειώστε ότι οι εφαρμογές συνήθως **περιορίζονται** από το **sandbox** ως προς τις συναρτήσεις IOKit με τις οποίες μπορούν να αλληλεπιδράσουν.

## <span class="translation-source-anchor" id="drivers"></span>Προγράμματα οδήγησης

Στο macOS βρίσκονται στη θέση:

- **`/System/Library/Extensions`**
  - Αρχεία KEXT ενσωματωμένα στο λειτουργικό σύστημα OS X.
- **`/Library/Extensions`**
  - Αρχεία KEXT που έχουν εγκατασταθεί από λογισμικό τρίτων

Στο iOS βρίσκονται στη θέση:

- **`/System/Library/Extensions`**

```bash
#Use kextstat to print the loaded drivers
kextstat
Executing: /usr/bin/kmutil showloaded
No variant specified, falling back to release
Index Refs Address            Size       Wired      Name (Version) UUID <Linked Against>
    1  142 0                  0          0          com.apple.kpi.bsd (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    2   11 0                  0          0          com.apple.kpi.dsep (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    3  170 0                  0          0          com.apple.kpi.iokit (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    4    0 0                  0          0          com.apple.kpi.kasan (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    5  175 0                  0          0          com.apple.kpi.libkern (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    6  154 0                  0          0          com.apple.kpi.mach (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    7   88 0                  0          0          com.apple.kpi.private (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    8  106 0                  0          0          com.apple.kpi.unsupported (20.5.0) 52A1E876-863E-38E3-AC80-09BBAB13B752 <>
    9    2 0xffffff8003317000 0xe000     0xe000     com.apple.kec.Libm (1) 6C1342CC-1D74-3D0F-BC43-97D5AD38200A <5>
   10   12 0xffffff8003544000 0x92000    0x92000    com.apple.kec.corecrypto (11.1) F5F1255F-6552-3CF4-A9DB-D60EFDEB4A9A <8 7 6 5 3 1>
```

Μέχρι και τον αριθμό 9, τα προγράμματα οδήγησης που παρατίθενται **φορτώνονται στη διεύθυνση 0**. Αυτό σημαίνει ότι δεν είναι πραγματικά προγράμματα οδήγησης, αλλά **μέρος του πυρήνα και δεν μπορούν να αποφορτωθούν**.

Για να βρείτε συγκεκριμένες επεκτάσεις, μπορείτε να χρησιμοποιήσετε:

```bash
kextfind -bundle-id com.apple.iokit.IOReportFamily #Search by full bundle-id
kextfind -bundle-id -substring IOR #Search by substring in bundle-id
```

Για να φορτώσετε και να αποφορτώσετε επεκτάσεις πυρήνα, εκτελέστε:

```bash
kextload com.apple.iokit.IOReportFamily
kextunload com.apple.iokit.IOReportFamily
```

## IORegistry

Το **IORegistry** είναι ένα κρίσιμο μέρος του πλαισίου IOKit στα macOS και iOS, το οποίο λειτουργεί ως βάση δεδομένων για την αναπαράσταση της διαμόρφωσης και της κατάστασης του υλικού του συστήματος. Είναι μια **ιεραρχική συλλογή αντικειμένων που αναπαριστούν όλο το υλικό και τα προγράμματα οδήγησης** που έχουν φορτωθεί στο σύστημα, καθώς και τις μεταξύ τους σχέσεις.

Μπορείτε να λάβετε το IORegistry χρησιμοποιώντας το εργαλείο γραμμής εντολών **`ioreg`** , για να το εξετάσετε από την κονσόλα (ιδιαίτερα χρήσιμο για iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Μπορείτε να κατεβάσετε το **`IORegistryExplorer`** από τα **Πρόσθετα εργαλεία του Xcode** από το [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) και να εξετάσετε τη **IORegistry του macOS** μέσω μιας **γραφικής** διεπαφής.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Στο IORegistryExplorer, τα «επίπεδα» χρησιμοποιούνται για την οργάνωση και την προβολή των σχέσεων μεταξύ διαφορετικών αντικειμένων στο IORegistry. Κάθε επίπεδο αντιπροσωπεύει έναν συγκεκριμένο τύπο σχέσης ή μια συγκεκριμένη προβολή της διαμόρφωσης υλικού και προγραμμάτων οδήγησης του συστήματος. Ακολουθούν ορισμένα από τα συνηθισμένα επίπεδα που μπορεί να συναντήσετε στο IORegistryExplorer:

1. **Επίπεδο IOService**: Αυτό είναι το πιο γενικό επίπεδο και εμφανίζει τα αντικείμενα υπηρεσιών που αντιπροσωπεύουν προγράμματα οδήγησης και κόμβους (κανάλια επικοινωνίας μεταξύ προγραμμάτων οδήγησης). Εμφανίζει τις σχέσεις παρόχου-πελάτη μεταξύ αυτών των αντικειμένων.
2. **Επίπεδο IODeviceTree**: Αυτό το επίπεδο αναπαριστά τις φυσικές συνδέσεις μεταξύ των συσκευών, όπως αυτές συνδέονται στο σύστημα. Χρησιμοποιείται συχνά για την οπτικοποίηση της ιεραρχίας των συσκευών που συνδέονται μέσω διαύλων όπως οι USB ή PCI.
3. **Επίπεδο IOPower**: Εμφανίζει αντικείμενα και τις μεταξύ τους σχέσεις από την άποψη της διαχείρισης ενέργειας. Μπορεί να δείξει ποια αντικείμενα επηρεάζουν την κατάσταση ενέργειας άλλων, κάτι χρήσιμο για τον εντοπισμό προβλημάτων που σχετίζονται με την ενέργεια.
4. **Επίπεδο IOUSB**: Εστιάζει ειδικά στις συσκευές USB και τις μεταξύ τους σχέσεις, εμφανίζοντας την ιεραρχία των διανομέων USB και των συνδεδεμένων συσκευών.
5. **Επίπεδο IOAudio**: Αυτό το επίπεδο αναπαριστά τις συσκευές ήχου και τις μεταξύ τους σχέσεις στο σύστημα.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Παράδειγμα κώδικα επικοινωνίας με πρόγραμμα οδήγησης

Ο παρακάτω κώδικας συνδέεται στην υπηρεσία IOKit `YourServiceNameHere` και καλεί τον επιλογέα 0:

- Αρχικά καλεί τις **`IOServiceMatching`** και **`IOServiceGetMatchingServices`** για να εντοπίσει την υπηρεσία.
- Στη συνέχεια, δημιουργεί σύνδεση καλώντας τη **`IOServiceOpen`**.
- Τέλος, καλεί μια συνάρτηση με τη **`IOConnectCallScalarMethod`** , καθορίζοντας τον επιλογέα 0 (ο επιλογέας είναι ο αριθμός που έχει εκχωρηθεί στη συνάρτηση που θέλετε να καλέσετε).

<details>
<summary>Παράδειγμα κλήσης από τον χώρο χρήστη σε επιλογέα προγράμματος οδήγησης</summary>

```objectivec
#import <Foundation/Foundation.h>
#import <IOKit/IOKitLib.h>

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        // Get a reference to the service using its name
        CFMutableDictionaryRef matchingDict = IOServiceMatching("YourServiceNameHere");
        if (matchingDict == NULL) {
            NSLog(@"Failed to create matching dictionary");
            return -1;
        }

        // Obtain an iterator over all matching services
        io_iterator_t iter;
        kern_return_t kr = IOServiceGetMatchingServices(kIOMasterPortDefault, matchingDict, &iter);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to get matching services");
            return -1;
        }

        // Get a reference to the first service (assuming it exists)
        io_service_t service = IOIteratorNext(iter);
        if (!service) {
            NSLog(@"No matching service found");
            IOObjectRelease(iter);
            return -1;
        }

        // Open a connection to the service
        io_connect_t connect;
        kr = IOServiceOpen(service, mach_task_self(), 0, &connect);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to open service");
            IOObjectRelease(service);
            IOObjectRelease(iter);
            return -1;
        }

        // Call a method on the service
        // Assume the method has a selector of 0, and takes no arguments
        kr = IOConnectCallScalarMethod(connect, 0, NULL, 0, NULL, NULL);
        if (kr != KERN_SUCCESS) {
            NSLog(@"Failed to call method");
        }

        // Cleanup
        IOServiceClose(connect);
        IOObjectRelease(service);
        IOObjectRelease(iter);
    }
    return 0;
}
```

</details>

Υπάρχουν **και άλλες** συναρτήσεις που μπορούν να χρησιμοποιηθούν για την κλήση συναρτήσεων IOKit, εκτός από τη **`IOConnectCallScalarMethod`** , όπως οι **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Αντίστροφη ανάλυση του σημείου εισόδου προγράμματος οδήγησης

Θα μπορούσατε, για παράδειγμα, να τις αποκτήσετε από μια [**εικόνα υλικολογισμικού (ipsw)**](macos-kernel-extensions.md#download). Στη συνέχεια, φορτώστε την στον αγαπημένο σας απομεταγλωττιστή.

Μπορείτε να ξεκινήσετε απομεταγλωττίζοντας τη συνάρτηση **`externalMethod`** , καθώς αυτή είναι η συνάρτηση του προγράμματος οδήγησης που θα λάβει την κλήση και θα καλέσει τη σωστή συνάρτηση:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Αυτή η απαίσια αποσυμβολισμένη κλήση σημαίνει:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Σημειώστε ότι στον προηγούμενο ορισμό λείπει η παράμετρος **`self`**· ο σωστός ορισμός θα ήταν:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Στην πραγματικότητα, μπορείτε να βρείτε τον πραγματικό ορισμό στο [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Με αυτές τις πληροφορίες, μπορείτε να πατήσετε Ctrl+Right → `Edit function signature` και να ορίσετε τους γνωστούς τύπους:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Ο νέος απομεταγλωττισμένος κώδικας θα είναι κάπως έτσι:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Για το επόμενο βήμα, πρέπει να έχουμε ορίσει τη δομή **`IOExternalMethodDispatch2022`** . Είναι διαθέσιμη ως ανοικτού κώδικα στο [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176)· μπορείτε να την ορίσετε:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Τώρα, ακολουθώντας το `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, μπορείτε να δείτε πολλά δεδομένα:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Αλλάξτε τον τύπο δεδομένων σε **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

μετά την αλλαγή:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Και τώρα που βρισκόμαστε εκεί, έχουμε έναν **πίνακα 7 στοιχείων** (ελέγξτε τον τελικό απομεταγλωττισμένο κώδικα). Κάντε κλικ για να δημιουργήσετε έναν πίνακα 7 στοιχείων:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Αφού δημιουργηθεί ο πίνακας, μπορείτε να δείτε όλες τις εξαγόμενες συναρτήσεις:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Αν θυμάστε, για να **καλέσουμε** μια **εξαγόμενη** συνάρτηση από τον χώρο χρήστη, δεν χρειάζεται να καλέσουμε το όνομα της συνάρτησης, αλλά τον **αριθμό επιλογέα**. Εδώ μπορείτε να δείτε ότι ο επιλογέας **0** είναι η συνάρτηση **`initializeDecoder`**, ο επιλογέας **1** είναι η **`startDecoder`**, ο επιλογέας **2** είναι η **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Πρόσφατη επιφάνεια επίθεσης του IOKit (2023–2025)

- **Καταγραφή πληκτρολογήσεων μέσω του IOHIDFamily** – Το CVE-2024-27799 (14.5) έδειξε ότι ένας υπερβολικά επιτρεπτικός πελάτης `IOHIDSystem` μπορούσε να υποκλέψει συμβάντα HID ακόμη και με ενεργοποιημένη την ασφαλή εισαγωγή· βεβαιωθείτε ότι οι χειριστές `externalMethod` ελέγχουν τα δικαιώματα και όχι μόνο τον τύπο του πελάτη χρήστη.<sup>[[2]](#references)</sup>
- **Καταστροφή μνήμης στο IOGPUFamily** – Τα CVE-2024-44197 και CVE-2025-24257 διόρθωσαν εγγραφές εκτός ορίων, προσβάσιμες από εφαρμογές σε sandbox που περνούσαν κακοσχηματισμένα δεδομένα μεταβλητού μήκους σε πελάτες GPU χρήστη· το συνηθισμένο σφάλμα είναι ο ανεπαρκής έλεγχος ορίων στα ορίσματα του `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Παρακολούθηση πληκτρολογήσεων σε παλαιότερα συστήματα** – Το CVE-2023-42891 (14.2) επιβεβαίωσε ότι οι πελάτες χρήστη HID παραμένουν διάνυσμα διαφυγής από το sandbox· δοκιμάστε με fuzzing κάθε πρόγραμμα οδήγησης που εκθέτει ουρές πληκτρολογίου/συμβάντων.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Γρήγορη διαλογή και συμβουλές για fuzzing

- Απαριθμήστε από τον χώρο χρήστη όλες τις εξωτερικές μεθόδους ενός πελάτη χρήστη, ώστε να τροφοδοτήσετε έναν fuzzer:

```bash
# list selectors for a service
python3 - <<'PY'
from ioreg import IORegistry
svc = 'IOHIDSystem'
reg = IORegistry()
obj = reg.get_service(svc)
for sel, name in obj.external_methods():
    print(f"{sel:02d} {name}")
PY
```

- Κατά την αντίστροφη μηχανική, προσέξτε τα πλήθη του `IOExternalMethodDispatch2022`. Ένα συνηθισμένο μοτίβο σφάλματος σε πρόσφατα CVE είναι η ασυμφωνία μεταξύ των `structureInputSize`/`structureOutputSize` και του πραγματικού μήκους `copyin`, η οποία οδηγεί σε πρόσβαση εκτός ορίων στο heap μέσω του `IOConnectCallStructMethod`.
- Η δυνατότητα πρόσβασης από το sandbox εξακολουθεί να εξαρτάται από τα δικαιώματα. Πριν αφιερώσετε χρόνο σε έναν στόχο, ελέγξτε αν επιτρέπεται η πρόσβαση στον πελάτη από εφαρμογή τρίτου μέρους:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Για σφάλματα GPU/iomfb, η μεταβίβαση υπερμεγέθων πινάκων μέσω του `IOConnectCallMethod` αρκεί συχνά για να ενεργοποιήσει εσφαλμένους ελέγχους ορίων. Ελάχιστος κώδικας δοκιμής (επιλογέας X) για την ενεργοποίηση σύγχυσης μεγέθους:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Προγράμματα οδήγησης στον χώρο χρήστη

### <span class="translation-source-anchor" id="driverkit-basics"></span>Βασικές αρχές του DriverKit

Το **DriverKit** είναι η αντικατάσταση των επεκτάσεων πυρήνα (kexts) της Apple στον χώρο χρήστη, η οποία παρουσιάστηκε στο macOS 10.15. Τα δυαδικά αρχεία DriverKit (δέσμες `.dext`) εκτελούνται ως διεργασίες στον χώρο χρήστη, αλλά επικοινωνούν απευθείας με τον πυρήνα μέσω μιας προνομιούχας διεπαφής IOKit.<sup>[[4]](#references)</sup>

Οι επεκτάσεις DriverKit διαχειρίζονται υλικό:
- Ελεγκτές και συσκευές **USB**
- Συσκευές **Thunderbolt** / PCIe
- **HID** (πληκτρολόγια, ποντίκια, χειριστήρια παιχνιδιών)
- Υλικό **ήχου**
- Διεπαφές **δικτύωσης**
- Συσκευές **σειριακής** σύνδεσης και **αποθήκευσης μπλοκ**

Σε αντίθεση με τα kext (που απαιτούσαν εκκίνηση με απενεργοποιημένο SIP ή συμβολαιογραφική επικύρωση), οι επεκτάσεις DriverKit εγκαθίστανται μέσω του `SystemExtensions.framework` και απαιτούν μόνο **έγκριση από τον χρήστη μία φορά**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Ανακάλυψη και απαρίθμηση

```bash
# List all installed system extensions (includes DriverKit)
systemextensionsctl list

# Find all DriverKit extension bundles
find / -name "*.dext" -type d 2>/dev/null

# Check a binary's DriverKit entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 | grep driverkit

# Common DriverKit entitlements:
# com.apple.developer.driverkit                    — Base DriverKit
# com.apple.developer.driverkit.transport.usb      — USB device access
# com.apple.developer.driverkit.transport.hid      — HID device access
# com.apple.developer.driverkit.transport.pci      — PCIe device access
# com.apple.developer.driverkit.transport.serial   — Serial port access
# com.apple.developer.driverkit.family.networking  — Network interface
# com.apple.developer.driverkit.family.audio       — Audio device
```

### <span class="translation-source-anchor" id="security-implications"></span>Επιπτώσεις στην ασφάλεια

> [!WARNING]
> Τα δυαδικά αρχεία DriverKit διαθέτουν **απευθείας κανάλι επικοινωνίας με τον πυρήνα**. Η αποστολή κακοσχηματισμένων μηνυμάτων μέσω αυτού του καναλιού μπορεί να ενεργοποιήσει ευπάθειες του πυρήνα. Κάθε πρόγραμμα οδήγησης καταχωρίζει συγκεκριμένες κλάσεις user-client, ενώ κακοσχηματισμένες κλήσεις `IOConnectCallMethod` μπορούν να προκαλέσουν αλλοίωση μνήμης του πυρήνα.

**Επιφάνεια επίθεσης:**
1. **Fuzzing μηνυμάτων IOKit του πυρήνα** — Κάθε user-client DriverKit εκθέτει selectors που μπορούν να κληθούν από τον χώρο χρήστη. Τα κακοσχηματισμένα ορίσματα προκαλούν σφάλματα στον πυρήνα.
2. **Πλαστογράφηση συσκευών USB** — Ένα παραβιασμένο δυαδικό αρχείο USB DriverKit μπορεί να εμφανίσει ένα κακόβουλο προφίλ συσκευής USB (π.χ. να μιμηθεί πληκτρολόγιο για εισαγωγή μέσω HID).
3. **Επιθέσεις DMA** — Οι επεκτάσεις DriverKit για PCIe/Thunderbolt ενδέχεται να έχουν πρόσβαση DMA στη φυσική μνήμη.
4. **Μονιμότητα** — Μόλις εγκατασταθούν ως επέκταση συστήματος, τα δυαδικά αρχεία DriverKit παραμένουν ενεργά μετά από επανεκκινήσεις και ενημερώσεις εφαρμογών.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing των IOKit user-client του DriverKit

```bash
# Enumerate DriverKit user-client classes from entitlements
codesign -d --entitlements - /path/to/binary.dext/binary 2>&1 \
  | grep -A5 "com.apple.developer.driverkit.transport"

# List IOService matching for DriverKit drivers
ioreg -l | grep -i "UserClientClass" | sort -u

# Check if the driver's user-client is reachable from a sandboxed app
ioreg -c IOService -r -d 1 | grep -E '"IOClass"|"CFBundleIdentifier"' | head -40

# Minimal fuzzing harness for a DriverKit selector:
```

```c
#include <IOKit/IOKitLib.h>

io_connect_t conn;
// ... open connection to the DriverKit service ...

// Fuzz selector X with oversized struct input
uint8_t buf[0x2000];
memset(buf, 'A', sizeof(buf));
size_t outSz = sizeof(buf);
kern_return_t kr = IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
// If the driver doesn't validate structureInputSize, this causes kernel OOB
```

### <span class="translation-source-anchor" id="driverkit-cves"></span>CVE του DriverKit

| CVE | Περιγραφή |
|---|---|
| CVE-2022-26766 | Ευπάθεια στη στοίβα USB του DriverKit — εκτέλεση κώδικα στον πυρήνα |
| CVE-2021-30838 | Σύγχυση τύπων σε IOKit user-client στα προγράμματα οδήγησης γραφικών |
| CVE-2024-44197 | Εγγραφή εκτός ορίων (OOB) στο IOGPUFamily μέσω κακοσχηματισμένων ορισμάτων DriverKit |

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ενημερώσεις ασφαλείας Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Σύνοψη του IOHIDFamily CVE-2024-27799](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Ενημερώσεις ασφαλείας Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Επεκτάσεις συστήματος](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
