# macOS IOKit

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το I/O Kit είναι ένα ανοιχτού κώδικα, αντικειμενοστρεφές **πλαίσιο προγραμμάτων οδήγησης συσκευών** στον πυρήνα XNU, το οποίο διαχειρίζεται **προγράμματα οδήγησης συσκευών που φορτώνονται δυναμικά**. Επιτρέπει την προσθήκη αρθρωτού κώδικα στον πυρήνα εν λειτουργία, υποστηρίζοντας ποικίλο υλικό.

Τα προγράμματα οδήγησης IOKit ουσιαστικά **εξάγουν συναρτήσεις από τον πυρήνα**. Οι **τύποι** των παραμέτρων αυτών των συναρτήσεων είναι **προκαθορισμένοι** και ελέγχονται. Επιπλέον, όπως και το XPC, το IOKit είναι απλώς ένα ακόμη επίπεδο **πάνω από τα μηνύματα Mach**.

Ο **κώδικας του IOKit στον πυρήνα XNU** διατίθεται ως ανοιχτός κώδικας από την Apple στη διεύθυνση [https://github.com/apple-oss-distributions/xnu/tree/main/iokit](https://github.com/apple-oss-distributions/xnu/tree/main/iokit). Επιπλέον, τα στοιχεία του IOKit στον χώρο χρήστη διατίθενται επίσης ως ανοιχτός κώδικας στη διεύθυνση [https://github.com/opensource-apple/IOKitUser](https://github.com/opensource-apple/IOKitUser).

Ωστόσο, **κανένα πρόγραμμα οδήγησης IOKit** δεν διατίθεται ως ανοιχτός κώδικας. Παρ’ όλα αυτά, περιστασιακά μια έκδοση προγράμματος οδήγησης μπορεί να περιλαμβάνει σύμβολα που διευκολύνουν την αποσφαλμάτωσή του. Δείτε πώς μπορείτε να [**αποκτήσετε τις επεκτάσεις προγραμμάτων οδήγησης από το firmware εδώ**](macos-kernel-extensions.md#download)**.**

Είναι γραμμένο σε **C++**. Μπορείτε να αποκτήσετε τα σύμβολα C++ σε αναγνώσιμη μορφή με:

```bash
# Get demangled symbols
nm -C com.apple.driver.AppleJPEGDriver

# Demangled symbols from stdin
c++filt
__ZN16IOUserClient202222dispatchExternalMethodEjP31IOExternalMethodArgumentsOpaquePK28IOExternalMethodDispatch2022mP8OSObjectPv
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

> [!CAUTION]
> Οι **εκτεθειμένες συναρτήσεις** του IOKit ενδέχεται να εκτελούν **πρόσθετους ελέγχους ασφαλείας** όταν ένας client προσπαθεί να καλέσει μια συνάρτηση, αλλά σημειώστε ότι οι εφαρμογές συνήθως **περιορίζονται** από το **sandbox** ως προς τις συναρτήσεις του IOKit με τις οποίες μπορούν να αλληλεπιδράσουν.

## <span class="translation-source-anchor" id="drivers"></span>Οδηγοί

Στο macOS βρίσκονται στα εξής:

- **`/System/Library/Extensions`**
  - Αρχεία KEXT ενσωματωμένα στο λειτουργικό σύστημα OS X.
- **`/Library/Extensions`**
  - Αρχεία KEXT εγκατεστημένα από λογισμικό τρίτων

Στο iOS βρίσκονται στα εξής:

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

Μέχρι και τον αριθμό 9, οι παρατιθέμενοι drivers είναι **φορτωμένοι στη διεύθυνση 0**. Αυτό σημαίνει ότι δεν πρόκειται για πραγματικούς drivers, αλλά ότι **αποτελούν μέρος του kernel και δεν μπορούν να αφαιρεθούν από τη μνήμη**.

Για να βρείτε συγκεκριμένα extensions, μπορείτε να χρησιμοποιήσετε:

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

Το **IORegistry** είναι ένα κρίσιμο μέρος του πλαισίου IOKit στα macOS και iOS και λειτουργεί ως βάση δεδομένων που αναπαριστά τη διαμόρφωση και την κατάσταση του υλικού του συστήματος. Είναι μια **ιεραρχική συλλογή αντικειμένων που αναπαριστούν όλο το υλικό και τους drivers** που έχουν φορτωθεί στο σύστημα, καθώς και τις μεταξύ τους σχέσεις.

Μπορείτε να ανακτήσετε το IORegistry χρησιμοποιώντας το εργαλείο γραμμής εντολών **`ioreg`** και να το επιθεωρήσετε από την κονσόλα (ιδιαίτερα χρήσιμο για το iOS).

```bash
ioreg -l #List all
ioreg -w 0 #Not cut lines
ioreg -p <plane> #Check other plane
```

Μπορείτε να κατεβάσετε το **`IORegistryExplorer`** από τα **Xcode Additional Tools** στη διεύθυνση [**https://developer.apple.com/download/all/**](https://developer.apple.com/download/all/) και να εξετάσετε το **macOS IORegistry** μέσω **γραφικού** περιβάλλοντος.

<figure><img src="../../../images/image (1167).png" alt="" width="563"><figcaption></figcaption></figure>

Στο IORegistryExplorer, τα «planes» χρησιμοποιούνται για την οργάνωση και την εμφάνιση των σχέσεων μεταξύ διαφορετικών αντικειμένων στο IORegistry. Κάθε plane αντιπροσωπεύει έναν συγκεκριμένο τύπο σχέσης ή μια συγκεκριμένη όψη της διαμόρφωσης του υλικού και των drivers του συστήματος. Ακολουθούν μερικά από τα συνήθη planes που μπορεί να συναντήσετε στο IORegistryExplorer:

1. **IOService Plane**: Αυτό είναι το πιο γενικό plane και εμφανίζει τα αντικείμενα υπηρεσιών που αντιπροσωπεύουν drivers και nubs (κανάλια επικοινωνίας μεταξύ drivers). Δείχνει τις σχέσεις παρόχου-πελάτη μεταξύ αυτών των αντικειμένων.
2. **IODeviceTree Plane**: Αυτό το plane αντιπροσωπεύει τις φυσικές συνδέσεις μεταξύ των συσκευών καθώς αυτές συνδέονται στο σύστημα. Χρησιμοποιείται συχνά για την απεικόνιση της ιεραρχίας των συσκευών που συνδέονται μέσω διαύλων όπως USB ή PCI.
3. **IOPower Plane**: Εμφανίζει τα αντικείμενα και τις σχέσεις τους ως προς τη διαχείριση ενέργειας. Μπορεί να δείξει ποια αντικείμενα επηρεάζουν την κατάσταση ισχύος άλλων, κάτι χρήσιμο για τον εντοπισμό προβλημάτων που σχετίζονται με την ενέργεια.
4. **IOUSB Plane**: Εστιάζει ειδικά στις συσκευές USB και στις σχέσεις τους, εμφανίζοντας την ιεραρχία των USB hubs και των συνδεδεμένων συσκευών.
5. **IOAudio Plane**: Αυτό το plane χρησιμοποιείται για την αναπαράσταση των συσκευών ήχου και των σχέσεών τους μέσα στο σύστημα.
6. ...

## <span class="translation-source-anchor" id="driver-comm-code-example"></span>Παράδειγμα κώδικα επικοινωνίας με driver

Ο παρακάτω κώδικας συνδέεται στην υπηρεσία IOKit `YourServiceNameHere` και καλεί τον selector 0:

- Αρχικά καλεί τις **`IOServiceMatching`** και **`IOServiceGetMatchingServices`** για να αποκτήσει την υπηρεσία.
- Στη συνέχεια δημιουργεί μια σύνδεση καλώντας την **`IOServiceOpen`**.
- Τέλος, καλεί μια συνάρτηση με την **`IOConnectCallScalarMethod`**, υποδεικνύοντας τον selector 0 (ο selector είναι ο αριθμός που έχει εκχωρηθεί στη συνάρτηση που θέλετε να καλέσετε).

<details>
<summary>Παράδειγμα κλήσης selector ενός driver από τον χώρο χρήστη</summary>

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

Υπάρχουν **άλλες** συναρτήσεις που μπορούν να χρησιμοποιηθούν για την κλήση συναρτήσεων του IOKit, πέρα από την **`IOConnectCallScalarMethod`**, όπως οι **`IOConnectCallMethod`**, **`IOConnectCallStructMethod`**...

## <span class="translation-source-anchor" id="reversing-driver-entrypoint"></span>Ανάλυση με αντίστροφη μηχανική του σημείου εισόδου του driver

Θα μπορούσατε, για παράδειγμα, να τις αποκτήσετε από ένα [**είδωλο firmware (ipsw)**](macos-kernel-extensions.md#download). Στη συνέχεια, φορτώστε το στον decompiler της προτίμησής σας.

Θα μπορούσατε να ξεκινήσετε απομεταγλωττίζοντας τη συνάρτηση **`externalMethod`**, καθώς αυτή είναι η συνάρτηση του driver που θα λαμβάνει την κλήση και θα καλεί τη σωστή συνάρτηση:

<figure><img src="../../../images/image (1168).png" alt="" width="315"><figcaption></figcaption></figure>

<figure><img src="../../../images/image (1169).png" alt=""><figcaption></figcaption></figure>

Αυτή η απαίσια κλήση, μετά την αποκατάσταση του ονόματός της, σημαίνει:

```cpp
IOUserClient2022::dispatchExternalMethod(unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Σημειώστε ότι στον προηγούμενο ορισμό παραλείπεται η παράμετρος **`self`**, ενώ ο σωστός ορισμός θα ήταν:

```cpp
IOUserClient2022::dispatchExternalMethod(self, unsigned int, IOExternalMethodArgumentsOpaque*, IOExternalMethodDispatch2022 const*, unsigned long, OSObject*, void*)
```

Στην πραγματικότητα, μπορείτε να βρείτε τον ακριβή ορισμό στη διεύθυνση [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/Kernel/IOUserClient.cpp#L6388):

```cpp
IOUserClient2022::dispatchExternalMethod(uint32_t selector, IOExternalMethodArgumentsOpaque *arguments,
    const IOExternalMethodDispatch2022 dispatchArray[], size_t dispatchArrayCount,
    OSObject * target, void * reference)
```

Με αυτές τις πληροφορίες μπορείτε να ξαναγράψετε το Ctrl+Right -> `Edit function signature` και να ορίσετε τους γνωστούς τύπους:

<figure><img src="../../../images/image (1174).png" alt=""><figcaption></figcaption></figure>

Ο νέος απομεταγλωττισμένος κώδικας θα μοιάζει ως εξής:

<figure><img src="../../../images/image (1175).png" alt=""><figcaption></figcaption></figure>

Για το επόμενο βήμα πρέπει να έχουμε ορίσει τη δομή **`IOExternalMethodDispatch2022`**. Είναι ανοιχτού κώδικα στο [https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176](https://github.com/apple-oss-distributions/xnu/blob/1031c584a5e37aff177559b9f69dbd3c8c3fd30a/iokit/IOKit/IOUserClient.h#L168-L176), οπότε μπορείτε να την ορίσετε:

<figure><img src="../../../images/image (1170).png" alt=""><figcaption></figcaption></figure>

Τώρα, ακολουθώντας το `(IOExternalMethodDispatch2022 *)&sIOExternalMethodArray`, μπορείτε να δείτε πολλά δεδομένα:

<figure><img src="../../../images/image (1176).png" alt="" width="563"><figcaption></figcaption></figure>

Αλλάξτε τον τύπο δεδομένων σε **`IOExternalMethodDispatch2022:`**

<figure><img src="../../../images/image (1177).png" alt="" width="375"><figcaption></figcaption></figure>

μετά την αλλαγή:

<figure><img src="../../../images/image (1179).png" alt="" width="563"><figcaption></figcaption></figure>

Και, καθώς γνωρίζουμε πλέον ότι εκεί υπάρχει ένας **πίνακας 7 στοιχείων** (ελέγξτε τον τελικό απομεταγλωττισμένο κώδικα), κάντε κλικ για να δημιουργήσετε έναν πίνακα 7 στοιχείων:

<figure><img src="../../../images/image (1180).png" alt="" width="563"><figcaption></figcaption></figure>

Αφού δημιουργηθεί ο πίνακας, μπορείτε να δείτε όλες τις εξαγόμενες συναρτήσεις:

<figure><img src="../../../images/image (1181).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Αν θυμάστε, για να **καλέσουμε** μια **εξαγόμενη** συνάρτηση από τον χώρο χρήστη, δεν χρειάζεται να καλέσουμε το όνομα της συνάρτησης, αλλά τον **αριθμό selector**. Εδώ μπορείτε να δείτε ότι ο selector **0** αντιστοιχεί στη συνάρτηση **`initializeDecoder`**, ο selector **1** στη **`startDecoder`**, ο selector **2** στη **`initializeEncoder`**...

## <span class="translation-source-anchor" id="recent-iokit-attack-surface-20232025"></span>Πρόσφατη επιφάνεια επίθεσης του IOKit (2023–2025)

- **Καταγραφή πληκτρολογήσεων μέσω IOHIDFamily** – Το CVE-2024-27799 (14.5) έδειξε ότι ένας client `IOHIDSystem` με υπερβολικά χαλαρούς περιορισμούς μπορούσε να καταγράφει συμβάντα HID ακόμη και με ενεργή την ασφαλή εισαγωγή· βεβαιωθείτε ότι οι handlers `externalMethod` επιβάλλουν τον έλεγχο των entitlements, αντί να ελέγχουν μόνο τον τύπο του user client.<sup>[[2]](#references)</sup>
- **Αλλοίωση μνήμης στο IOGPUFamily** – Τα CVE-2024-44197 και CVE-2025-24257 διόρθωσαν εγγραφές εκτός ορίων (OOB) που μπορούσαν να προκληθούν από εφαρμογές σε sandbox οι οποίες περνούσαν κακοσχηματισμένα δεδομένα μεταβλητού μήκους σε GPU user clients· το συνηθισμένο σφάλμα είναι ο ανεπαρκής έλεγχος ορίων γύρω από τα ορίσματα `IOConnectCallStructMethod`.<sup>[[1]](#references)</sup>
- **Παρακολούθηση πληκτρολογήσεων μέσω παλαιότερων μηχανισμών** – Το CVE-2023-42891 (14.2) επιβεβαίωσε ότι οι HID user clients παραμένουν πιθανό διάνυσμα διαφυγής από sandbox· υποβάλετε σε fuzzing κάθε driver που εκθέτει ουρές πληκτρολογίου ή συμβάντων.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="quick-triage--fuzzing-tips"></span>Συμβουλές για γρήγορη διαλογή και fuzzing

- Απαριθμήστε όλες τις εξωτερικές μεθόδους ενός user client από τον χώρο χρήστη, ώστε να δώσετε αρχικά δεδομένα σε έναν fuzzer:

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

- Κατά το reverse engineering, προσέξτε τις μετρήσεις `IOExternalMethodDispatch2022`. Ένα συνηθισμένο μοτίβο σφαλμάτων σε πρόσφατα CVEs είναι η ασυμφωνία των `structureInputSize`/`structureOutputSize` με το πραγματικό μήκος του `copyin`, που οδηγεί σε πρόσβαση εκτός ορίων στο heap μέσα στο `IOConnectCallStructMethod`.
- Η δυνατότητα πρόσβασης από το sandbox εξακολουθεί να εξαρτάται από τα entitlements. Πριν αφιερώσετε χρόνο σε έναν στόχο, ελέγξτε αν επιτρέπεται η πρόσβαση του client από εφαρμογή τρίτου μέρους:

```bash
strings /System/Library/Extensions/IOHIDFamily.kext/Contents/MacOS/IOHIDFamily | \
  grep -E "^com\.apple\.(driver|private)"
```

- Για σφάλματα GPU/iomfb, η διαβίβαση υπερμεγέθων πινάκων μέσω του `IOConnectCallMethod` αρκεί συχνά για να προκαλέσει εσφαλμένο έλεγχο ορίων. Ελάχιστο πρόγραμμα δοκιμών (selector X) για την πρόκληση σύγχυσης μεγέθους:

```c
uint8_t buf[0x1000];
size_t outSz = sizeof(buf);
IOConnectCallStructMethod(conn, X, buf, sizeof(buf), buf, &outSz);
```



## <span class="translation-source-anchor" id="driverkit--user-space-drivers"></span>DriverKit — Οδηγοί στον χώρο χρήστη

### <span class="translation-source-anchor" id="driverkit-basics"></span>Βασικά στοιχεία του DriverKit

Το **DriverKit** είναι το αντικατάστατο των επεκτάσεων πυρήνα (kexts) της Apple στον χώρο χρήστη και παρουσιάστηκε στο macOS 10.15. Τα δυαδικά αρχεία DriverKit (πακέτα `.dext`) εκτελούνται ως διεργασίες στον χώρο χρήστη, αλλά επικοινωνούν απευθείας με τον πυρήνα μέσω μιας προνομιούχας διεπαφής IOKit.<sup>[[4]](#references)</sup>

Οι επεκτάσεις DriverKit διαχειρίζονται υλικό:
- Ελεγκτές και συσκευές **USB**
- Συσκευές **Thunderbolt** / PCIe
- Συσκευές **HID** (πληκτρολόγια, ποντίκια, χειριστήρια παιχνιδιών)
- Υλικό **ήχου**
- Διεπαφές **δικτύου**
- Συσκευές **σειριακής επικοινωνίας** και **αποθήκευσης μπλοκ**

Σε αντίθεση με τα kexts (που απαιτούσαν εκκίνηση με απενεργοποιημένο SIP ή notarization), οι επεκτάσεις DriverKit εγκαθίστανται μέσω του `SystemExtensions.framework` και απαιτούν μόνο **εφάπαξ έγκριση από τον χρήστη**.<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="discovery--enumeration"></span>Εντοπισμός και απαρίθμηση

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
> Τα εκτελέσιμα DriverKit διαθέτουν **άμεσο κανάλι επικοινωνίας με τον πυρήνα**. Η αποστολή κακοσχηματισμένων μηνυμάτων μέσω αυτού του καναλιού μπορεί να ενεργοποιήσει ευπάθειες του πυρήνα. Κάθε driver καταχωρίζει συγκεκριμένες κλάσεις user-client, ενώ κακοσχηματισμένες κλήσεις `IOConnectCallMethod` μπορούν να προκαλέσουν αλλοίωση της μνήμης του πυρήνα.

**Επιφάνεια επίθεσης:**
1. **Fuzzing μηνυμάτων IOKit προς τον πυρήνα** — Κάθε user-client του DriverKit εκθέτει selectors που μπορούν να κληθούν από τον χώρο χρήστη. Κακοσχηματισμένα ορίσματα ενεργοποιούν σφάλματα του πυρήνα.
2. **Πλαστογράφηση συσκευής USB** — Ένα παραβιασμένο εκτελέσιμο USB DriverKit μπορεί να παρουσιάσει ένα κακόβουλο προφίλ συσκευής USB (π.χ. να προσομοιώσει πληκτρολόγιο για εισαγωγή εντολών μέσω HID).
3. **Επιθέσεις DMA** — Οι επεκτάσεις PCIe/Thunderbolt DriverKit ενδέχεται να έχουν πρόσβαση μέσω DMA στη φυσική μνήμη.
4. **Εμμονή** — Μόλις εγκατασταθούν ως επεκτάσεις συστήματος, τα εκτελέσιμα DriverKit παραμένουν εγκατεστημένα μετά από επανεκκινήσεις και ενημερώσεις της εφαρμογής.

### <span class="translation-source-anchor" id="driverkit-iokit-user-client-fuzzing"></span>Fuzzing user-client του DriverKit IOKit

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
| CVE-2021-30838 | Σύγχυση τύπων σε user-client του IOKit σε οδηγούς γραφικών |
| CVE-2024-44197 | Εγγραφή εκτός ορίων στο IOGPUFamily μέσω κακοσχηματισμένων ορισμάτων του DriverKit |

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Ενημερώσεις ασφαλείας της Apple – macOS Sequoia 15.1 / Sonoma 14.7.1 (IOGPUFamily)](https://support.apple.com/en-us/121564)
- [2] [Rapid7 – Σύνοψη του CVE-2024-27799 στο IOHIDFamily](https://www.rapid7.com/db/vulnerabilities/apple-osx-iohidfamily-cve-2024-27799/)
- [3] [Ενημερώσεις ασφαλείας της Apple - macOS Sonoma 14.2 (CVE-2023-42891 IOKit)](https://support.apple.com/en-us/120879)
- [4] [Apple Developer — DriverKit](https://developer.apple.com/documentation/driverkit)
- [5] [Apple Developer — Επεκτάσεις συστήματος](https://developer.apple.com/documentation/systemextensions)

{{#include ../../../banners/hacktricks-training.md}}
