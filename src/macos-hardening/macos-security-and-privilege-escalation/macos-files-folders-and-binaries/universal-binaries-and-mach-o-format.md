# <span class="translation-source-anchor" id="macos-universal-binaries--mach-o-format"></span>Καθολικά δυαδικά αρχεία macOS και μορφή Mach-O

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το macOS χρησιμοποιεί τη μορφή εκτελέσιμων αρχείων **Mach-O** . Ένα **καθολικό** ή fat δυαδικό αρχείο περιέχει πολλαπλά τμήματα Mach-O, ειδικά για κάθε αρχιτεκτονική, σε ένα αρχείο. Οι κεφαλίδες ανοιχτού κώδικα της Apple `fat.h` και `loader.h` ορίζουν τις δομές και τις σταθερές που περιγράφονται σε αυτήν τη σελίδα. <sup>[[5]](#references)</sup>

Μια εικόνα Mach-O αποτελείται από:

- Κεφαλίδα
- Εντολές φόρτωσης
- Δεδομένα

![https://alexdremov.me/content/images/2022/10/6XLCD.gif](<../../../images/image (470).png>)

## <span class="translation-source-anchor" id="fat-header"></span>Κεφαλίδα fat

Αναζητήστε το αρχείο με: `mdfind fat.h | grep -i mach-o | grep -E "fat.h$"`

<pre class="language-c"><code class="lang-c"><strong>#define FAT_MAGIC	0xcafebabe
</strong><strong>#define FAT_CIGAM	0xbebafeca	/* NXSwapLong(FAT_MAGIC) */
</strong>
struct fat_header {
<strong>	uint32_t	magic;		/* FAT_MAGIC or FAT_MAGIC_64 */
</strong><strong>	uint32_t	nfat_arch;	/* number of structs that follow */
</strong>};

struct fat_arch {
	cpu_type_t	cputype;	/* cpu specifier (int) */
	cpu_subtype_t	cpusubtype;	/* machine specifier (int) */
	uint32_t	offset;		/* file offset to this object file */
	uint32_t	size;		/* size of this object file */
	uint32_t	align;		/* alignment as a power of 2 */
};
</code></pre>

Η κεφαλίδα περιέχει τα byte **magic** , ακολουθούμενα από τον **αριθμό** των **αρχιτεκτονικών** που **περιέχει** το αρχείο (`nfat_arch`), και κάθε αρχιτεκτονική έχει μια δομή `fat_arch`.

Ελέγξτε το με:

<pre class="language-shell-session"><code class="lang-shell-session">% file /bin/ls
/bin/ls: Mach-O universal binary with 2 architectures: [x86_64:Mach-O 64-bit executable x86_64] [arm64e:Mach-O 64-bit executable arm64e]
/bin/ls (for architecture x86_64):	Mach-O 64-bit executable x86_64
/bin/ls (for architecture arm64e):	Mach-O 64-bit executable arm64e

% otool -f -v /bin/ls
Fat headers
fat_magic FAT_MAGIC
<strong>nfat_arch 2
</strong><strong>architecture x86_64
</strong>    cputype CPU_TYPE_X86_64
    cpusubtype CPU_SUBTYPE_X86_64_ALL
    capabilities 0x0
<strong>    offset 16384
</strong><strong>    size 72896
</strong>    align 2^14 (16384)
<strong>architecture arm64e
</strong>    cputype CPU_TYPE_ARM64
    cpusubtype CPU_SUBTYPE_ARM64E
    capabilities PTR_AUTH_VERSION USERSPACE 0
<strong>    offset 98304
</strong><strong>    size 88816
</strong>    align 2^14 (16384)
</code></pre>

ή χρησιμοποιώντας το εργαλείο [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1094).png" alt=""><figcaption></figcaption></figure>

Όπως ίσως σκέφτεστε, συνήθως ένα καθολικό δυαδικό αρχείο που έχει μεταγλωττιστεί για 2 αρχιτεκτονικές **έχει διπλάσιο μέγεθος** από ένα που έχει μεταγλωττιστεί μόνο για 1 αρχιτεκτονική.

> [!TIP]
> Κατά την αρχική αξιολόγηση κακόβουλου λογισμικού ή ύποπτων εφαρμογών, μην αρκεστείτε στην αρχιτεκτονική που το `file` χαρακτηρίζει «καλύτερη». Ένα καθολικό δυαδικό αρχείο μπορεί να κρύβει διαφορετικές εισαγωγές, εντολές φόρτωσης ή μεταδεδομένα μεταγλωττιστή σε κάθε τμήμα, οπότε πρώτα απαριθμήστε **όλα** τα τμήματα και έπειτα εξετάστε τα ανεξάρτητα:

```bash
BIN=/path/to/bin
lipo -archs "$BIN"
for A in $(lipo -archs "$BIN"); do
  lipo -thin "$A" "$BIN" -output "/tmp/$(basename "$BIN").$A"
  otool -hv "/tmp/$(basename "$BIN").$A"
  otool -l "/tmp/$(basename "$BIN").$A" | egrep 'LC_BUILD_VERSION|LC_LOAD_DYLIB|LC_RPATH|LC_DYLD_CHAINED_FIXUPS|LC_CODE_SIGNATURE'
done
```

Τα πρόσφατα SDK του macOS παρέχουν επίσης τις συναρτήσεις `macho_for_each_slice()` και `macho_best_slice()` στο `<mach-o/utils.h>`. Σε Apple Silicon, πριν από το macOS 15, η `macho_best_slice()` μπορούσε να επιστρέψει εσφαλμένα `EBADARCH` για ένα εκτελέσιμο δυαδικό αρχείο τρίτου κατασκευαστή `arm64`· το API διορθώθηκε στο macOS 15. Χρησιμοποιήστε την `macho_for_each_slice()` ή την `lipo -archs` για να καταγράψετε όλα τα τμήματα, αντί να θεωρείτε ότι μια αποτυχημένη αναζήτηση του καλύτερου τμήματος αποδεικνύει πως κανένα τμήμα δεν μπορεί να εκτελεστεί.<sup>[[1]](#references)[[7]](#references)</sup>

### <span class="translation-source-anchor" id="compare-code-signatures-across-slices"></span>Σύγκριση υπογραφών κώδικα μεταξύ τμημάτων

Κάθε αρχιτεκτονική σε ένα καθολικό δυαδικό αρχείο έχει το δικό της CodeDirectory και CDHash. Κατά τον έλεγχο ενός υπογεγραμμένου εκτελέσιμου αρχείου ή ενός προνομιούχου βοηθητικού προγράμματος, εξετάστε την **υπογραφή κάθε τμήματος**. Ένα διαφορετικό CDHash είναι φυσιολογικό· συγκρίνετε την ταυτότητα υπογραφής, τις σημαίες του CodeDirectory και τα δικαιώματα entitlements.<sup>[[8]](#references)</sup>

Για πολιτικές που αντιστοιχίζουν CDHash, κάθε κατακερματισμός προσδιορίζει μόνο μία διαδρομή εκτέλεσης συγκεκριμένης αρχιτεκτονικής. Η Apple συνιστά την απαρίθμηση των τμημάτων και τη χρήση της εντολής `codesign --arch` για την εξέταση καθενός.<sup>[[9]](#references)</sup>

```bash
BIN=/path/to/executable
for A in $(lipo -archs "$BIN"); do
  printf "\n== %s ==\n" "$A"
  codesign -dvvv --arch "$A" "$BIN" 2>&1
  codesign -d --entitlements - --arch "$A" "$BIN"
done
```

Για λεπτομέρειες σχετικά με τη δομή και την επικύρωση της υπογραφής, δείτε την ενότητα [Υπογραφή κώδικα στο macOS](../macos-security-protections/macos-code-signing.md).

## <span class="translation-source-anchor" id="mach-o-header"></span>**Κεφαλίδα Mach-O**

Η κεφαλίδα περιέχει βασικές πληροφορίες για το αρχείο, όπως byte magic για την αναγνώρισή του ως αρχείου Mach-O και πληροφορίες σχετικά με την αρχιτεκτονική-στόχο. Μπορείτε να τη βρείτε στο: `mdfind loader.h | grep -i mach-o | grep -E "loader.h$"`

```c
#define	MH_MAGIC	0xfeedface	/* the mach magic number */
#define MH_CIGAM	0xcefaedfe	/* NXSwapInt(MH_MAGIC) */
struct mach_header {
	uint32_t	magic;		/* mach magic number identifier */
	cpu_type_t	cputype;	/* cpu specifier (e.g. I386) */
	cpu_subtype_t	cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file (usage and alignment for the file) */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
};

#define MH_MAGIC_64 0xfeedfacf /* the 64-bit mach magic number */
#define MH_CIGAM_64 0xcffaedfe /* NXSwapInt(MH_MAGIC_64) */
struct mach_header_64 {
	uint32_t	magic;		/* mach magic number identifier */
	int32_t		cputype;	/* cpu specifier */
	int32_t		cpusubtype;	/* machine specifier */
	uint32_t	filetype;	/* type of file */
	uint32_t	ncmds;		/* number of load commands */
	uint32_t	sizeofcmds;	/* the size of all the load commands */
	uint32_t	flags;		/* flags */
	uint32_t	reserved;	/* reserved */
};
```

### <span class="translation-source-anchor" id="mach-o-file-types"></span>Τύποι αρχείων Mach-O

Υπάρχουν διάφοροι τύποι αρχείων, τους οποίους μπορείτε να βρείτε ορισμένους στον [**πηγαίο κώδικα, για παράδειγμα εδώ**](https://opensource.apple.com/source/xnu/xnu-2050.18.24/EXTERNAL_HEADERS/mach-o/loader.h). Οι σημαντικότεροι είναι:

- `MH_OBJECT`: Αρχείο αντικειμένου με δυνατότητα μετακίνησης (ενδιάμεσα προϊόντα της μεταγλώττισης, όχι ακόμη εκτελέσιμα).
- `MH_EXECUTE`: Εκτελέσιμα αρχεία.
- `MH_FVMLIB`: Αρχείο βιβλιοθήκης σταθερής εικονικής μνήμης.
- `MH_CORE`: Αποτυπώματα μνήμης κώδικα.
- `MH_PRELOAD`: Προφορτωμένο εκτελέσιμο αρχείο (δεν υποστηρίζεται πλέον στο XNU).
- `MH_DYLIB`: Δυναμικές βιβλιοθήκες.
- `MH_DYLINKER`: Δυναμικός σύνδεσμος.
- `MH_BUNDLE`: «Αρχεία προσθέτων». Δημιουργούνται με τη χρήση του -bundle στο gcc και φορτώνονται ρητά από το `NSBundle` ή το `dlopen`.
- `MH_DSYM`: Συνοδευτικό αρχείο `.dSYM` (αρχείο με σύμβολα για αποσφαλμάτωση).
- `MH_KEXT_BUNDLE`: Επεκτάσεις πυρήνα.

```bash
# Checking the mac header of a binary
otool -arch arm64e -hv /bin/ls
Mach header
      magic  cputype cpusubtype  caps    filetype ncmds sizeofcmds      flags
MH_MAGIC_64    ARM64          E USR00     EXECUTE    19       1728   NOUNDEFS DYLDLINK TWOLEVEL PIE
```

Ή με τη χρήση του [Mach-O View](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1133).png" alt=""><figcaption></figcaption></figure>

## <span class="translation-source-anchor" id="mach-o-flags"></span>**Σημαίες Mach-O**

Ο πηγαίος κώδικας ορίζει επίσης διάφορες σημαίες που είναι χρήσιμες για τη φόρτωση βιβλιοθηκών:

- `MH_NOUNDEFS`: Δεν υπάρχουν μη ορισμένες αναφορές (πλήρως συνδεδεμένο).
- `MH_DYLDLINK`: Σύνδεση Dyld.
- `MH_PREBOUND`: Οι δυναμικές αναφορές είναι προκαθορισμένες.
- `MH_SPLIT_SEGS`: Το αρχείο διαχωρίζει τμήματα μόνο για ανάγνωση και για ανάγνωση/εγγραφή.
- `MH_WEAK_DEFINES`: Το δυαδικό αρχείο περιέχει ασθενώς ορισμένα σύμβολα.
- `MH_BINDS_TO_WEAK`: Το δυαδικό αρχείο χρησιμοποιεί ασθενή σύμβολα.
- `MH_ALLOW_STACK_EXECUTION`: Να επιτρέπεται η εκτέλεση της στοίβας.
- `MH_NO_REEXPORTED_DYLIBS`: Η βιβλιοθήκη δεν έχει εντολές LC_REEXPORT.
- `MH_PIE`: Εκτελέσιμο αρχείο ανεξάρτητο από τη θέση.
- `MH_HAS_TLV_DESCRIPTORS`: Υπάρχει ενότητα με τοπικές μεταβλητές νημάτων.
- `MH_NO_HEAP_EXECUTION`: Δεν επιτρέπεται εκτέλεση σε σελίδες σωρού/δεδομένων
- `MH_HAS_OBJC`: Το δυαδικό αρχείο περιέχει ενότητες Objective-C
- `MH_SIM_SUPPORT`: Υποστήριξη προσομοιωτή
- `MH_DYLIB_IN_CACHE`: Χρησιμοποιείται σε dylib/frameworks στην κοινόχρηστη cache βιβλιοθηκών.

## <span class="translation-source-anchor" id="mach-o-load-commands"></span>**Εντολές φόρτωσης Mach-O**

Εδώ καθορίζεται η **διάταξη του αρχείου στη μνήμη** , με λεπτομέρειες για τη **θέση του πίνακα συμβόλων**, το πλαίσιο του κύριου νήματος κατά την έναρξη της εκτέλεσης και τις απαιτούμενες **κοινόχρηστες βιβλιοθήκες**. Παρέχονται οδηγίες στον δυναμικό φορτωτή **(dyld)** για τη διαδικασία φόρτωσης του δυαδικού αρχείου στη μνήμη.

Το χρησιμοποιεί τη δομή **load_command** , που ορίζεται στο προαναφερθέν **`loader.h`**:

```objectivec
struct load_command {
        uint32_t cmd;           /* type of load command */
        uint32_t cmdsize;       /* total size of command in bytes */
};
```

Υπάρχουν περίπου **50 διαφορετικοί τύποι εντολών φόρτωσης** , τους οποίους το σύστημα χειρίζεται διαφορετικά. Οι συνηθέστεροι είναι οι εξής: `LC_SEGMENT_64`, `LC_LOAD_DYLINKER`, `LC_MAIN`, `LC_LOAD_DYLIB` και `LC_CODE_SIGNATURE`.

### **LC_SEGMENT/LC_SEGMENT_64**

> [!TIP]
> Βασικά, αυτός ο τύπος εντολής φόρτωσης καθορίζει **πώς φορτώνονται τα \_\_TEXT** (εκτελέσιμος κώδικας) **και τα \_\_DATA** (δεδομένα για τη διεργασία) **τμήματα** σύμφωνα με τα **offset που υποδεικνύονται στην ενότητα Data** κατά την εκτέλεση του δυαδικού αρχείου.

Αυτές οι εντολές **ορίζουν τμήματα** που **αντιστοιχίζονται** στον **χώρο εικονικής μνήμης** μιας διεργασίας κατά την εκτέλεσή της.

Υπάρχουν **διαφορετικοί τύποι** τμημάτων, όπως το τμήμα **\_\_TEXT** , το οποίο περιέχει τον εκτελέσιμο κώδικα ενός προγράμματος, και το τμήμα **\_\_DATA** , το οποίο περιέχει δεδομένα που χρησιμοποιούνται από τη διεργασία. Αυτά τα **τμήματα βρίσκονται στην ενότητα δεδομένων** του αρχείου Mach-O.

**Κάθε τμήμα** μπορεί να **διαιρεθεί** περαιτέρω σε πολλές **ενότητες**. Η **δομή της εντολής φόρτωσης** περιέχει **πληροφορίες** σχετικά με **αυτές τις ενότητες** εντός του αντίστοιχου τμήματος.

Στην αρχή, στην κεφαλίδα, βρίσκετε την **κεφαλίδα τμήματος**:

<pre class="language-c"><code class="lang-c">struct segment_command_64 { /* for 64-bit architectures */
	uint32_t	cmd;		/* LC_SEGMENT_64 */
	uint32_t	cmdsize;	/* includes sizeof section_64 structs */
	char		segname[16];	/* segment name */
	uint64_t	vmaddr;		/* memory address of this segment */
	uint64_t	vmsize;		/* memory size of this segment */
	uint64_t	fileoff;	/* file offset of this segment */
	uint64_t	filesize;	/* amount to map from the file */
	int32_t		maxprot;	/* maximum VM protection */
	int32_t		initprot;	/* initial VM protection */
<strong>	uint32_t	nsects;		/* number of sections in segment */
</strong>	uint32_t	flags;		/* flags */
};
</code></pre>

Παράδειγμα κεφαλίδας τμήματος:

<figure><img src="../../../images/image (1126).png" alt=""><figcaption></figcaption></figure>

Αυτή η κεφαλίδα ορίζει τον **αριθμό των ενοτήτων των οποίων οι κεφαλίδες ακολουθούν** :

```c
struct section_64 { /* for 64-bit architectures */
	char		sectname[16];	/* name of this section */
	char		segname[16];	/* segment this section goes in */
	uint64_t	addr;		/* memory address of this section */
	uint64_t	size;		/* size in bytes of this section */
	uint32_t	offset;		/* file offset of this section */
	uint32_t	align;		/* section alignment (power of 2) */
	uint32_t	reloff;		/* file offset of relocation entries */
	uint32_t	nreloc;		/* number of relocation entries */
	uint32_t	flags;		/* flags (section type and attributes)*/
	uint32_t	reserved1;	/* reserved (for offset or index) */
	uint32_t	reserved2;	/* reserved (for count or sizeof) */
	uint32_t	reserved3;	/* reserved */
};
```

Παράδειγμα **κεφαλίδας ενότητας**:

<figure><img src="../../../images/image (1108).png" alt=""><figcaption></figcaption></figure>

Αν **προσθέσετε** το **offset της ενότητας** (0x37DC) + το **offset** όπου **ξεκινά η αρχιτεκτονική**, στην προκειμένη περίπτωση `0x18000` --> `0x37DC + 0x18000 = 0x1B7DC`

<figure><img src="../../../images/image (701).png" alt=""><figcaption></figcaption></figure>

Είναι επίσης δυνατό να λάβετε **πληροφορίες κεφαλίδων** από τη **γραμμή εντολών** με:

```bash
otool -lv /bin/ls
```

Συνήθη τμήματα που φορτώνονται με αυτήν την εντολή:

- **`__PAGEZERO`:** Δίνει εντολή στον πυρήνα να **αντιστοιχίσει** τη **διεύθυνση μηδέν** , ώστε να **μην είναι δυνατή η ανάγνωση, η εγγραφή ή η εκτέλεσή της**. Οι μεταβλητές maxprot και minprot στη δομή ορίζονται σε μηδέν, ώστε να υποδεικνύουν ότι **δεν υπάρχουν δικαιώματα ανάγνωσης-εγγραφής-εκτέλεσης σε αυτήν τη σελίδα**.
  - Αυτή η κατανομή είναι σημαντική για τον **μετριασμό ευπαθειών αποαναφοράς δεικτών NULL**. Αυτό συμβαίνει επειδή το XNU επιβάλλει μια προστατευμένη μηδενική σελίδα, διασφαλίζοντας ότι η πρώτη σελίδα μνήμης (μόνο η πρώτη) δεν είναι προσβάσιμη (εκτός από το i386). Ένα δυαδικό αρχείο θα μπορούσε να εκπληρώσει αυτήν την απαίτηση δημιουργώντας ένα μικρό \_\_PAGEZERO (με χρήση του `-pagezero_size`) που καλύπτει τα πρώτα 4k και αφήνοντας την υπόλοιπη μνήμη των 32 bit προσβάσιμη τόσο σε λειτουργία χρήστη όσο και σε λειτουργία πυρήνα.
- **`__TEXT`**: Περιέχει **εκτελέσιμο** **κώδικα** με δικαιώματα **ανάγνωσης** και **εκτέλεσης** (χωρίς δικαίωμα εγγραφής). Συνήθεις ενότητες αυτού του τμήματος:
  - `__text`: Μεταγλωττισμένος δυαδικός κώδικας
  - `__const`: Σταθερά δεδομένα (μόνο για ανάγνωση)
  - `__[c/u/os_log]string`: Συμβολοσειρές σταθερών C, Unicode ή αρχείων καταγραφής os
  - `__stubs` και `__stubs_helper`: Συμμετέχουν στη διαδικασία φόρτωσης δυναμικών βιβλιοθηκών
  - `__unwind_info`: Δεδομένα αποτύλιξης στοίβας.
  - Σημειώστε ότι όλο αυτό το περιεχόμενο είναι υπογεγραμμένο, αλλά και επισημασμένο ως εκτελέσιμο (δημιουργώντας περισσότερες δυνατότητες εκμετάλλευσης ενοτήτων που δεν χρειάζονται απαραίτητα αυτό το προνόμιο, όπως οι ενότητες που προορίζονται για συμβολοσειρές).
- **`__DATA`**: Περιέχει δεδομένα που είναι **αναγνώσιμα** και **εγγράψιμα** (χωρίς δικαίωμα εκτέλεσης).
  - `__got:` Πίνακας καθολικών μετατοπίσεων
  - `__nl_symbol_ptr`: Δείκτης μη τεμπέλικου συμβόλου (σύνδεση κατά τη φόρτωση)
  - `__la_symbol_ptr`: Δείκτης τεμπέλικου συμβόλου (σύνδεση κατά τη χρήση)
  - `__const`: Θα έπρεπε να περιέχει δεδομένα μόνο για ανάγνωση (όχι στην πράξη)
  - `__cfstring`: Συμβολοσειρές CoreFoundation
  - `__data`: Καθολικές μεταβλητές (που έχουν αρχικοποιηθεί)
  - `__bss`: Στατικές μεταβλητές (που δεν έχουν αρχικοποιηθεί)
  - `__objc_*` (\_\_objc_classlist, \_\_objc_protolist κ.λπ.): Πληροφορίες που χρησιμοποιούνται από το περιβάλλον εκτέλεσης Objective-C
- **`__DATA_CONST`**: Δεν είναι εγγυημένο ότι το \_\_DATA.\_\_const είναι σταθερό (δικαιώματα εγγραφής), ούτε και άλλοι δείκτες ή ο GOT. Αυτή η ενότητα καθιστά τα `__const`, ορισμένους αρχικοποιητές και τον πίνακα GOT (μετά την επίλυση) **μόνο για ανάγνωση** χρησιμοποιώντας το `mprotect`.
- **`__AUTH` / `__AUTH_CONST`**: Συνήθεις σε πρόσφατα δυαδικά αρχεία Apple Silicon. Αυτά τα τμήματα περιέχουν δείκτες που πρέπει να πιστοποιούνται κατά τη φόρτωση ή τη χρήση (για παράδειγμα `__auth_got`). Αν κάποιο τέχνασμα επαναδέσμευσης, hook ή επιδιόρθωσης εισαγωγών ελέγχει μόνο τις παλιές ενότητες `__got` / `__la_symbol_ptr`, μπορεί να μην εντοπίσει τις πραγματικές θέσεις κλήσεων σε σύγχρονα δυαδικά αρχεία `arm64e`. Για περισσότερες λεπτομέρειες σχετικά με αυτές τις ενότητες, δείτε [αυτή τη σελίδα](../macos-apps-inspecting-debugging-and-fuzzing/objects-in-memory.md).
- **`__LINKEDIT`**: Περιέχει πληροφορίες για τον συνδέτη (dyld), όπως καταχωρίσεις στον πίνακα συμβόλων, συμβολοσειρών και επανατοποθετήσεων. Είναι ένα γενικό δοχείο για περιεχόμενο που δεν βρίσκεται ούτε στο `__TEXT` ούτε στο `__DATA`, ενώ το περιεχόμενό του περιγράφεται σε άλλες εντολές φόρτωσης.
  - Πληροφορίες dyld: επανατοποθέτηση, opcodes για μη τεμπέλικη/τεμπέλικη/ασθενή σύνδεση και πληροφορίες εξαγωγών
  - Αρχές συναρτήσεων: Πίνακας διευθύνσεων έναρξης συναρτήσεων
  - Δεδομένα στον κώδικα: Νησίδες δεδομένων στο \_\_text
  - Πίνακας συμβόλων: Σύμβολα στο δυαδικό αρχείο
  - Πίνακας έμμεσων συμβόλων: Σύμβολα δεικτών/stub
  - Πίνακας συμβολοσειρών
  - Υπογραφή κώδικα
- **`__OBJC`**: Περιέχει πληροφορίες που χρησιμοποιούνται από το περιβάλλον εκτέλεσης Objective-C. Αυτές οι πληροφορίες μπορεί, ωστόσο, να βρίσκονται και στο τμήμα \_\_DATA, μέσα σε διάφορες ενότητες \_\_objc\_\*.
- **`__RESTRICT`**: Τμήμα χωρίς περιεχόμενο, με μία μόνο ενότητα που ονομάζεται **`__restrict`** (επίσης κενή), η οποία διασφαλίζει ότι κατά την εκτέλεση του δυαδικού αρχείου θα αγνοούνται οι μεταβλητές περιβάλλοντος DYLD.

Όπως είδαμε στον κώδικα, **τα τμήματα υποστηρίζουν επίσης σημαίες** (αν και δεν χρησιμοποιούνται ιδιαίτερα):

- `SG_HIGHVM`: Μόνο για τον πυρήνα (δεν χρησιμοποιείται)
- `SG_FVMLIB`: Δεν χρησιμοποιείται
- `SG_NORELOC`: Το τμήμα δεν έχει επανατοποθετήσεις
- `SG_PROTECTED_VERSION_1`: Κρυπτογράφηση. Χρησιμοποιείται, για παράδειγμα, από το Finder για την κρυπτογράφηση του τμήματος κειμένου `__TEXT`.

### **`LC_UNIXTHREAD/LC_MAIN`**

**`LC_MAIN`** περιέχει το σημείο εισόδου στο **χαρακτηριστικό entryoff.** Κατά τη φόρτωση, το **dyld** απλώς **προσθέτει** αυτή την τιμή στη **βάση του δυαδικού αρχείου** (στη μνήμη), και έπειτα **μεταβαίνει** σε αυτή την εντολή για να ξεκινήσει η εκτέλεση του κώδικα του δυαδικού αρχείου.

**`LC_UNIXTHREAD`** περιέχει τις τιμές που πρέπει να έχουν οι καταχωρητές κατά την εκκίνηση του κύριου νήματος. Αυτό έχει ήδη καταργηθεί, αλλά το **`dyld`** εξακολουθεί να το χρησιμοποιεί. Μπορείτε να δείτε τις τιμές που ορίζονται στους καταχωρητές με αυτόν τον τρόπο:

```bash
otool -l /usr/lib/dyld
[...]
Load command 13
        cmd LC_UNIXTHREAD
    cmdsize 288
     flavor ARM_THREAD_STATE64
      count ARM_THREAD_STATE64_COUNT
	    x0  0x0000000000000000 x1  0x0000000000000000 x2  0x0000000000000000
	    x3  0x0000000000000000 x4  0x0000000000000000 x5  0x0000000000000000
	    x6  0x0000000000000000 x7  0x0000000000000000 x8  0x0000000000000000
	    x9  0x0000000000000000 x10 0x0000000000000000 x11 0x0000000000000000
	    x12 0x0000000000000000 x13 0x0000000000000000 x14 0x0000000000000000
	    x15 0x0000000000000000 x16 0x0000000000000000 x17 0x0000000000000000
	    x18 0x0000000000000000 x19 0x0000000000000000 x20 0x0000000000000000
	    x21 0x0000000000000000 x22 0x0000000000000000 x23 0x0000000000000000
	    x24 0x0000000000000000 x25 0x0000000000000000 x26 0x0000000000000000
	    x27 0x0000000000000000 x28 0x0000000000000000  fp 0x0000000000000000
	     lr 0x0000000000000000 sp  0x0000000000000000  pc 0x0000000000004b70
	   cpsr 0x00000000

[...]
```

### **`LC_CODE_SIGNATURE`**

{{#ref}}
../../../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/mach-o-entitlements-and-ipsw-indexing.md
{{#endref}}


Περιέχει πληροφορίες σχετικά με την **υπογραφή κώδικα του αρχείου Mach-O**. Περιέχει μόνο μια **μετατόπιση** που **δείχνει** στο **blob υπογραφής**. Συνήθως βρίσκεται στο τέλος του αρχείου.\
Μπορείτε να βρείτε περισσότερες πληροφορίες σχετικά με αυτήν την ενότητα σε [**αυτήν την ανάρτηση ιστολογίου**](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/) και [**αυτό το gist**](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4).<sup>[[3]](#references)</sup><sup>[[4]](#references)</sup>

### **`LC_ENCRYPTION_INFO[_64]`**

Υποστήριξη για κρυπτογράφηση δυαδικών αρχείων. Ωστόσο, φυσικά, αν ένας εισβολέας καταφέρει να παραβιάσει τη διεργασία, θα μπορεί να αποτυπώσει τη μνήμη χωρίς κρυπτογράφηση.

### **`LC_LOAD_DYLINKER`**

Περιέχει τη **διαδρομή προς το εκτελέσιμο αρχείο του δυναμικού συνδέτη** , το οποίο αντιστοιχίζει τις κοινόχρηστες βιβλιοθήκες στον χώρο διευθύνσεων της διεργασίας. Η **τιμή ορίζεται πάντα σε `/usr/lib/dyld`**. Είναι σημαντικό να σημειωθεί ότι στο macOS, η αντιστοίχιση dylib γίνεται σε **λειτουργία χρήστη**, όχι σε λειτουργία πυρήνα.

### **`LC_IDENT`**

Παρωχημένο, αλλά όταν ρυθμιστεί ώστε να δημιουργεί αποτυπώματα σε περίπτωση πανικού, δημιουργείται ένα Mach-O core dump και η έκδοση του πυρήνα ορίζεται στην εντολή `LC_IDENT`.

### **`LC_UUID`**

Τυχαίο UUID. Δεν είναι χρήσιμο από μόνο του για κάτι, αλλά το XNU το αποθηκεύει στην κρυφή μνήμη μαζί με τις υπόλοιπες πληροφορίες της διεργασίας. Μπορεί να χρησιμοποιηθεί σε αναφορές σφαλμάτων.

### **`LC_BUILD_VERSION`**

Τα σύγχρονα δυαδικά αρχεία συνήθως περιλαμβάνουν αυτήν την εντολή για να δηλώσουν την **πλατφόρμα-στόχο**, την **ελάχιστη έκδοση λειτουργικού συστήματος**, την **έκδοση SDK** και, προαιρετικά, τις **εκδόσεις των εργαλείων** που χρησιμοποιήθηκαν για τη δημιουργία αυτού του τμήματος. Από την οπτική της ανάλυσης και της αντίστροφης μηχανικής, αυτό είναι πολύ χρήσιμο για να προσδιορίσετε πώς δημιουργήθηκε ένα δείγμα και να εντοπίσετε γρήγορα ασυνήθιστα καθολικά δυαδικά αρχεία, όπου ένα τμήμα μεταγλωττίστηκε με διαφορετικό SDK ή διαφορετικό στόχο ανάπτυξης. Τα παλαιότερα δυαδικά αρχεία μπορεί να εξακολουθούν να χρησιμοποιούν το `LC_VERSION_MIN_*`.

```bash
vtool -show-build /bin/ls
otool -l /bin/ls | grep -A 8 LC_BUILD_VERSION
```

### **`LC_DYLD_ENVIRONMENT`**

Επιτρέπει τον καθορισμό μεταβλητών περιβάλλοντος για το dyld πριν από την εκτέλεση της διεργασίας. Αυτό μπορεί να είναι πολύ επικίνδυνο, καθώς μπορεί να επιτρέψει την εκτέλεση αυθαίρετου κώδικα μέσα στη διεργασία. Γι' αυτό, αυτή η εντολή φόρτωσης χρησιμοποιείται μόνο σε εκδόσεις του dyld που έχουν μεταγλωττιστεί με το `#define SUPPORT_LC_DYLD_ENVIRONMENT` και περιορίζει περαιτέρω την επεξεργασία μόνο σε μεταβλητές της μορφής `DYLD_..._PATH` που καθορίζουν διαδρομές φόρτωσης.

### <span class="translation-source-anchor" id="lc_dyld_exports_trie-and-lc_dyld_chained_fixups"></span>**`LC_DYLD_EXPORTS_TRIE` και `LC_DYLD_CHAINED_FIXUPS`**

Οι πρόσφατες αλυσίδες εργαλείων αποθηκεύουν συχνά τα μεταδεδομένα εξαγωγής/δέσμευσης/αναπροσαρμογής σε αυτές τις εντολές, αντί να βασίζονται αποκλειστικά στους παλαιότερους κωδικούς λειτουργίας `LC_DYLD_INFO[_ONLY]`. Και οι δύο είναι εγγραφές `linkedit_data_command` που δείχνουν σε μια θέση μέσα στο **`__LINKEDIT`**:

- **`LC_DYLD_EXPORTS_TRIE`**: Συμπαγές trie με τα σύμβολα που εξάγονται από την εικόνα.
- **`LC_DYLD_CHAINED_FIXUPS`**: Αλυσίδες διορθώσεων ανά τμήμα, τις οποίες χρησιμοποιεί το dyld για την εφαρμογή αναπροσαρμογών και δεσμεύσεων. Στο Apple Silicon, εδώ θα συναντήσετε επίσης πολλές σύγχρονες διορθώσεις αυθεντικοποιημένων δεικτών.

Αυτά τα μεταδεδομένα είναι πολύ χρήσιμα κατά την ανακατασκευή εισαγωγών/εξαγωγών, την κατανόηση του λόγου για τον οποίο επιλύθηκε με τον συγκεκριμένο τρόπο μια εξάρτηση που φορτώθηκε μέσω `@rpath` ή τη διερεύνηση του λόγου για τον οποίο απέτυχε μια απόπειρα hook/επαναδέσμευσης σε έναν σύγχρονο στόχο `arm64e`. Το `dyld_info` μπορεί επίσης να χρησιμοποιηθεί με **διαδρομές dylib που υπάρχουν μόνο στην κρυφή μνήμη** και δεν υπάρχουν ως αυτόνομα αρχεία στον δίσκο. Αυτό είναι πολύ χρήσιμο στο σύγχρονο macOS, όπου πολλές βιβλιοθήκες συστήματος βρίσκονται μόνο στην κοινόχρηστη κρυφή μνήμη.<sup>[[2]](#references)</sup>

```bash
dyld_info -arch arm64e -exports -fixup_chains -fixup_chain_details /bin/ls
```

### **`LC_FILESET_ENTRY`**

Αυτή η σύγχρονη εντολή φόρτωσης αφορά κυρίως την εξέταση **συνόλων πυρήνα / συνόλων αρχείων τύπου kernelcache**. Αντί να αναπαριστά μία αυτόνομη εικόνα, το εξωτερικό Mach-O λειτουργεί ως περιέκτης και κάθε `LC_FILESET_ENTRY` δείχνει σε ένα ενσωματωμένο Mach-O με δικό του **αναγνωριστικό καταχώρισης** τύπου διαδρομής, διεύθυνση VM και μετατόπιση αρχείου. Αν κάνετε αντίστροφη μηχανική σε σύγχρονα στοιχεία πυρήνα macOS/iOS, αυτή η εντολή αποτελεί συχνά τη γέφυρα ανάμεσα στον περιέκτη ανώτατου επιπέδου και την πραγματική εικόνα που θέλετε να εξαγάγετε ή να αποσυναρμολογήσετε.

```bash
otool -l /System/Library/KernelCollections/BootKernelExtensions.kc | grep -A 6 LC_FILESET_ENTRY
```

Για πρακτικές διαδικασίες εξαγωγής, δείτε [αυτήν την άλλη σελίδα σχετικά με τις επεκτάσεις πυρήνα macOS και το kernelcache](../mac-os-architecture/macos-kernel-extensions.md).

### **`LC_LOAD_DYLIB`**

Αυτή η εντολή φόρτωσης περιγράφει μια **δυναμική** **εξάρτηση βιβλιοθήκης** , η οποία **δίνει εντολή** στον **φορτωτή** (dyld) να **φορτώσει και να συνδέσει τη συγκεκριμένη βιβλιοθήκη**. Υπάρχει μια εντολή φόρτωσης `LC_LOAD_DYLIB` **για κάθε βιβλιοθήκη** που απαιτεί το δυαδικό αρχείο Mach-O.

- Αυτή η εντολή φόρτωσης είναι μια δομή τύπου **`dylib_command`** (η οποία περιέχει μια δομή dylib που περιγράφει την ίδια την εξαρτώμενη δυναμική βιβλιοθήκη):

```objectivec
struct dylib_command {
        uint32_t        cmd;            /* LC_LOAD_{,WEAK_}DYLIB */
        uint32_t        cmdsize;        /* includes pathname string */
        struct dylib    dylib;          /* the library identification */
};

struct dylib {
    union lc_str  name;                 /* library's path name */
    uint32_t timestamp;                 /* library's build time stamp */
    uint32_t current_version;           /* library's current version number */
    uint32_t compatibility_version;     /* library's compatibility vers number*/
};
```

![ΠΕΡΙΒΑΛΛΟΝ LC DYLD - LC LOAD DYLIB: uint32 t έκδοση συμβατότητας· / αριθμός έκδοσης συμβατότητας της βιβλιοθήκης /](<../../../images/image (486).png>)

Μπορείτε επίσης να λάβετε αυτές τις πληροφορίες από τη γραμμή εντολών με:

```bash
otool -L /bin/ls
/bin/ls:
	/usr/lib/libutil.dylib (compatibility version 1.0.0, current version 1.0.0)
	/usr/lib/libncurses.5.4.dylib (compatibility version 5.4.0, current version 5.4.0)
	/usr/lib/libSystem.B.dylib (compatibility version 1.0.0, current version 1319.0.0)
```

Ορισμένες βιβλιοθήκες που ενδέχεται να σχετίζονται με κακόβουλο λογισμικό είναι:

- **DiskArbitration**: Παρακολούθηση μονάδων USB
- **AVFoundation:** Καταγραφή ήχου και βίντεο
- **CoreWLAN**: Σαρώσεις Wi-Fi.

> [!TIP]
> Ένα δυαδικό αρχείο Mach-O μπορεί να περιέχει έναν ή **περισσότερους** **κατασκευαστές**, που θα **εκτελεστούν** **πριν** από τη διεύθυνση που καθορίζεται στο **LC_MAIN**.\
> Οι μετατοπίσεις οποιωνδήποτε κατασκευαστών αποθηκεύονται στην ενότητα **\_\_mod_init_func** του τμήματος **\_\_DATA_CONST** .

## <span class="translation-source-anchor" id="mach-o-data"></span>**Δεδομένα Mach-O**

Στον πυρήνα του αρχείου βρίσκεται η περιοχή δεδομένων, η οποία αποτελείται από διάφορα τμήματα όπως ορίζονται στην περιοχή των εντολών φόρτωσης. **Κάθε τμήμα μπορεί να περιέχει διάφορες ενότητες δεδομένων**, με κάθε ενότητα να **περιέχει κώδικα ή δεδομένα** ειδικά για έναν τύπο.

> [!TIP]
> Τα δεδομένα είναι ουσιαστικά το μέρος που περιέχει όλες τις **πληροφορίες** που φορτώνονται από τις εντολές φόρτωσης **LC_SEGMENTS_64**

![https://www.oreilly.com/api/v2/epubs/9781785883378/files/graphics/B05055_02_38.jpg](<../../../images/image (507) (3).png>)

Αυτό περιλαμβάνει:

- **Πίνακας συναρτήσεων:** Περιέχει πληροφορίες σχετικά με τις συναρτήσεις του προγράμματος.
- **Πίνακας συμβόλων**: Περιέχει πληροφορίες σχετικά με την εξωτερική συνάρτηση που χρησιμοποιείται από το δυαδικό αρχείο.
- Μπορεί επίσης να περιέχει ονόματα εσωτερικών συναρτήσεων και μεταβλητών, καθώς και άλλα στοιχεία.

Για να το ελέγξετε, μπορείτε να χρησιμοποιήσετε το εργαλείο [**Mach-O View**](https://sourceforge.net/projects/machoview/):

<figure><img src="../../../images/image (1120).png" alt=""><figcaption></figcaption></figure>

Ή από τη γραμμή εντολών:

```bash
size -m /bin/ls
```

### <span class="translation-source-anchor" id="appended-data-and-reverse-parsed-overlays"></span>Προσαρτημένα δεδομένα και επικαλύψεις που αναλύονται αντίστροφα

Ένας φορτωτής μπορεί να διατηρεί τη διαμόρφωση σε προσαρτημένα δεδομένα αντί σε μια ονομασμένη ενότητα Mach-O. Έπειτα, ένας αντίστροφος αναλυτής χρησιμοποιεί ως σημείο αναφοράς έναν δείκτη στο τέλος, διαβάζει ένα μέγεθος αποθηκευμένο ακριβώς πριν από αυτόν και χρησιμοποιεί αυτήν την τιμή για να εντοπίσει και να αποκρυπτογραφήσει το προηγούμενο blob. Ένας παρατηρημένος καθολικός φορτωτής χρησιμοποίησε αυτήν τη διάταξη για μια διεύθυνση URL προγράμματος λήψης κρυπτογραφημένη με XOR:<sup>[[6]](#references)</sup>

```text
[XOR-encrypted URL][8-byte ciphertext length][SONOMAC1]
```

Κατά την ανάλυση ενός άγνωστου δυαδικού αρχείου, εξετάστε τα byte γύρω από αναγνωρίσιμους δείκτες τέλους και ακολουθήστε κάθε υπολογισμό μεγέθους προς τα πίσω προτού υποθέσετε ότι οι συμβολοσειρές ή οι ρυθμίσεις παραμέτρων πρέπει να ανήκουν σε ενότητα εντολών φόρτωσης. Ο δείκτης και το κλειδί XOR είναι ειδικά για το συγκεκριμένο δείγμα· η επαναχρησιμοποιήσιμη τεχνική είναι η αυτοπεριγραφόμενη ουρά.

## <span class="translation-source-anchor" id="objective-c-common-sections"></span>Κοινές ενότητες Objective-C

Στο τμήμα `__TEXT` (r-x):

- `__objc_classname`: Ονόματα κλάσεων (συμβολοσειρές)
- `__objc_methname`: Ονόματα μεθόδων (συμβολοσειρές)
- `__objc_methtype`: Τύποι μεθόδων (συμβολοσειρές)

Στο τμήμα `__DATA` (rw-):

- `__objc_classlist`: Δείκτες σε όλες τις κλάσεις Objective-C
- `__objc_nlclslist`: Δείκτες σε μη τεμπέλικες κλάσεις Objective-C
- `__objc_catlist`: Δείκτης σε κατηγορίες
- `__objc_nlcatlist`: Δείκτης σε μη τεμπέλικες κατηγορίες
- `__objc_protolist`: Λίστα πρωτοκόλλων
- `__objc_const`: Σταθερά δεδομένα
- `__objc_imageinfo`, `__objc_selrefs`, `objc__protorefs`...

Δείτε επίσης: [Ανακλαστική φόρτωση Mach-O](../macos-proces-abuse/reflective-mach-o-loading.md#activating-objective-c-metadata).

## Swift

- `_swift_typeref`, `_swift3_capture`, `_swift3_assocty`, `_swift3_types, _swift3_proto`, `_swift3_fieldmd`, `_swift3_builtin`, `_swift3_reflstr`



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Τα slices του Mach-O δεν είναι τόσο απλά όσο ίσως νομίζετε](https://objective-see.org/blog/blog_0x80.html)
- [2] [Σελίδα εγχειριδίου dyld_info(1)](https://keith.github.io/xcode-man-pages/dyld_info.1.html)
- [3] [Διαβάζοντας τα δικά σας δικαιώματα](https://davedelong.com/blog/2018/01/10/reading-your-own-entitlements/)
- [4] [carlospolop/machoreader.py (απόσπασμα)](https://gist.github.com/carlospolop/ef26f8eb9fafd4bc22e69e1a32b81da4)
- [5] [Ανοιχτός κώδικας Apple — `fat.h` και `loader.h` του Mach-O](https://github.com/apple-oss-distributions/xnu/tree/main/EXTERNAL_HEADERS/mach-o)
- [6] [Kaspersky Securelist — Μια νέα έκδοση του κλέφτη δεδομένων MacSync για macOS στοχεύει λάτρεις των κρυπτονομισμάτων και προγραμματιστές](https://securelist.com/macsync-new-version/121383/)
- [7] [Η τέχνη του κακόβουλου λογισμικού για Mac, τόμος 2 — Ανάλυση δυαδικών αρχείων](https://taomm.org/vol2/pdfs/CH%202%20Parsing%20Binaries.pdf)
- [8] [Apple Developer — TN3126: Εσωτερικά της υπογραφής κώδικα: Κατακερματισμοί](https://developer.apple.com/documentation/technotes/tn3126-inside-code-signing-hashes.md)
- [9] [Apple Developer — Να επιτρέπετε ή να αποκλείετε εφαρμογές και δυαδικά αρχεία](https://developer.apple.com/documentation/devicemanagement/allowing-and-denying-apps-and-binaries.md)
{{#include ../../../banners/hacktricks-training.md}}
