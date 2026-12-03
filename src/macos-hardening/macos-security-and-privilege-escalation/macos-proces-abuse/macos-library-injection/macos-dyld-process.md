# <span class="translation-source-anchor" id="macos-dyld-process"></span>Διεργασία Dyld στο macOS

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το πραγματικό **σημείο εισόδου** ενός δυαδικού αρχείου Mach-O είναι ο δυναμικός σύνδεσμος που ορίζεται στο `LC_LOAD_DYLINKER` και συνήθως είναι το `/usr/lib/dyld`.<sup>[[3]](#references)</sup>

Αυτός ο σύνδεσμος πρέπει να εντοπίσει όλες τις βιβλιοθήκες των εκτελέσιμων, να τις αντιστοιχίσει στη μνήμη και να συνδέσει όλες τις μη τεμπέλικα φορτωμένες βιβλιοθήκες. Μόνο μετά από αυτή τη διαδικασία θα εκτελεστεί το σημείο εισόδου του δυαδικού αρχείου.

Φυσικά, το **`dyld`** δεν έχει εξαρτήσεις (χρησιμοποιεί κλήσεις συστήματος και αποσπάσματα της libSystem).

> [!CAUTION]
> Αν αυτός ο σύνδεσμος περιέχει κάποια ευπάθεια, επειδή εκτελείται πριν από οποιοδήποτε δυαδικό αρχείο (ακόμη και με υψηλά προνόμια), θα ήταν δυνατό να **κλιμακωθούν τα προνόμια**.

### <span class="translation-source-anchor" id="flow"></span>Ροή

Το Dyld φορτώνεται από το **`dyldboostrap::start`**, το οποίο φορτώνει επίσης στοιχεία όπως το **stack canary**. Αυτό συμβαίνει επειδή αυτή η συνάρτηση λαμβάνει στο διάνυσμα ορισμάτων **`apple`** αυτήν και άλλες **ευαίσθητες** **τιμές**.<sup>[[1]](#references)</sup>

Το **`dyls::_main()`** είναι το σημείο εισόδου του dyld και η πρώτη του εργασία είναι να εκτελέσει το `configureProcessRestrictions()`, το οποίο συνήθως περιορίζει τις μεταβλητές περιβάλλοντος **`DYLD_*`** που εξηγούνται στο:<sup>[[2]](#references)</sup>


{{#ref}}
./
{{#endref}}

Στη συνέχεια, αντιστοιχίζει την κοινόχρηστη κρυφή μνήμη του dyld, η οποία έχει προ-συνδέσει όλες τις σημαντικές βιβλιοθήκες συστήματος, και έπειτα αντιστοιχίζει τις βιβλιοθήκες από τις οποίες εξαρτάται το δυαδικό αρχείο, συνεχίζοντας αναδρομικά μέχρι να φορτωθούν όλες οι απαραίτητες βιβλιοθήκες. Επομένως:

1. ξεκινά τη φόρτωση των βιβλιοθηκών που έχουν εισαχθεί μέσω του `DYLD_INSERT_LIBRARIES` (αν επιτρέπεται)
2. Έπειτα, εκείνων της κοινόχρηστης κρυφής μνήμης
3. Έπειτα, των εισαγόμενων
   1. Στη συνέχεια, συνεχίζει την αναδρομική εισαγωγή βιβλιοθηκών

Μόλις φορτωθούν όλες, εκτελούνται οι **ρουτίνες αρχικοποίησης** αυτών των βιβλιοθηκών. Αυτές υλοποιούνται με χρήση του **`__attribute__((constructor))`** , που ορίζεται στο `LC_ROUTINES[_64]` (πλέον παρωχημένο), ή μέσω δείκτη σε ενότητα με σημαία `S_MOD_INIT_FUNC_POINTERS` (συνήθως: **`__DATA.__MOD_INIT_FUNC`**).

Οι ρουτίνες τερματισμού υλοποιούνται με το **`__attribute__((destructor))`** και βρίσκονται σε ενότητα με σημαία `S_MOD_TERM_FUNC_POINTERS` (**`__DATA.__mod_term_func`**).

Δείτε επίσης: [Ανακλαστική φόρτωση Mach-O](../reflective-mach-o-loading.md).

### <span class="translation-source-anchor" id="stubs"></span>Αποκλειστικά τμήματα

Όλα τα δυαδικά αρχεία στο macOS συνδέονται δυναμικά. Επομένως, περιέχουν ορισμένα τμήματα αποκλειστικά για κώδικα διαμεσολάβησης (stubs), τα οποία βοηθούν το δυαδικό αρχείο να μεταβεί στον σωστό κώδικα σε διαφορετικά μηχανήματα και περιβάλλοντα. Όταν εκτελείται το δυαδικό αρχείο, το dyld είναι ο «εγκέφαλος» που πρέπει να επιλύσει αυτές τις διευθύνσεις (τουλάχιστον τις μη τεμπέλικα φορτωμένες).

Ορισμένα τμήματα stubs στο δυαδικό αρχείο:

- **`__TEXT.__[auth_]stubs`**: Δείκτες από τις ενότητες `__DATA`
- **`__TEXT.__stub_helper`**: Μικρό τμήμα κώδικα που καλεί τη δυναμική σύνδεση με πληροφορίες για τη συνάρτηση που πρέπει να κληθεί
- **`__DATA.__[auth_]got`**: Πίνακας καθολικών μετατοπίσεων (διευθύνσεις εισαγόμενων συναρτήσεων, όταν επιλυθούν (δεσμεύονται κατά τη φόρτωση, καθώς έχουν τη σημαία `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__nl_symbol_ptr`**: Δείκτες μη τεμπέλικων συμβόλων (δεσμεύονται κατά τη φόρτωση, καθώς έχουν τη σημαία `S_NON_LAZY_SYMBOL_POINTERS`)
- **`__DATA.__la_symbol_ptr`**: Δείκτες τεμπέλικων συμβόλων (δεσμεύονται κατά την πρώτη πρόσβαση)

> [!WARNING]
> Σημειώστε ότι οι δείκτες με το πρόθεμα «auth\_» χρησιμοποιούν ένα κλειδί κρυπτογράφησης εντός διεργασίας για την προστασία τους (PAC). Επιπλέον, είναι δυνατό να χρησιμοποιηθεί η εντολή arm64 `BLRA[A/B]` για την επαλήθευση του δείκτη πριν από την αποαναφορά του. Και τα RETA\[A/B] μπορούν να χρησιμοποιηθούν αντί για μια διεύθυνση RET.\
> Στην πραγματικότητα, ο κώδικας στο **`__TEXT.__auth_stubs`** θα χρησιμοποιήσει το **`braa`** αντί για το **`bl`** για να καλέσει την ζητούμενη συνάρτηση και να πιστοποιήσει τον δείκτη.
>
> Σημειώστε επίσης ότι οι τρέχουσες εκδόσεις του dyld φορτώνουν **τα πάντα ως μη τεμπέλικα**.

### <span class="translation-source-anchor" id="finding-lazy-symbols"></span>Εύρεση τεμπέλικων συμβόλων

```c
//gcc load.c -o load
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    printf("Hi\n");
}
```

Ενδιαφέρον τμήμα αποσυναρμολογημένου κώδικα:

```armasm
; objdump -d ./load
100003f7c: 90000000    	adrp	x0, 0x100003000 <_main+0x1c>
100003f80: 913e9000    	add	x0, x0, #4004
100003f84: 94000005    	bl	0x100003f98 <_printf+0x100003f98>
```

Μπορούμε να δούμε ότι η μετάβαση για την κλήση της printf καταλήγει στο **`__TEXT.__stubs`**:

```bash
objdump --section-headers ./load

./load:	file format mach-o arm64

Sections:
Idx Name          Size     VMA              Type
  0 __text        00000038 0000000100003f60 TEXT
  1 __stubs       0000000c 0000000100003f98 TEXT
  2 __cstring     00000004 0000000100003fa4 DATA
  3 __unwind_info 00000058 0000000100003fa8 DATA
  4 __got         00000008 0000000100004000 DATA
```

Στην αποσυναρμολόγηση της ενότητας **`__stubs`** :

```bash
objdump -d --section=__stubs ./load

./load:	file format mach-o arm64

Disassembly of section __TEXT,__stubs:

0000000100003f98 <__stubs>:
100003f98: b0000010    	adrp	x16, 0x100004000 <__stubs+0x4>
100003f9c: f9400210    	ldr	x16, [x16]
100003fa0: d61f0200    	br	x16
```

μπορείτε να δείτε ότι **μεταβαίνουμε στη διεύθυνση του GOT**, η οποία σε αυτή την περίπτωση επιλύεται ως μη τεμπέλικη και θα περιέχει τη διεύθυνση της συνάρτησης printf.

Σε άλλες περιπτώσεις, αντί να μεταβεί απευθείας στο GOT, μπορεί να μεταβεί στο **`__DATA.__la_symbol_ptr`** , το οποίο θα φορτώσει μια τιμή που αντιπροσωπεύει τη συνάρτηση που επιχειρεί να φορτώσει, και έπειτα να μεταβεί στο **`__TEXT.__stub_helper`** , το οποίο μεταβαίνει στο **`__DATA.__nl_symbol_ptr`** , που περιέχει τη διεύθυνση του **`dyld_stub_binder`** , το οποίο δέχεται ως παραμέτρους τον αριθμό της συνάρτησης και μια διεύθυνση.\
Ο binder επιλύει το σύμβολο και ενημερώνει τη θέση του στο **`__DATA.__la_symbol_ptr`** . Το stub χρησιμοποιεί έπειτα αυτόν τον επιλυμένο δείκτη σε επόμενες κλήσεις· δεν ξαναγράφεται στο `__TEXT.__stub_helper`.<sup>[[5]](#references)</sup>

> [!TIP]
> Ωστόσο, σημειώστε ότι οι τρέχουσες εκδόσεις του dyld φορτώνουν τα πάντα ως μη τεμπέλικα.

#### <span class="translation-source-anchor" id="dyld-opcodes"></span>Opcodes του dyld

Τέλος, το **`dyld_stub_binder`** πρέπει να εντοπίσει την υποδεικνυόμενη συνάρτηση και να την εγγράψει στη σωστή διεύθυνση, ώστε να μην χρειαστεί να την αναζητήσει ξανά. Για να το κάνει αυτό, χρησιμοποιεί opcodes (μια μηχανή πεπερασμένων καταστάσεων) μέσα στο dyld.

## <span class="translation-source-anchor" id="apple-argument-vector"></span>διάνυσμα ορισμάτων apple\[]

Στο macOS, η κύρια συνάρτηση λαμβάνει στην πραγματικότητα 4 ορίσματα αντί για 3. Το τέταρτο ονομάζεται apple και κάθε εγγραφή έχει τη μορφή `key=value`. Για παράδειγμα:

```c
// gcc apple.c -o apple
#include <stdio.h>
int main (int argc, char **argv, char **envp, char **apple)
{
    for (int i=0; apple[i]; i++)
        printf("%d: %s\n", i, apple[i])
}
```

Result:

```
0: executable_path=./a
1:
2:
3:
4: ptr_munge=
5: main_stack=
6: executable_file=0x1a01000012,0x5105b6a
7: dyld_file=0x1a01000012,0xfffffff0009834a
8: executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b
9: executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa
10: arm64e_abi=os
11: th_port=
```

> [!TIP]
> Όταν αυτές οι τιμές φτάσουν στην κύρια συνάρτηση, οι ευαίσθητες πληροφορίες έχουν ήδη αφαιρεθεί από αυτές, διαφορετικά θα αποτελούσε διαρροή δεδομένων.

είναι δυνατό να δείτε όλες αυτές τις ενδιαφέρουσες τιμές με αποσφαλμάτωση πριν εισέλθετε στην main με:

<pre><code>lldb ./apple

<strong>(lldb) target create "./a"
</strong>Current executable set to '/tmp/a' (arm64).
(lldb) process launch -s
[..]

<strong>(lldb) mem read $sp
</strong>0x16fdff510: 00 00 00 00 01 00 00 00 01 00 00 00 00 00 00 00  ................
0x16fdff520: d8 f6 df 6f 01 00 00 00 00 00 00 00 00 00 00 00  ...o............

<strong>(lldb) x/55s 0x016fdff6d8
</strong>[...]
0x16fdffd6a: "TERM_PROGRAM=WarpTerminal"
0x16fdffd84: "WARP_USE_SSH_WRAPPER=1"
0x16fdffd9b: "WARP_IS_LOCAL_SHELL_SESSION=1"
0x16fdffdb9: "SDKROOT=/Applications/Xcode.app/Contents/Developer/Platforms/MacOSX.platform/Developer/SDKs/MacOSX14.4.sdk"
0x16fdffe24: "NVM_DIR=/Users/carlospolop/.nvm"
0x16fdffe44: "CONDA_CHANGEPS1=false"
0x16fdffe5a: ""
0x16fdffe5b: ""
0x16fdffe5c: ""
0x16fdffe5d: ""
0x16fdffe5e: ""
0x16fdffe5f: ""
0x16fdffe60: "pfz=0xffeaf0000"
0x16fdffe70: "stack_guard=0x8af2b510e6b800b5"
0x16fdffe8f: "malloc_entropy=0xf2349fbdea53f1e4,0x3fd85d7dcf817101"
0x16fdffec4: "ptr_munge=0x983e2eebd2f3e746"
0x16fdffee1: "main_stack=0x16fe00000,0x7fc000,0x16be00000,0x4000000"
0x16fdfff17: "executable_file=0x1a01000012,0x5105b6a"
0x16fdfff3e: "dyld_file=0x1a01000012,0xfffffff0009834a"
0x16fdfff67: "executable_cdhash=757a1b08ab1a79c50a66610f3adbca86dfd3199b"
0x16fdfffa2: "executable_boothash=f32448504e788a2c5935e372d22b7b18372aa5aa"
0x16fdfffdf: "arm64e_abi=os"
0x16fdfffed: "th_port=0x103"
0x16fdffffb: ""
</code></pre>

## dyld_all_image_infos

Πρόκειται για μια δομή που εξάγεται από το dyld και περιέχει πληροφορίες σχετικά με την κατάστασή του. Μπορείτε να τη βρείτε στον [**πηγαίο κώδικα**](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h), όπου περιλαμβάνονται πληροφορίες όπως η έκδοση, δείκτης στον πίνακα dyld_image_info, στο dyld_image_notifier, αν η διεργασία έχει αποσυνδεθεί από την κοινόχρηστη cache, αν έχει κληθεί ο αρχικοποιητής του libSystem, δείκτης στην κεφαλίδα Mach του ίδιου του dyld, δείκτης στη συμβολοσειρά έκδοσης του dyld...<sup>[[4]](#references)</sup>

## <span class="translation-source-anchor" id="dyld-env-variables"></span>μεταβλητές περιβάλλοντος του dyld

### <span class="translation-source-anchor" id="debug-dyld"></span>αποσφαλμάτωση του dyld

Ενδιαφέρουσες μεταβλητές περιβάλλοντος που βοηθούν να κατανοήσουμε τι κάνει το dyld:

- **DYLD_PRINT_LIBRARIES**

Ελέγξτε κάθε βιβλιοθήκη που φορτώνεται:

```
DYLD_PRINT_LIBRARIES=1 ./apple
dyld[19948]: <9F848759-9AB8-3BD2-96A1-C069DC1FFD43> /private/tmp/a
dyld[19948]: <F0A54B2D-8751-35F1-A3CF-F1A02F842211> /usr/lib/libSystem.B.dylib
dyld[19948]: <C683623C-1FF6-3133-9E28-28672FDBA4D3> /usr/lib/system/libcache.dylib
dyld[19948]: <BFDF8F55-D3DC-3A92-B8A1-8EF165A56F1B> /usr/lib/system/libcommonCrypto.dylib
dyld[19948]: <B29A99B2-7ADE-3371-A774-B690BEC3C406> /usr/lib/system/libcompiler_rt.dylib
dyld[19948]: <65612C42-C5E4-3821-B71D-DDE620FB014C> /usr/lib/system/libcopyfile.dylib
dyld[19948]: <B3AC12C0-8ED6-35A2-86C6-0BFA55BFF333> /usr/lib/system/libcorecrypto.dylib
dyld[19948]: <8790BA20-19EC-3A36-8975-E34382D9747C> /usr/lib/system/libdispatch.dylib
dyld[19948]: <4BB77515-DBA8-3EDF-9AF7-3C9EAE959EA6> /usr/lib/system/libdyld.dylib
dyld[19948]: <F7CE9486-FFF5-3CB8-B26F-75811EF4283A> /usr/lib/system/libkeymgr.dylib
dyld[19948]: <1A7038EC-EE49-35AE-8A3C-C311083795FB> /usr/lib/system/libmacho.dylib
[...]
```

- **DYLD_PRINT_SEGMENTS**

Ελέγξτε πώς φορτώνεται κάθε βιβλιοθήκη:

```
DYLD_PRINT_SEGMENTS=1 ./apple
dyld[21147]: re-using existing shared cache (/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e):
dyld[21147]:         0x181944000->0x1D5D4BFFF init=5, max=5 __TEXT
dyld[21147]:         0x1D5D4C000->0x1D5EC3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x1D7EC4000->0x1D8E23FFF init=3, max=3 __DATA
dyld[21147]:         0x1D8E24000->0x1DCEBFFFF init=3, max=3 __AUTH
dyld[21147]:         0x1DCEC0000->0x1E22BFFFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x1E42C0000->0x1E5457FFF init=1, max=1 __LINKEDIT
dyld[21147]:         0x1E5458000->0x22D173FFF init=5, max=5 __TEXT
dyld[21147]:         0x22D174000->0x22D9E3FFF init=1, max=3 __DATA_CONST
dyld[21147]:         0x22F9E4000->0x230F87FFF init=3, max=3 __DATA
dyld[21147]:         0x230F88000->0x234EC3FFF init=3, max=3 __AUTH
dyld[21147]:         0x234EC4000->0x237573FFF init=1, max=3 __AUTH_CONST
dyld[21147]:         0x239574000->0x270BE3FFF init=1, max=1 __LINKEDIT
dyld[21147]: Kernel mapped /private/tmp/a
dyld[21147]:     __PAGEZERO (...) 0x000000904000->0x000101208000
dyld[21147]:         __TEXT (r.x) 0x000100904000->0x000100908000
dyld[21147]:   __DATA_CONST (rw.) 0x000100908000->0x00010090C000
dyld[21147]:     __LINKEDIT (r..) 0x00010090C000->0x000100910000
dyld[21147]: Using mapping in dyld cache for /usr/lib/libSystem.B.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E59D000->0x00018E59F000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDB98->0x0001D5DFDBA8
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE015A8->0x0001DDE01878
dyld[21147]:         __AUTH (rw.) 0x0001D9688650->0x0001D9688658
dyld[21147]:         __DATA (rw.) 0x0001D808AD60->0x0001D808AD68
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
dyld[21147]: Using mapping in dyld cache for /usr/lib/system/libcache.dylib
dyld[21147]:         __TEXT (r.x) 0x00018E597000->0x00018E59D000
dyld[21147]:   __DATA_CONST (rw.) 0x0001D5DFDAF0->0x0001D5DFDB98
dyld[21147]:   __AUTH_CONST (rw.) 0x0001DDE014D0->0x0001DDE015A8
dyld[21147]:     __LINKEDIT (r..) 0x000239574000->0x000270BE4000
[...]
```

- **DYLD_PRINT_INITIALIZERS**

Εμφανίστε πότε εκτελείται ο αρχικοποιητής κάθε βιβλιοθήκης:

```
DYLD_PRINT_INITIALIZERS=1 ./apple
dyld[21623]: running initializer 0x18e59e5c0 in /usr/lib/libSystem.B.dylib
[...]
```

### <span class="translation-source-anchor" id="trace-runtime-library-resolution"></span>Ιχνηλάτηση επίλυσης βιβλιοθηκών κατά την εκτέλεση

Για μια εκκίνηση που μπορείτε να ελέγξετε, ιχνηλατήστε έναν υποψήφιο `@rpath` ή αδύναμης βιβλιοθήκης πριν τοποθετήσετε ένα dylib αντικατάστασης. Το `DYLD_PRINT_SEARCHING` αναφέρει τις διαδρομές που εξετάζει το dyld, ενώ το `DYLD_PRINT_LIBRARIES` εμφανίζει τις εικόνες που φορτώθηκαν πραγματικά. Το `DYLD_PRINT_LOADERS` διακρίνει το `JustInTimeLoader` από το `PrebuiltLoader` και αναφέρει τη χρήση ενός προκατασκευασμένου συνόλου φορτωτών.<sup>[[6]](#references)</sup>

```bash
DYLD_PRINT_SEARCHING=1 DYLD_PRINT_LOADERS=1 DYLD_PRINT_LIBRARIES=1 /path/to/binary 2>&1 | tee /tmp/dyld-search.log
```

Αναζητήστε τη γραμμή `LC_RPATH` που προσδιορίζει την εικόνα από την οποία προήλθε μια διαδρομή εκτέλεσης και, στη συνέχεια, συγκρίνετε τους υποψηφίους `possible path(...)` με τα `found: dylib-from-disk`, `found: dylib-from-cache` ή με μια απόρριψη. Μια υποψήφια διαδρομή **δεν** αποδεικνύει ότι φορτώθηκε το dylib. Η πρώτη χρησιμοποιήσιμη διαδρομή δίσκου πριν από την αναμενόμενη βιβλιοθήκη είναι αυτή στην οποία πρέπει να ελέγξετε την πρόσβαση εγγραφής και τους [περιορισμούς επικύρωσης βιβλιοθήκης](./#library-validation).<sup>[[7]](#references)</sup>

Ένας προκατασκευασμένος φορτωτής μπορεί να επαναχρησιμοποιήσει καταγεγραμμένες πληροφορίες εξαρτήσεων, αντί να επαναλάβει μια πλήρη αναζήτηση διαδρομών. Επομένως, η αραιή έξοδος αναζήτησης δεν αποτελεί ένδειξη ότι μια εικόνα δεν έχει εξαρτήσεις· εξετάστε τις εντολές φόρτωσής της με `otool -l` και συγκρίνετε τη λίστα βιβλιοθηκών.<sup>[[8]](#references)</sup> Αυτά τα διαγνωστικά απαιτούν επίσης άδεια εκτύπωσης μεταβλητών από το dyld, οπότε ένας προστατευμένος στόχος μπορεί να τα αγνοήσει εντελώς.<sup>[[2]](#references)</sup> Ανατρέξτε στην ενότητα [Παραβίαση dylib](./#dylib-hijacking) για τις πραγματικές προϋποθέσεις αντικατάστασης βιβλιοθήκης.

### <span class="translation-source-anchor" id="others"></span>Άλλα

Ορισμένες από τις παρακάτω επιλογές αφορούν συγκεκριμένες παλαιότερες εκδόσεις του dyld. Ελέγξτε αν υποστηρίζονται στην έκδοση-στόχο, αντί να υποθέτετε ότι όλες οι μεταβλητές εξακολουθούν να λειτουργούν.<sup>[[2]](#references)[[9]](#references)</sup>

- `DYLD_BIND_AT_LAUNCH`: Οι καθυστερημένες συνδέσεις επιλύονται μαζί με τις μη καθυστερημένες
- `DYLD_DISABLE_PREFETCH`: Απενεργοποίηση της προανάκτησης περιεχομένου \_\_DATA και \_\_LINKEDIT
- `DYLD_FORCE_FLAT_NAMESPACE`: Συνδέσεις ενός επιπέδου
- `DYLD_[FRAMEWORK/LIBRARY]_PATH | DYLD_FALLBACK_[FRAMEWORK/LIBRARY]_PATH | DYLD_VERSIONED_[FRAMEWORK/LIBRARY]_PATH`: Διαδρομές επίλυσης
- `DYLD_INSERT_LIBRARIES`: Φόρτωση συγκεκριμένης βιβλιοθήκης
- `DYLD_PRINT_TO_FILE`: Εγγραφή των πληροφοριών αποσφαλμάτωσης του dyld σε αρχείο
- `DYLD_PRINT_APIS`: Εκτύπωση των κλήσεων API του libdyld
- `DYLD_PRINT_APIS_APP`: Εκτύπωση των κλήσεων API του libdyld που πραγματοποιεί η κύρια εφαρμογή
- `DYLD_PRINT_BINDINGS`: Εκτύπωση συμβόλων κατά τη σύνδεσή τους
- `DYLD_PRINT_WEAK_BINDINGS` (dyld2): Εκτύπωση των συνδέσεων ασθενών συμβόλων
- `DYLD_PRINT_CODE_SIGNATURES`: Εκτύπωση των λειτουργιών καταχώρισης υπογραφών κώδικα
- `DYLD_PRINT_DOFS`: Εκτύπωση των ενοτήτων μορφής αντικειμένων D-Trace κατά τη φόρτωσή τους
- `DYLD_PRINT_ENV`: Εκτύπωση του περιβάλλοντος που βλέπει το dyld
- `DYLD_PRINT_INTERPOSING`: Εκτύπωση των λειτουργιών παρεμβολής
- `DYLD_PRINT_LIBRARIES`: Εκτύπωση των βιβλιοθηκών που φορτώνονται
- `DYLD_PRINT_OPTS`: Εκτύπωση των επιλογών φόρτωσης
- `DYLD_PRINT_REBASINGS` (dyld2): Εκτύπωση των λειτουργιών αναπροσαρμογής βάσης συμβόλων
- `DYLD_PRINT_RPATHS` (dyld2): Εκτύπωση των επεκτάσεων του `@rpath`
- `DYLD_PRINT_SEGMENTS`: Εκτύπωση των αντιστοιχίσεων τμημάτων Mach-O
- `DYLD_PRINT_STATISTICS`: Εκτύπωση στατιστικών στοιχείων χρονισμού
- `DYLD_PRINT_STATISTICS_DETAILS`: Εκτύπωση λεπτομερών στατιστικών στοιχείων χρονισμού
- `DYLD_PRINT_WARNINGS`: Εκτύπωση προειδοποιητικών μηνυμάτων
- `DYLD_SHARED_CACHE_DIR`: Διαδρομή για την κοινόχρηστη κρυφή μνήμη βιβλιοθηκών
- `DYLD_SHARED_REGION`: «use», «private», «avoid»
- `DYLD_USE_CLOSURES`: Ενεργοποίηση των closures

Μπορείτε να βρείτε περισσότερα με κάτι όπως:

```bash
strings /usr/lib/dyld | grep "^DYLD_" | sort -u
```

Ή να κατεβάσετε το έργο dyld από το [https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz](https://opensource.apple.com/tarballs/dyld/dyld-852.2.tar.gz) και να εκτελέσετε την εντολή μέσα στον φάκελο:

```bash
find . -type f | xargs grep strcmp| grep key,\ \" | cut -d'"' -f2 | sort -u
```



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [dyld — `dyld/dyldMain.cpp` (διαδρομή εκκίνησης διεργασίας)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/dyldMain.cpp)
- [2] [dyld — `dyld/DyldProcessConfig.cpp` (διαμόρφωση διεργασίας/ασφάλειας)](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/DyldProcessConfig.cpp)
- [3] [XNU — `bsd/kern/kern_exec.c` (πλευρά πυρήνα του `execve`, φόρτωση του dyld)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/kern_exec.c)
- [4] [dyld — `include/mach-o/dyld_images.h` (δομή `dyld_all_image_infos`)](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/include/mach-o/dyld_images.h)
- [5] [fishhook — σύνδεση δεικτών συμβόλων με τεμπέλικη και μη τεμπέλικη φόρτωση](https://github.com/meta/fishhook)
- [6] [dyld(1) — διαγνωστικά δυναμικού συνδέτη](https://github.com/apple-oss-distributions/dyld/blob/main/doc/man/man1/dyld.1)
- [7] [dyld — αναζήτηση διαδρομών βιβλιοθηκών κατά τον χρόνο εκτέλεσης](https://github.com/apple-oss-distributions/dyld/blob/main/dyld/Loader.cpp)
- [8] [dyld4 — προφορτωμένοι φορτωτές και φορτωτές just-in-time](https://github.com/apple-oss-distributions/dyld/blob/main/doc/dyld4.md)
- [9] [dyld2 — ονόματα παλαιών διαγνωστικών μεταβλητών](https://github.com/apple-oss-distributions/dyld/blob/dyld-852.2/src/dyld2.cpp)
{{#include ../../../../banners/hacktricks-training.md}}
