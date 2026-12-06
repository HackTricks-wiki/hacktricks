# <span class="translation-source-anchor" id="filedata-carving--recovery-tools"></span>Εργαλεία ανάκτησης και εξαγωγής αρχείων/δεδομένων

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="carving--recovery-tools"></span>Εργαλεία εξαγωγής και ανάκτησης

Να κάνετε πάντα εξαγωγή από ένα **επαληθευμένο αντίγραφο**, όχι από την αρχική συσκευή. Δείτε την ενότητα [Απόκτηση και προσάρτηση εικόνων](../image-acquisition-and-mount.md) για ροές εργασιών απόκτησης μόνο για ανάγνωση και κατακερματισμού.

Περισσότερα εργαλεία στο [https://github.com/Claudio-C/awesome-datarecovery](https://github.com/Claudio-C/awesome-datarecovery)

### <span class="translation-source-anchor" id="autopsy"></span>Νεκροψία

Το πιο συνηθισμένο εργαλείο που χρησιμοποιείται στην εγκληματολογική διερεύνηση για την εξαγωγή αρχείων από εικόνες είναι το [**Autopsy**](https://www.autopsy.com/download/). Κατεβάστε το, εγκαταστήστε το και ζητήστε του να επεξεργαστεί το αρχείο για να εντοπίσει «κρυφά» αρχεία. Σημειώστε ότι το Autopsy έχει σχεδιαστεί για να υποστηρίζει εικόνες δίσκων και άλλους τύπους εικόνων, αλλά όχι απλά αρχεία.

### Binwalk <a href="#binwalk" id="binwalk"></a>

Το **Binwalk** είναι ένα εργαλείο ανάλυσης δυαδικών αρχείων για τον εντοπισμό ενσωματωμένου περιεχομένου. Το **Binwalk v3** είναι μια επανεγγραφή σε Rust με αυτόματη εξαγωγή (`-e`), ακατέργαστη εξαγωγή γνωστών και άγνωστων αντικειμένων (`-c`), αναδρομική σάρωση/σάρωση Matryoshka (`-M`) και παραμετροποιήσιμα νήματα εργασίας. Το έργο συνιστά τη δική του έκδοση Docker όταν απαιτούνται όλα τα εξωτερικά εργαλεία εξαγωγής· η εντολή `cargo install binwalk` εγκαθιστά το CLI της Rust, αλλά όχι αυτές τις εξωτερικές εξαρτήσεις.<sup>[[11]](#references)</sup>

**Χρήσιμες εντολές v3**:

```bash
cargo install binwalk                 # CLI only; install extractors separately
binwalk firmware.bin                  # Identify embedded content
binwalk -e firmware.bin               # Extract recognised objects
binwalk -c -d carved firmware.bin     # Carve known and unknown objects
binwalk -Me -d extracted firmware.bin # Extract and recursively scan results
binwalk -e -l results.json firmware.bin
```

Η συνταγή `--dd='.*'` της παλαιότερης v2 **δεν** είναι το αντίστοιχο της `-c` στην v3· όταν ακολουθείτε παλιές εντολές από CTF/οδηγούς, ελέγξτε πρώτα την έκδοση με `binwalk --version`.<sup>[[11]](#references)</sup>

⚠️  **Σημείωση ασφαλείας** – Οι εκδόσεις **2.1.2b έως 2.3.3** επηρεάζονται από ευπάθεια **Path Traversal** (CVE-2022-4510)· η σχετική ανακοίνωση δεν αναφέρει διορθωμένη έκδοση pip. Αποφύγετε την εξαγωγή μη έμπιστων δειγμάτων με τις επηρεαζόμενες εκδόσεις ή απομονώστε το εργαλείο σε κοντέινερ/με μη προνομιούχο UID.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="foremost"></span>Πρώτιστος

Ένα ακόμη συνηθισμένο εργαλείο για τον εντοπισμό κρυφών αρχείων είναι το **foremost**. Μπορείτε να βρείτε το αρχείο διαμόρφωσης του foremost στη διαδρομή `/etc/foremost.conf`. Αν θέλετε να αναζητήσετε μόνο συγκεκριμένα αρχεία, καταργήστε το σχόλιο στις αντίστοιχες γραμμές. Αν δεν καταργήσετε κανένα σχόλιο, το foremost θα αναζητήσει τους προεπιλεγμένους τύπους αρχείων.

```bash
sudo apt-get install foremost
foremost -v -i file.img -o output
# Discovered files will appear inside the folder "output"
```

### **Scalpel**

Το **Scalpel** είναι ένα ακόμη εργαλείο που μπορεί να χρησιμοποιηθεί για τον εντοπισμό και την εξαγωγή **αρχείων ενσωματωμένων σε ένα αρχείο**. Σε αυτήν την περίπτωση, θα πρέπει να καταργήσετε από το αρχείο διαμόρφωσης (_/etc/scalpel/scalpel.conf_) τα σχόλια από τους τύπους αρχείων που θέλετε να εξαγάγει.

```bash
sudo apt-get install scalpel
scalpel file.img -o output
```

### <span class="translation-source-anchor" id="scalpel3-fragmented-carving"></span>Εξαγωγή κατακερματισμένων αρχείων με το Scalpel3

Όταν η ανάκτηση με προτεραιότητα στα μεταδεδομένα και τα εργαλεία εξαγωγής συνεχόμενων δεδομένων δεν μπορούν να ανακτήσουν πλήρως τα κατακερματισμένα αρχεία, το **Scalpel3** μπορεί να ανασυνθέσει υποστηριζόμενες μορφές αρχείων χρησιμοποιώντας επικυρωτές αρχείων/μπλοκ. Πρόκειται για διαφορετική βάση κώδικα από την παλαιότερη εντολή `scalpel` που αναφέρθηκε παραπάνω. Αρχικά δημιουργήστε τον απαιτούμενο χάρτη μπλοκ χρησιμοποιώντας το **ίδιο μέγεθος μπλοκ** με αυτό της εξαγωγής· όταν είναι γνωστό, χρησιμοποιήστε το μέγεθος συστοιχίας του συστήματος αρχείων από το `fsstat`, διαφορετικά καθορίστε μια τεκμηριωμένη τιμή πριν σαρώσετε μια εικόνα διαμερίσματος. Εκτελέστε το μόνο σε επαληθευμένο αντίγραφο και αποθηκεύστε τα αποτελέσματα σε ξεχωριστό τόμο.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```bash
git clone https://github.com/nolaforensix/scalpel3-release.git
cd scalpel3-release && ./init_scalpel3.sh && cd src
./crblockmap -q 4096 /evidence/partition.img /analysis/partition.blockmap
./scalpel3 -Y cpu -q 4096 -w -b -o /analysis/scalpel3 \
  /evidence/partition.img /analysis/partition.blockmap
```

Αντικαταστήστε το `4096` με το επιλεγμένο μέγεθος μπλοκ. Η επιλογή `-w` διατηρεί τους υποψήφιους **PROMISING** μαζί με όσους έχουν επικυρωθεί, ενώ η `-b` γράφει διανύσματα μπλοκ για να διευκολύνει τον έλεγχο των ανασυντεθειμένων διατάξεων. Ένα αρχείο στην κατηγορία PROMISING ή με γνώριμη επέκταση δεν αποδεικνύει ότι η ανάκτηση είναι πλήρης· επικυρώστε το περιεχόμενο πριν από τη χρήση.<sup>[[13]](#references)[[14]](#references)</sup> Για να εντοπίσετε διαγραμμένα διαμερίσματα ή κενά πριν από την εξαγωγή, δείτε την ενότητα [Εύρεση δεδομένων εκτός των καταγεγραμμένων διαμερισμάτων](./#finding-data-outside-listed-partitions).

### Bulk Extractor 2.x   

Αυτό το εργαλείο περιλαμβάνεται στο Kali, αλλά μπορείτε να το βρείτε εδώ: <https://github.com/simsong/bulk_extractor>

Το Bulk Extractor μπορεί να σαρώσει ένα είδωλο αποδεικτικών στοιχείων και να ανακτήσει **τμήματα pcap**, **τεχνουργήματα δικτύου (URL, τομείς, IP, MAC, email)** και πολλά άλλα αντικείμενα **παράλληλα, χρησιμοποιώντας πολλαπλούς σαρωτές**.

Η έκδοση 2.1.1 τεκμηριώνει μια κατασκευή Autotools και τη ρύθμιση `-S jpeg_carve_mode=2` για την ανάκτηση όλων των συνεχόμενων JPEG.<sup>[[2]](#references)</sup>

```bash
# Build from source – v2.1.1 (April 2024) requires C++17
git clone --branch v2.1.1 --recurse-submodules https://github.com/simsong/bulk_extractor.git
cd bulk_extractor
./bootstrap.sh
./configure
make -j"$(nproc)"
sudo make install

# Scan an image and carve contiguous JPEGs
bulk_extractor -o out_folder -S jpeg_carve_mode=2 /evidence/disk.img
```

Το παρεχόμενο `bulk_diff.py` συγκρίνει δύο εκτελέσεις του bulk_extractor, ενώ το `bulk_extractor_reader.py` διαβάζει τις αναφορές και τα αρχεία χαρακτηριστικών.<sup>[[3]](#references)</sup>

### PhotoRec

Μπορείτε να το βρείτε στο <https://www.cgsecurity.org/wiki/TestDisk_Download>

Διατίθεται σε εκδόσεις GUI και CLI. Μπορείτε να επιλέξετε τους **τύπους αρχείων** για τους οποίους θέλετε να πραγματοποιήσει αναζήτηση το PhotoRec.

![Εκτελέστε όλους τους σαρωτές, ανακτήστε JPEG επιθετικά και δημιουργήστε ένα bodyfile - PhotoRec: Διατίθεται σε εκδόσεις GUI και CLI. Μπορείτε να επιλέξετε τους τύπους αρχείων για τους οποίους θέλετε να πραγματοποιήσει αναζήτηση το PhotoRec](<../../../images/image (242).png>)

### <span class="translation-source-anchor" id="the-sleuth-kit-tsk_recover-metadata-first"></span>Το The Sleuth Kit `tsk_recover` (πρώτα τα μεταδεδομένα)

Πριν από την ανάκτηση βάσει ακατέργαστων υπογραφών, δοκιμάστε αποκατάσταση με επίγνωση του συστήματος αρχείων, εφόσον τα μεταδεδομένα του τόμου μπορούν ακόμη να αναλυθούν. Από προεπιλογή, το `tsk_recover` εξάγει μόνο μη εκχωρημένα αρχεία· το `-a` επιλέγει εκχωρημένα αρχεία και το `-e` εξάγει και τα δύο. Για είδωλο ολόκληρου δίσκου, δώστε στο `-o` τον **τομέα έναρξης** της κατάτμησης από το `mmls` (μην τον μετατρέψετε σε byte). Αν η είσοδος είναι ήδη είδωλο κατάτμησης, παραλείψτε το `-o`.<sup>[[12]](#references)</sup>

```bash
sudo apt install sleuthkit
mmls disk.img                         # Note the partition start sector, e.g. 2048
mkdir recovered-deleted recovered-all
tsk_recover -o 2048 disk.img recovered-deleted/
tsk_recover -e -o 2048 disk.img recovered-all/
```

Αυτό το πέρασμα μπορεί να διατηρήσει ονόματα και διαδρομές που προέρχονται από το σύστημα αρχείων και δεν μπορούν να ανακτηθούν με ανάκτηση βάσει κεφαλίδων/υποσέλιδων· στη συνέχεια εκτελέστε Foremost, Scalpel ή PhotoRec για εγγραφές των οποίων τα μεταδεδομένα λείπουν ή δεν είναι αξιοποιήσιμα.<sup>[[12]](#references)</sup>

### <span class="translation-source-anchor" id="ddrescue--ddrescueview-imaging-failing-drives"></span>ddrescue + ddrescueview (απεικόνιση δίσκων που παρουσιάζουν βλάβες)

Όταν ένας φυσικός δίσκος είναι ασταθής, συνιστάται ως βέλτιστη πρακτική να **δημιουργήσετε πρώτα ένα είδωλό του** και να εκτελέσετε τα εργαλεία ανάκτησης μόνο στο είδωλο. Το `ddrescue` (έργο GNU) επικεντρώνεται στην αξιόπιστη αντιγραφή προβληματικών δίσκων, διατηρώντας αρχείο καταγραφής των μη αναγνώσιμων τομέων.

```bash
sudo apt install gddrescue ddrescueview   # On Debian-based systems
# First pass – try to get as much data as possible without retries
sudo ddrescue -f -n /dev/sdX suspect.img suspect.log
# Second pass – aggressive, 3 retries on the remaining bad areas
sudo ddrescue -d -r3 /dev/sdX suspect.img suspect.log

# Visualise the status map (green=good, red=bad)
 ddrescueview suspect.log
```

Η επιλογή **`--cluster-size`** καθορίζει πόσοι τομείς αντιγράφονται κάθε φορά· μικρότερες τιμές μπορούν να βοηθήσουν με αργούς δίσκους.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="extundelete--ext4magic-ext-34-undelete"></span>Extundelete / Ext4magic (αναίρεση διαγραφής σε EXT 3/4)

Αν το σύστημα αρχείων προέλευσης βασίζεται σε Linux EXT, ίσως μπορέσετε να ανακτήσετε πρόσφατα διαγραμμένα αρχεία **χωρίς πλήρη ανάκτηση**· αυτά τα εργαλεία που βασίζονται στο ημερολόγιο λειτουργούν σε αποπροσαρτημένο σύστημα αρχείων ή σε είδωλο μόνο για ανάγνωση.<sup>[[8]](#references)[[9]](#references)</sup>

```bash
# Attempt journal-based undelete (metadata must still be present)
extundelete disk.img --restore-all

# Multi-stage recovery from an ext4 image
ext4magic disk.img -M -d ./recovered
```

> **Σημείωση συμβατότητας** – το ext4magic έχει εγκαταλειφθεί· η σελίδα του έργου προειδοποιεί ότι τα τρέχοντα συστήματα αρχείων δεν είναι πλέον συμβατά με αυτό.<sup>[[10]](#references)</sup>

> 🛈 Αν το σύστημα αρχείων προσαρτήθηκε μετά τη διαγραφή, τα μπλοκ δεδομένων ενδέχεται να έχουν ήδη επαναχρησιμοποιηθεί – σε αυτή την περίπτωση εξακολουθεί να απαιτείται κατάλληλη ανάκτηση (Foremost/Scalpel).

### binvis

Δείτε τον [κώδικα](https://code.google.com/archive/p/binvis/) και το [εργαλείο της ιστοσελίδας](https://binvis.io/#/).

#### <span class="translation-source-anchor" id="features-of-binvis"></span>Δυνατότητες του BinVis

- Οπτικό και διαδραστικό **πρόγραμμα προβολής δομής**
- Πολλαπλά γραφήματα για διαφορετικά σημεία εστίασης
- Εστίαση σε τμήματα ενός δείγματος
- **Εντοπισμός συμβολοσειρών και πόρων**, π.χ. σε εκτελέσιμα PE ή ELF
- Εξαγωγή **μοτίβων** από αρχεία για κρυπτανάλυση
- **Εντοπισμός** αλγορίθμων συσκευασίας ή κωδικοποίησης
- **Αναγνώριση** στεγανογραφίας μέσω μοτίβων
- **Οπτική** σύγκριση δυαδικών αρχείων

Το BinVis αποτελεί εξαιρετικό **σημείο εκκίνησης για να εξοικειωθείτε με έναν άγνωστο στόχο** σε σενάριο ανάλυσης black-box.

Αφού ανακτήσετε ένα ύποπτο αρχείο, ακολουθήστε τη [ροή εργασίας αρχικής διαλογής στεγανογραφίας](../../../stego/workflow/README.md#quick-triage-checklist) για να διακρίνετε ενσωματωμένα αρχεία ή προσαρτημένα byte από την απόκρυψη σε επίπεδο περιεχομένου.

## <span class="translation-source-anchor" id="specific-data-carving-tools"></span>Εξειδικευμένα εργαλεία εξαγωγής δεδομένων

### FindAES

Αναζητά κλειδιά AES εντοπίζοντας τα χρονοδιαγράμματα κλειδιών τους. Μπορεί να εντοπίσει κλειδιά 128, 192 και 256 bit, όπως αυτά που χρησιμοποιούνται από τα TrueCrypt και BitLocker.

Λήψη [εδώ](https://sourceforge.net/projects/findaes/).

### <span class="translation-source-anchor" id="yara-x-triaging-carved-artefacts"></span>YARA-X (αρχική διαλογή εξαγμένων τεχνουργημάτων)

Το [YARA-X](https://github.com/VirusTotal/yara-x) είναι μια επανεγγραφή του YARA σε Rust, η οποία παρουσιάστηκε το 2024· το VirusTotal αναφέρει ότι ορισμένοι κανόνες κανονικών εκφράσεων και σύνθετων βρόχων μπορούν να εκτελούνται σημαντικά ταχύτερα.<sup>[[5]](#references)</sup> Το CLI του ονομάζεται `yr`, και η εντολή `scan` υποστηρίζει αναδρομικές σαρώσεις, καθορισμό αριθμού νημάτων και έξοδο μεταδεδομένων.<sup>[[6]](#references)</sup>

```bash
# Scan every carved object produced by bulk_extractor
yr scan --recursive --threads 8 --print-meta rules/index.yar out_folder/
```

## <span class="translation-source-anchor" id="complementary-tools"></span>Συμπληρωματικά εργαλεία

Μπορείτε να χρησιμοποιήσετε το [**viu** ](https://github.com/atanunq/viu)για να προβάλετε εικόνες από το τερματικό.  \
Μπορείτε να χρησιμοποιήσετε το εργαλείο γραμμής εντολών Linux **pdftotext** για να μετατρέψετε ένα PDF σε κείμενο και να το διαβάσετε.







## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Σημειώσεις έκδοσης Autopsy 4.21](https://github.com/sleuthkit/autopsy/releases/tag/autopsy-4.21.0)
- [2] [Αρχείο README του bulk_extractor v2.1.1](https://github.com/simsong/bulk_extractor/blob/v2.1.1/README.md)
- [3] [Αρχείο README των εργαλείων Python του bulk_extractor](https://raw.githubusercontent.com/simsong/bulk_extractor/v2.1.1/python/README.txt)
- [4] [Διέλευση διαδρομής στο binwalk (CVE-2022-4510) - Βάση δεδομένων συμβουλών ασφαλείας του GitHub](https://github.com/advisories/GHSA-3cm8-v4mc-gppg)
- [5] [Το YARA πέθανε, ζήτω το YARA-X - Ιστολόγιο VirusTotal](https://blog.virustotal.com/2024/05/yara-is-dead-long-live-yara-x.html)
- [6] [Εντολές CLI του YARA-X](https://virustotal.github.io/yara-x/docs/cli/commands/)
- [7] [Εγχειρίδιο του GNU ddrescue](https://www.gnu.org/software/ddrescue/manual/ddrescue_manual.html)
- [8] [extundelete](https://extundelete.sourceforge.net/)
- [9] [Εγχειρίδιο του ext4magic](https://ext4magic.sourceforge.net/manpage_en.html)
- [10] [Κατάσταση έργου του ext4magic](https://sourceforge.net/projects/ext4magic/)
- [11] [Αρχείο README του Binwalk v3](https://github.com/ReFirmLabs/binwalk/blob/master/README.md)
- [12] [The Sleuth Kit: Εγχειρίδιο του tsk_recover](https://sleuthkit.org/sleuthkit/man/tsk_recover.html)
- [13] [Αρχείο README του Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/README.md)
- [14] [Εγχειρίδιο του Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/man/scalpel3.1)
- [15] [Ροή εργασιών δοκιμών του Scalpel3](https://github.com/nolaforensix/scalpel3-release/blob/main/src/TESTS/cmdline.test)
{{#include ../../../banners/hacktricks-training.md}}
