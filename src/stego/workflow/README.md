# <span class="translation-source-anchor" id="stego-workflow"></span>Ροή εργασίας Stego

{{#include ../../banners/hacktricks-training.md}}

Τα περισσότερα προβλήματα stego λύνονται γρηγορότερα με συστηματική διαλογή παρά με τη δοκιμή τυχαίων εργαλείων.

## <span class="translation-source-anchor" id="core-flow"></span>Βασική ροή

### <span class="translation-source-anchor" id="quick-triage-checklist"></span>Λίστα γρήγορου ελέγχου

Στόχος είναι να απαντήσετε αποτελεσματικά σε δύο ερωτήσεις:

1. Ποιος είναι ο πραγματικός περιέκτης/μορφότυπος;
2. Βρίσκεται το ωφέλιμο φορτίο στα μεταδεδομένα, σε προσαρτημένα byte, σε ενσωματωμένα αρχεία ή σε stego στο επίπεδο του περιεχομένου;

#### <span class="translation-source-anchor" id="1-identify-the-container"></span>1) Αναγνωρίστε τον περιέκτη

```bash
file target
ls -lah target
```

Αν το `file` διαφωνεί με την επέκταση, εξετάστε την υπογραφή αντί να εμπιστευτείτε την κατάληξη. Το `file` βασίζεται επίσης σε ευρετικές μεθόδους και μπορεί να παραπλανηθεί από κακοσχηματισμένες εισόδους ή εισόδους πολυγλωσσικού τύπου. Όπου αρμόζει, αντιμετωπίστε τις κοινές μορφές ως περιέκτες (για παράδειγμα, τα έγγραφα OOXML είναι πακέτα ZIP).<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="2-look-for-metadata-and-obvious-strings"></span>2) Αναζητήστε μεταδεδομένα και προφανείς συμβολοσειρές

```bash
exiftool target
strings -n 6 target | head
strings -n 6 target | tail
```

Δοκιμάστε πολλαπλές κωδικοποιήσεις:

```bash
strings -e l -n 6 target | head
strings -e b -n 6 target | head
```

#### <span class="translation-source-anchor" id="3-check-for-appended-data--embedded-files"></span>3) Ελέγξτε για προσαρτημένα δεδομένα / ενσωματωμένα αρχεία

```bash
binwalk target
binwalk -e target
```

Αν η εξαγωγή αποτύχει, αλλά αναφέρονται υπογραφές, εξαγάγετε χειροκίνητα τα δεδομένα από τις θέσεις μετατόπισης με το `dd` και εκτελέστε ξανά το `file` στην εξαγμένη περιοχή.

Αν το αρχικό στοιχείο είναι εικόνα δίσκου και όχι ανακτημένο αρχείο, χρησιμοποιήστε πρώτα τα [εργαλεία εγκληματολογικής ανάκτησης και εξαγωγής αρχείων](../../generic-methodologies-and-resources/basic-forensic-methodology/partitions-file-systems-carving/file-data-carving-recovery-tools.md) για να ανακτήσετε πιθανά αρχεία· έπειτα συνεχίστε αυτή τη ροή εργασίας για κάθε αρχείο.

#### <span class="translation-source-anchor" id="4-if-image"></span>4) Αν πρόκειται για εικόνα

- Εξετάστε τις ανωμαλίες: `magick identify -verbose file`
- Αν είναι PNG/BMP, απαριθμήστε τα επίπεδα bit/LSB: `zsteg -a file.png`
- Επικυρώστε τη δομή PNG: `pngcheck -v file.png`
- Χρησιμοποιήστε οπτικά φίλτρα (Stegsolve / StegoVeritas) όταν το περιεχόμενο μπορεί να αποκαλυφθεί μέσω μετασχηματισμών καναλιών/επιπέδων

#### <span class="translation-source-anchor" id="5-if-audio"></span>5) Αν πρόκειται για ήχο

- Ξεκινήστε με το φασματογράφημα (Sonic Visualiser)
- Αποκωδικοποιήστε/επιθεωρήστε τις ροές: `ffmpeg -v info -i file -f null -`
- Αν ο ήχος μοιάζει με δομημένους τόνους, δοκιμάστε αποκωδικοποίηση DTMF

### <span class="translation-source-anchor" id="bread-and-butter-tools"></span>Βασικά εργαλεία

Εντοπίζουν συνηθισμένες περιπτώσεις σε επίπεδο κοντέινερ: μεταδεδομένα, προσαρτημένα bytes και ενσωματωμένα αρχεία που μεταμφιέζονται μέσω της επέκτασης.<sup>[[1]](#references)[[3]](#references)</sup>

#### Binwalk

```bash
binwalk file
binwalk -e file
binwalk --dd '.*' file
```

Αποθετήριο: https://github.com/ReFirmLabs/binwalk

#### Foremost

```bash
foremost -i file
```

Αποθετήριο έργου: `korczis/foremost`.<sup>[[4]](#references)</sup>

#### Exiftool / Exiv2

```bash
exiftool file
exiv2 file
```

#### file / strings

```bash
file file
strings -n 6 file
```

#### cmp

```bash
cmp original.jpg stego.jpg -b -l
```

### <span class="translation-source-anchor" id="containers-appended-data-and-polyglot-tricks"></span>Κοντέινερ, προσαρτημένα δεδομένα και τεχνάσματα πολυγλωσσικών αρχείων

Πολλές προκλήσεις στεγανογραφίας αφορούν επιπλέον bytes μετά από ένα έγκυρο αρχείο ή ενσωματωμένα αρχεία αρχειοθέτησης που μεταμφιέζονται μέσω της επέκτασης.

#### <span class="translation-source-anchor" id="appended-payloads"></span>Προσαρτημένα δεδομένα

Πολλές μορφές αγνοούν τα bytes που ακολουθούν. Ένα ZIP/PDF/σενάριο μπορεί να προσαρτηθεί σε ένα κοντέινερ εικόνας/ήχου.

Γρήγοροι έλεγχοι:

```bash
binwalk file
tail -c 200 file | xxd
```

Αν γνωρίζετε τη θέση, εξαγάγετε τα δεδομένα με `dd`:

```bash
dd if=file of=carved.bin bs=1 skip=<offset>
file carved.bin
```

#### <span class="translation-source-anchor" id="magic-bytes"></span>Μαγικά bytes

Όταν το `file` μπερδεύεται, αναζητήστε μαγικά bytes με το `xxd` και συγκρίνετέ τα με γνωστές υπογραφές:

```bash
xxd -g 1 -l 32 file
```

#### <span class="translation-source-anchor" id="zip-in-disguise"></span>ZIP σε μεταμφίεση

Δοκιμάστε τα `7z` και `unzip`, ακόμη κι αν η επέκταση δεν υποδεικνύει ZIP:

```bash
7z l file
unzip -l file
```

### <span class="translation-source-anchor" id="near-stego-oddities"></span>Παράδοξα κοντά στη στεγανογραφία

Σύνδεσμοι για μοτίβα που εμφανίζονται συχνά δίπλα στη στεγανογραφία (QR από δυαδικά δεδομένα, Μπράιγ κ.λπ.).

#### <span class="translation-source-anchor" id="qr-codes-from-binary"></span>Κωδικοί QR από δυαδικά δεδομένα

Αν το μήκος ενός blob είναι τέλειο τετράγωνο, μπορεί να περιέχει ακατέργαστα pixel για μια εικόνα/έναν κωδικό QR.

```python
import math
math.isqrt(2500)  # 50
```

Εργαλείο μετατροπής δυαδικών δεδομένων σε εικόνα:

- Βοηθητικό εργαλείο δυαδικών εικόνων dCode.<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="braille"></span>Μπράιγ

- Μεταφραστής Μπράιγ Branah.<sup>[[6]](#references)</sup>

Για ευρύτερες συλλογές εργαλείων στεγανογραφίας και πόρους για συγκεκριμένες τεχνικές, δείτε το πακέτο stego-toolkit και την επιμελημένη λίστα του 0xRick.<sup>[[1]](#references)[[7]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [DominicBreuker/stego-toolkit - Εικόνα Docker με τα δημοφιλέστερα εργαλεία στεγανογραφίας συγκεντρωμένα σε ένα πακέτο](https://github.com/DominicBreuker/stego-toolkit)
- [2] [Daston et al. — Συμβάσεις ανοιχτής συσκευασίας ECMA-376](https://ecma-international.org/publications-and-standards/standards/ecma-376/)
- [3] [ReFirmLabs/binwalk](https://github.com/ReFirmLabs/binwalk)
- [4] [korczis/foremost](https://github.com/korczis/foremost)
- [5] [dCode — Δυαδική εικόνα](https://www.dcode.fr/binary-image)
- [6] [Branah — Μεταφραστής Μπράιγ](https://www.branah.com/braille-translator)
- [7] [0xRick - Πόροι στεγανογραφίας](https://0xrick.github.io/lists/stego/)

{{#include ../../banners/hacktricks-training.md}}
