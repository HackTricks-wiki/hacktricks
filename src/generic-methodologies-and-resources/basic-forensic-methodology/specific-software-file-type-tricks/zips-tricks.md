# <span class="translation-source-anchor" id="zips-tricks"></span>Κόλπα με ZIP

{{#include ../../../banners/hacktricks-training.md}}

**Εργαλεία γραμμής εντολών** για τη διαχείριση **αρχείων ZIP** είναι απαραίτητα για τη διάγνωση, την επιδιόρθωση και το σπάσιμο της προστασίας αρχείων ZIP. Ακολουθούν μερικά βασικά βοηθητικά προγράμματα:<sup>[[1]](#references)</sup>

- **`unzip`**: Αποκαλύπτει γιατί μπορεί να αποτύχει η αποσυμπίεση ενός αρχείου ZIP.
- **`zipdetails -v`**: Παρέχει λεπτομερή ανάλυση των πεδίων της μορφής αρχείων ZIP.<sup>[[3]](#references)</sup>
- **`zipinfo`**: Εμφανίζει τα περιεχόμενα ενός αρχείου ZIP χωρίς να τα εξάγει.
- **`zip -F input.zip --out output.zip`** και **`zip -FF input.zip --out output.zip`**: Δοκιμάζουν να επιδιορθώσουν κατεστραμμένα αρχεία ZIP.
- **[fcrackzip](https://github.com/hyc/fcrackzip)**: Εργαλείο για επιθέσεις λεξικού και ωμής βίας σε κωδικούς ZIP· η δυνατότητα επιτυχίας εξαρτάται από τον χώρο αναζήτησης των κωδικών.<sup>[[15]](#references)</sup>

Η [προδιαγραφή της μορφής αρχείων Zip](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT) παρέχει ολοκληρωμένες πληροφορίες για τη δομή και τα πρότυπα των αρχείων ZIP.<sup>[[4]](#references)</sup>

Τα παραδοσιακά αρχεία ZIP που προστατεύονται με κωδικό πρόσβασης αφήνουν συνήθως ορατά τα ονόματα και τα μεγέθη των αρχείων, σε αντίθεση με τις λειτουργίες κρυπτογράφησης κεφαλίδων που υποστηρίζονται από τα RAR και 7z. Μια επίθεση γνωστού απλού κειμένου στο ZipCrypto ανακτά **εσωτερικά κλειδιά κρυπτογράφησης**, όχι απαραίτητα τον αρχικό κωδικό πρόσβασης· τα κλειδιά αρκούν για την αποκρυπτογράφηση καταχωρίσεων που έχουν κρυπτογραφηθεί με τον ίδιο κωδικό πρόσβασης.<sup>[[13]](#references)</sup> Η επίθεση απαιτεί γνωστά byte της ροής **πριν από την κρυπτογράφηση**: για ένα αποθηκευμένο μέλος, αυτά είναι τα byte του αρχικού αρχείου, ενώ για ένα μέλος DEFLATE είναι τα συμπιεσμένα byte, κάτι που μπορεί να απαιτεί την ακριβή αναδημιουργία της εξόδου συμπίεσης.<sup>[[13]](#references)[[14]](#references)</sup> Δείτε την [Επίθεση ZIP γνωστού απλού κειμένου](../../../generic-hacking/brute-force.md#known-plaintext-zip-attack) για μια πρακτική ροή εργασίας. Για το υπόβαθρο της κρυπτανάλυσης, δείτε [την εργασία](https://math.ucr.edu/~mike/zipattacks.pdf) και [την αναλυτική παρουσίαση](https://www.hackthissite.org/articles/read/793).<sup>[[11]](#references)[[12]](#references)</sup> Αυτή η επίθεση ZipCrypto δεν εφαρμόζεται σε καταχωρίσεις ZIP κρυπτογραφημένες με AES.<sup>[[13]](#references)</sup>

---

## <span class="translation-source-anchor" id="anti-reversing-tricks-in-apks-using-manipulated-zip-headers"></span>Τεχνάσματα κατά της αντίστροφης μηχανικής σε APK με χρήση παραποιημένων κεφαλίδων ZIP

Τα σύγχρονα κακόβουλα προγράμματα εγκατάστασης Android χρησιμοποιούν μη έγκυρα μεταδεδομένα ZIP για να δυσλειτουργούν τα στατικά εργαλεία (jadx/apktool/unzip), ενώ διατηρούν τη δυνατότητα εγκατάστασης του APK στη συσκευή. Τα συνηθέστερα τεχνάσματα είναι τα εξής:<sup>[[2]](#references)</sup>

- Ψεύτικη κρυπτογράφηση με ορισμό του bit 0 στη σημαία γενικής χρήσης (GPBF) του ZIP
- Κατάχρηση μεγάλων ή προσαρμοσμένων πεδίων Extra για σύγχυση των αναλυτών
- Συγκρούσεις ονομάτων αρχείων/καταλόγων για απόκρυψη πραγματικών τεχνουργημάτων (π.χ. ένας κατάλογος με όνομα `classes.dex/` δίπλα στο πραγματικό `classes.dex`)

### <span class="translation-source-anchor" id="1-fake-encryption-gpbf-bit-0-set-without-real-crypto"></span>1) Ψεύτικη κρυπτογράφηση (ορισμένο bit 0 του GPBF) χωρίς πραγματική κρυπτογράφηση

Symptoms:
- Το `jadx-gui` αποτυγχάνει με σφάλματα όπως:
  
  ```
  java.util.zip.ZipException: invalid CEN header (encrypted entry)
  ```
- Το `unzip` ζητά κωδικό πρόσβασης για βασικά αρχεία APK, παρόλο που ένα έγκυρο APK δεν μπορεί να περιέχει κρυπτογραφημένα αρχεία `classes*.dex`, `resources.arsc` ή `AndroidManifest.xml`:
  
  ```bash
  unzip sample.apk
  [sample.apk] classes3.dex password:
    skipping: classes3.dex                          incorrect password
    skipping: AndroidManifest.xml/res/vhpng-xhdpi/mxirm.png  incorrect password
    skipping: resources.arsc/res/domeo/eqmvo.xml            incorrect password
    skipping: classes2.dex                          incorrect password
  ```

Εντοπισμός με το zipdetails:

```bash
zipdetails -v sample.apk | less
```

Εξετάστε τη σημαία γενικής χρήσης στις τοπικές και κεντρικές κεφαλίδες. Ενδεικτική είναι η τιμή με ορισμένο το bit 0 (Κρυπτογράφηση), ακόμη και για βασικές καταχωρίσεις:

```
Extract Zip Spec      2D '4.5'
General Purpose Flag  0A09
  [Bit 0]   1 'Encryption'
  [Bits 1-2] 1 'Maximum Compression'
  [Bit 3]   1 'Streamed'
  [Bit 11]  1 'Language Encoding'
```

Ευρετικός κανόνας: Αν ένα APK εγκαθίσταται και εκτελείται στη συσκευή, αλλά τα εργαλεία εμφανίζουν τις βασικές καταχωρίσεις ως «κρυπτογραφημένες», τότε το GPBF έχει παραποιηθεί.

Για να το διορθώσετε, μηδενίστε το bit 0 του GPBF τόσο στις κεφαλίδες τοπικών αρχείων (LFH) όσο και στις καταχωρίσεις του κεντρικού καταλόγου (CD). Ελάχιστο εργαλείο επιδιόρθωσης byte:

<details>
<summary>Ελάχιστο εργαλείο επιδιόρθωσης για μηδενισμό του bit του GPBF</summary>

```python
# gpbf_clear.py – clear encryption bit (bit 0) in ZIP local+central headers
import struct, sys

SIG_LFH = b"\x50\x4b\x03\x04"  # Local File Header
SIG_CDH = b"\x50\x4b\x01\x02"  # Central Directory Header

def patch_flags(buf: bytes, sig: bytes, flag_off: int):
    out = bytearray(buf)
    i = 0
    patched = 0
    while True:
        i = out.find(sig, i)
        if i == -1:
            break
        flags, = struct.unpack_from('<H', out, i + flag_off)
        if flags & 1:  # encryption bit set
            struct.pack_into('<H', out, i + flag_off, flags & 0xFFFE)
            patched += 1
        i += 4  # move past signature to continue search
    return bytes(out), patched

if __name__ == '__main__':
    inp, outp = sys.argv[1], sys.argv[2]
    data = open(inp, 'rb').read()
    data, p_lfh = patch_flags(data, SIG_LFH, 6)  # LFH flag at +6
    data, p_cdh = patch_flags(data, SIG_CDH, 8)  # CDH flag at +8
    open(outp, 'wb').write(data)
    print(f'Patched: LFH={p_lfh}, CDH={p_cdh}')
```

</details>

Usage:

```bash
python3 gpbf_clear.py obfuscated.apk normalized.apk
zipdetails -v normalized.apk | grep -A2 "General Purpose Flag"
```

Πρέπει να αλλάξει μόνο το bit 0: για παράδειγμα, το `0A09` γίνεται `0A08`, όχι `0000`. Αυτό το ελάχιστο εργαλείο επιδιόρθωσης σαρώνει τα ακατέργαστα byte για υπογραφές κεφαλίδων, οπότε byte που μοιάζουν με υπογραφές μέσα σε δεδομένα αρχείων μπορεί να προκαλέσουν εσφαλμένες αντιστοιχίσεις· εργαστείτε σε αντίγραφο και επιβεβαιώστε τη λίστα καταχωρίσεων και τις κεφαλίδες που προκύπτουν πριν χρησιμοποιήσετε το αποτέλεσμα.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="2-largecustom-extra-fields-to-break-parsers"></span>2) Μεγάλα/προσαρμοσμένα πεδία Extra για την αποδιοργάνωση αναλυτών

Οι εισβολείς τοποθετούν υπερμεγέθη πεδία Extra και ασυνήθιστα αναγνωριστικά στις κεφαλίδες, ώστε να προκαλέσουν προβλήματα στους αποσυμπιεστές. Στην πράξη, ενδέχεται να συναντήσετε προσαρμοσμένους δείκτες (π.χ. συμβολοσειρές όπως `JADXBLOCK`) ενσωματωμένους εκεί.

Inspection:

```bash
zipdetails -v sample.apk | sed -n '/Extra ID/,+4p' | head -n 50
```

Παραδείγματα που έχουν παρατηρηθεί: άγνωστα αναγνωριστικά όπως `0xCAFE` («Εκτελέσιμο Java») ή `0x414A` («JA:») που περιέχουν μεγάλα ωφέλιμα φορτία.<sup>[[2]](#references)</sup>

Ευρετικές μέθοδοι DFIR:
- Ειδοποιήστε όταν τα πεδία Extra είναι ασυνήθιστα μεγάλα σε βασικές καταχωρίσεις (`classes*.dex`, `AndroidManifest.xml`, `resources.arsc`).
- Αντιμετωπίστε τα άγνωστα αναγνωριστικά Extra σε αυτές τις καταχωρίσεις ως ύποπτα.

Πρακτικό μέτρο αντιμετώπισης: η ανακατασκευή του αρχείου (π.χ. επανασυμπίεση των εξαγόμενων αρχείων) αφαιρεί τα κακόβουλα πεδία Extra. Αν τα εργαλεία αρνούνται να εξαγάγουν αρχεία λόγω πλαστής κρυπτογράφησης, μηδενίστε πρώτα το bit 0 του GPBF όπως παραπάνω και έπειτα δημιουργήστε ξανά το αρχείο:

```bash
mkdir /tmp/apk
unzip -qq normalized.apk -d /tmp/apk
(cd /tmp/apk && zip -qr ../clean.apk .)
```

### <span class="translation-source-anchor" id="3-filedirectory-name-collisions-hiding-real-artifacts"></span>3) Συγκρούσεις ονομάτων αρχείων/καταλόγων (απόκρυψη πραγματικών τεχνουργημάτων)

Ένα ZIP μπορεί να περιέχει τόσο ένα αρχείο `X` όσο και έναν κατάλογο `X/`. Ορισμένα εργαλεία εξαγωγής και αποσυμπίεσης μπερδεύονται και ενδέχεται να επικαλύψουν ή να αποκρύψουν το πραγματικό αρχείο με μια καταχώριση καταλόγου. Αυτό έχει παρατηρηθεί σε καταχωρίσεις που συγκρούονται με βασικά ονόματα APK, όπως το `classes.dex`.

Διαλογή και ασφαλής εξαγωγή:

```bash
# List potential collisions (names that differ only by trailing slash)
zipinfo -1 sample.apk | awk '{n=$0; sub(/\/$/,"",n); print n}' | sort | uniq -d

# Extract while preserving the real files by renaming on conflict
unzip normalized.apk -d outdir
# When prompted:
# replace outdir/classes.dex? [y]es/[n]o/[A]ll/[N]one/[r]ename: r
# new name: unk_classes.dex
```

Προγραμματιστικός εντοπισμός μετά τη διόρθωση:

```python
from zipfile import ZipFile
from collections import defaultdict

with ZipFile('normalized.apk') as z:
    names = z.namelist()

collisions = defaultdict(list)
for n in names:
    base = n[:-1] if n.endswith('/') else n
    collisions[base].append(n)

for base, variants in collisions.items():
    if len(variants) > 1:
        print('COLLISION', base, '->', variants)
```

Ιδέες εντοπισμού για ομάδες blue team:
- Επισημάνετε APK των οποίων οι τοπικές κεφαλίδες δηλώνουν κρυπτογράφηση (bit 0 του GPBF = 1), αλλά εγκαθίστανται/εκτελούνται.
- Επισημάνετε μεγάλα/άγνωστα πεδία Extra σε βασικές καταχωρίσεις (αναζητήστε δείκτες όπως `JADXBLOCK`).
- Επισημάνετε συγκρούσεις διαδρομών (`X` και `X/`), ειδικά για τα `AndroidManifest.xml`, `resources.arsc`, `classes*.dex`.

---

## <span class="translation-source-anchor" id="other-malicious-zip-tricks-20242026"></span>Άλλα κακόβουλα τεχνάσματα ZIP (2024–2026)

### <span class="translation-source-anchor" id="concatenated-central-directories-multi-eocd-evasion"></span>Συνενωμένοι κεντρικοί κατάλογοι (παράκαμψη με πολλαπλά EOCD)

Σε μια εκστρατεία ηλεκτρονικού «ψαρέματος» το 2024, οι εισβολείς διένειμαν ένα ενιαίο blob που στην πραγματικότητα αποτελούνταν από **δύο αρχεία ZIP συνενωμένα**. Το καθένα είχε τη δική του εγγραφή End of Central Directory (EOCD) και τον δικό του κεντρικό κατάλογο. Διαφορετικοί εξαγωγείς ανέλυσαν διαφορετικούς καταλόγους (το 7-Zip διάβασε τον πρώτο, ενώ το WinRAR τον τελευταίο), επιτρέποντας στους επιτιθέμενους να κρύβουν payload που εμφανίζονταν μόνο σε ορισμένα εργαλεία· οι σαρωτές που ελέγχουν μόνο έναν κατάλογο μπορεί να μην εντοπίσουν το άλλο αρχείο.<sup>[[5]](#references)[[6]](#references)</sup>

**Εντολές αρχικής διαλογής**

```bash
# Count EOCD signatures
binwalk -R "PK\x05\x06" suspect.zip
# Show EOCD records and their central-directory offsets
zipdetails --scan -v suspect.zip | grep -ni -A2 "end central"
```

Αν εμφανίζεται περισσότερες από μία φορές το EOCD ή υπάρχουν προειδοποιήσεις «δεδομένα μετά το payload», διαχωρίστε το blob και ελέγξτε κάθε τμήμα:

```bash
# Recover the second archive from its first local-file-header offset.
binwalk -R "PK\x03\x04" suspect.zip
# Adjust OFF to the second archive's local-header offset from that output.
OFF=123456
dd if=suspect.zip bs=1 skip="$OFF" of=tail.zip
7z l tail.zip   # list hidden content
```

### <span class="translation-source-anchor" id="quoted-overlap--overlapping-entry-bombs-non-recursive"></span>Βόμβες επικάλυψης με παράθεση / επικαλυπτόμενες εγγραφές (μη αναδρομικές)

Οι βόμβες ZIP επικάλυψης με παράθεση δημιουργούν έναν μικρό **πυρήνα** (ένα εξαιρετικά συμπιεσμένο μπλοκ DEFLATE) και τον επαναχρησιμοποιούν σε επικαλυπτόμενες εγγραφές. Οι παραλλαγές πλήρους επικάλυψης κατευθύνουν πολλές εγγραφές του κεντρικού καταλόγου σε μία τοπική κεφαλίδα, ενώ οι παραλλαγές επικάλυψης με παράθεση παραθέτουν τοπικές κεφαλίδες μέσα σε ροές DEFLATE· η δημοσιευμένη κατασκευή επιτυγχάνει λόγο μεγαλύτερο από 28M:1 χωρίς ένθετα αρχεία.<sup>[[7]](#references)</sup>

**Γρήγορος εντοπισμός (διπλότυπα offset LFH)**

```python
# detect full-overlap variants by identical relative offsets
import struct, sys
buf=open(sys.argv[1],'rb').read()
off=0; seen=set()
while True:
    i = buf.find(b'PK\x01\x02', off)
    if i<0: break
    rel = struct.unpack_from('<I', buf, i+42)[0]
    if rel in seen:
        print('OVERLAP at offset', rel)
        break
    seen.add(rel); off = i+4
```

**Αντιμετώπιση**
- Εκτελέστε μια δοκιμαστική περιήγηση: `zipdetails -v file.zip | grep -n "Local Header Offset"` και συγκρίνετε τα αναφερόμενα offset των τοπικών κεφαλίδων και τις περιοχές συμπιεσμένων δεδομένων· τα διπλότυπα offset υποδεικνύουν παραλλαγές πλήρους επικάλυψης.<sup>[[7]](#references)[[8]](#references)</sup>
- Περιορίστε το συνολικό αποδεκτό μέγεθος μετά την αποσυμπίεση και τον αριθμό εγγραφών πριν από την εξαγωγή, χρησιμοποιώντας έναν parser· το `zipinfo -t file.zip` αναφέρει τα σύνολα, αλλά δεν επιβάλλει όριο ασφαλείας.<sup>[[8]](#references)</sup>
- Όταν πρέπει να γίνει εξαγωγή, εκτελέστε την μέσα σε cgroup/VM με όρια CPU και δίσκου (αποφύγετε καταρρεύσεις από ανεξέλεγκτη αποσυμπίεση).<sup>[[8]](#references)</sup>

---

### <span class="translation-source-anchor" id="local-header-vs-central-directory-parser-confusion"></span>Σύγχυση parser μεταξύ τοπικής κεφαλίδας και κεντρικού καταλόγου

Πρόσφατη έρευνα διαφορικής ανάλυσης έδειξε ότι η αμφισημία ZIP εξακολουθεί να είναι εκμεταλλεύσιμη σε σύγχρονες αλυσίδες εργαλείων. Η βασική ιδέα είναι απλή: κάποιο λογισμικό εμπιστεύεται την **Τοπική κεφαλίδα αρχείου (LFH)** , ενώ άλλο εμπιστεύεται τον **Κεντρικό κατάλογο (CD)**, οπότε ένα αρχείο μπορεί να παρουσιάζει διαφορετικά ονόματα αρχείων, διαδρομές, σχόλια, offset ή σύνολα εγγραφών σε διαφορετικά εργαλεία.<sup>[[9]](#references)</sup>

Πρακτικές επιθετικές χρήσεις:
- Κάντε ένα φίλτρο μεταφορτώσεων, έναν προκαταρκτικό έλεγχο AV ή έναν επικυρωτή πακέτων να βλέπει ένα αβλαβές αρχείο στον CD, ενώ το εργαλείο εξαγωγής χρησιμοποιεί διαφορετικό όνομα/διαδρομή LFH.
- Εκμεταλλευτείτε διπλότυπα ονόματα, εγγραφές που υπάρχουν μόνο σε μία δομή ή αμφίσημα μεταδεδομένα διαδρομής Unicode (για παράδειγμα, το Info-ZIP Unicode Path Extra Field `0x7075`), ώστε διαφορετικοί parser να ανασυνθέτουν διαφορετικές δενδρικές δομές.
- Συνδυάστε το με διέλευση διαδρομής για να μετατρέψετε μια «ακίνδυνη» προβολή του αρχείου σε δυνατότητα εγγραφής κατά την εξαγωγή. Για την πλευρά της εξαγωγής, δείτε την ενότητα [Διέλευση διαδρομής κατά την εξαγωγή αρχείων](../../../generic-hacking/archive-extraction-path-traversal.md).

Αρχική διαλογή DFIR:

```python
# compare Central Directory names against the referenced Local File Header names
import struct, sys
b = open(sys.argv[1], 'rb').read()
lfh = {}
i = 0
while (i := b.find(b'PK\x03\x04', i)) != -1:
    n, e = struct.unpack_from('<HH', b, i + 26)
    lfh[i] = b[i + 30:i + 30 + n].decode('utf-8', 'replace')
    i += 4
i = 0
while (i := b.find(b'PK\x01\x02', i)) != -1:
    n = struct.unpack_from('<H', b, i + 28)[0]
    off = struct.unpack_from('<I', b, i + 42)[0]
    cd = b[i + 46:i + 46 + n].decode('utf-8', 'replace')
    if off in lfh and cd != lfh[off]:
        print(f'NAME_MISMATCH off={off} cd={cd!r} lfh={lfh[off]!r}')
    i += 4
```

Συμπληρώστε την με:

```bash
zipdetails -v suspect.zip | less
zipinfo -v suspect.zip | grep -E "file name|offset|comment"
```

Heuristics:
- Για εισαγωγή όπου η ασφάλεια είναι κρίσιμη, απορρίψτε ή απομονώστε αρχεία με ασύμφωνα ονόματα LFH/CD, διπλότυπα ονόματα αρχείων, πολλαπλές εγγραφές EOCD ή τελικά byte μετά το τελευταίο EOCD.<sup>[[9]](#references)[[10]](#references)</sup>
- Αντιμετωπίστε ως ύποπτα τα ZIP που χρησιμοποιούν ασυνήθιστα επιπλέον πεδία διαδρομής Unicode ή ασύμφωνα σχόλια, αν διαφορετικά εργαλεία διαφωνούν ως προς τη δενδρική δομή των εξαγόμενων αρχείων.<sup>[[4]](#references)[[9]](#references)</sup>
- Αν η ανάλυση είναι σημαντικότερη από τη διατήρηση των αρχικών byte, ανασυσκευάστε το αρχείο με αυστηρό parser μετά την εξαγωγή σε sandbox και συγκρίνετε τη λίστα αρχείων που προκύπτει με τα αρχικά μεταδεδομένα.

Αυτό έχει σημασία και πέρα από τα οικοσυστήματα πακέτων: η ίδια κατηγορία αμφισημίας μπορεί να κρύβει payload από πύλες ηλεκτρονικού ταχυδρομείου, στατικούς σαρωτές και προσαρμοσμένες διοχετεύσεις εισαγωγής που «ρίχνουν μια ματιά» στα περιεχόμενα ZIP προτού διαφορετικό εργαλείο εξαγωγής χειριστεί το αρχείο.<sup>[[9]](#references)</sup>

---





## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οδηγός πεδίου ψηφιακής εγκληματολογίας CTF (ιστολόγιο του Mike, κατηγορία CTF)](https://michael-myers.github.io/blog/categories/ctf/)
- [2] [GodFather – Μέρος 1 – Ένα dropper πολλαπλών σταδίων (αντι-αντίστροφη μηχανική APK ZIP)](https://shindan.io/blog/godfather-part-1-a-multistage-dropper)
- [3] [zipdetails (σενάριο IO::Compress)](https://metacpan.org/dist/IO-Compress/view/bin/zipdetails)
- [4] [Προδιαγραφή μορφής αρχείου ZIP (PKWARE APPNOTE.TXT)](https://pkware.cachefly.net/webdocs/casestudies/APPNOTE.TXT)
- [5] [Η ευέλικτη δομή των αρχείων ZIP αξιοποιείται για την απόκρυψη κακόβουλου λογισμικού χωρίς να εντοπίζεται (Perception Point)](https://perception-point.io/news/flexible-structure-of-zip-archives-exploited-to-hide-malware-undetected/)
- [6] [Οι χάκερ κρύβουν κακόβουλο λογισμικό σε νέα επίθεση μέσω αρχείων ZIP — συνενωμένοι κεντρικοί κατάλογοι ZIP](https://www.tomshardware.com/tech-industry/cyber-security/hackers-bury-malware-in-new-zip-file-attack-combining-multiple-zips-into-one-bypasses-antivirus-protections)
- [7] [Μια καλύτερη βόμβα ZIP (David Fifield, USENIX WOOT 2019)](https://www.usenix.org/system/files/woot19-paper_fifield_0.pdf)
- [8] [Κατανόηση των βομβών ZIP: κατασκευή πυρήνα με επικαλύψεις/επικαλύψεις σε παράθεση](https://ubos.tech/news/understanding-zip-bombs-construction-risks-and-mitigation-2/)
- [9] [Το δικό μου ZIP δεν είναι το δικό σου ZIP: Εντοπισμός και εκμετάλλευση σημασιολογικών διαφορών μεταξύ αναλυτών ZIP (USENIX Security 2025)](https://www.usenix.org/conference/usenixsecurity25/presentation/you)
- [10] [Αποτροπή επιθέσεων σύγχυσης αναλυτών ZIP σε προγράμματα εγκατάστασης πακέτων Python](https://blog.pypi.org/posts/2025-08-07-wheel-archive-confusion-attacks/)
- [11] [Επιθέσεις ZIP με μειωμένο γνωστό απλό κείμενο (Michael Stay, AccessData Corporation)](https://math.ucr.edu/~mike/zipattacks.pdf)
- [12] [Hack This Site: Ρεαλιστική διαδικτυακή αποστολή, Επίπεδο 15 (επίθεση ZIP με γνωστό απλό κείμενο)](https://www.hackthissite.org/articles/read/793)
- [13] [Χρήση του bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [14] [Εκμάθηση του bkcrack με γνωστό απλό κείμενο](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [15] [Αποθετήριο fcrackzip](https://github.com/hyc/fcrackzip)
{{#include ../../../banners/hacktricks-training.md}}
