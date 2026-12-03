# <span class="translation-source-anchor" id="crypto-ctf-workflow"></span>Ροή εργασίας CTF Κρυπτογραφίας

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="triage-checklist"></span>Λίστα ελέγχου αρχικής αξιολόγησης

1. Προσδιορίστε τι έχετε: κωδικοποίηση, κρυπτογράφηση, κατακερματισμό, υπογραφή ή MAC.
2. Καθορίστε τι μπορείτε να ελέγξετε: απλό κείμενο/κρυπτοκείμενο, IV/nonce, κλειδί, oracle (padding/σφάλμα/χρονισμός), μερική διαρροή.
3. Κατηγοριοποιήστε: συμμετρική (AES/CTR/GCM), δημόσιου κλειδιού (RSA/ECC), hash/MAC (SHA/MD5/HMAC), κλασική (Vigenere/XOR).
4. Εφαρμόστε πρώτα τους ελέγχους με τη μεγαλύτερη πιθανότητα επιτυχίας: αποκωδικοποίηση επιπέδων, XOR με γνωστό απλό κείμενο, επαναχρησιμοποίηση nonce, λανθασμένη χρήση λειτουργίας, συμπεριφορά oracle.
5. Προχωρήστε σε προηγμένες μεθόδους μόνο αν χρειάζεται: πλέγματα (LLL/Coppersmith), SMT/Z3, πλευρικά κανάλια.

## <span class="translation-source-anchor" id="online-resources--utilities"></span>Διαδικτυακοί πόροι και βοηθητικά εργαλεία

Είναι χρήσιμα όταν η εργασία αφορά την αναγνώριση και την αφαίρεση επιπέδων κωδικοποίησης ή όταν χρειάζεστε γρήγορη επιβεβαίωση μιας υπόθεσης.

### <span class="translation-source-anchor" id="hash-lookups"></span>Αναζητήσεις hash

- Αναζητήστε το hash μιας πρόκλησης όταν είναι γνωστό ότι είναι συνθετικό/δημόσιο.
- CrackStation.<sup>[[1]](#references)</sup>
- MD5Decrypt.<sup>[[2]](#references)</sup>
- Αναζήτηση στο hashes.org.<sup>[[3]](#references)</sup>
- OnlineHashCrack.<sup>[[4]](#references)</sup>
- GPUHash.me.<sup>[[5]](#references)</sup>
- Εργαλειοθήκη κατακερματισμού.<sup>[[6]](#references)</sup>

Μην υποβάλλετε πραγματικά hash κωδικών πρόσβασης ή εμπιστευτικό υλικό πρόκλησης σε υπηρεσίες αναζήτησης τρίτων. Προτιμήστε επίθεση με λεξικό λέξεων και κανόνες εκτός σύνδεσης, όταν υπάρχει ανησυχία για την αποκάλυψη, τους όρους χρήσης ή τους κανόνες του διαγωνισμού.

### <span class="translation-source-anchor" id="identification-helpers"></span>Βοηθήματα αναγνώρισης

- CyberChef (Magic, αποκωδικοποίηση και μετατροπή).<sup>[[7]](#references)</sup>
- dCode (περιβάλλον δοκιμών κρυπτογράφησης/κωδικοποίησης).<sup>[[8]](#references)</sup>
- Boxentriq (λύτες κρυπτογράφησης αντικατάστασης).<sup>[[9]](#references)</sup>

### <span class="translation-source-anchor" id="practice-platforms--references"></span>Πλατφόρμες εξάσκησης / αναφορές

- CryptoHack (πρακτικές προκλήσεις κρυπτογραφίας).<sup>[[10]](#references)</sup>
- Cryptopals (κλασικές παγίδες της σύγχρονης κρυπτογραφίας).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="automated-decoding"></span>Αυτοματοποιημένη αποκωδικοποίηση

- Ciphey.<sup>[[12]](#references)</sup>
- python-codext (δοκιμάζει πολλές βάσεις/κωδικοποιήσεις).<sup>[[13]](#references)</sup>

Για πηγαίο κώδικα εσωτερικών γλωσσών και προσαρμοσμένη κατάσταση διερμηνευτή, δείτε το [Crypto CTF Misc](../ctf-misc/).

## <span class="translation-source-anchor" id="encodings--classical-ciphers"></span>Κωδικοποιήσεις και κλασικοί κρυπτογραφικοί κώδικες

### <span class="translation-source-anchor" id="technique"></span>Τεχνική

Πολλές εργασίες κρυπτογραφίας σε CTF είναι μετασχηματισμοί σε επίπεδα: κωδικοποίηση βάσης + απλή αντικατάσταση + συμπίεση. Στόχος είναι να εντοπίσετε τα επίπεδα και να τα αφαιρέσετε με ασφάλεια.

### <span class="translation-source-anchor" id="encodings-try-many-bases"></span>Κωδικοποιήσεις: δοκιμάστε πολλές βάσεις

Αν υποψιάζεστε κωδικοποίηση σε επίπεδα (base64 → base32 → …), δοκιμάστε:

- Το «Magic» του CyberChef
- `codext` (python-codext): `codext <string>`

Συνήθεις ενδείξεις:

- Base64: `A-Za-z0-9+/=` (το συμπλήρωμα `=` είναι συνηθισμένο)
- Base32: `A-Z2-7=` (συχνά υπάρχει πολύ συμπλήρωμα `=`)
- Ascii85/Base85: πυκνά σημεία στίξης· μερικές φορές περικλείεται σε `<~ ~>`

### <span class="translation-source-anchor" id="substitution--monoalphabetic"></span>Αντικατάσταση / μονοαλφαβητική κρυπτογράφηση

- Επίλυση κρυπτογραμμάτων Boxentriq.<sup>[[9]](#references)</sup>
- quipqiup.<sup>[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="known-plaintext-recovery-of-substituted-base32-filenames"></span>Ανάκτηση με γνωστό απλό κείμενο ονομάτων αρχείων Base32 με αντικατάσταση

Όταν ένα συγκαλυμμένο όνομα αρχείου χρησιμοποιεί μόνο `a-z2-7`, επεκτείνεται σε περίπου `ceil(8 * byte_length / 5)` χαρακτήρες μετά την αφαίρεση μιας σταθερής κατάληξης και το ίδιο απλό κείμενο παράγει την ίδια έξοδο σε διαφορετικά αρχεία, ελέγξτε την **Base32 χωρίς συμπλήρωση, ακολουθούμενη από αντικατάσταση συμβόλων σταθερής αντιστοίχισης**. Αυτές οι ενδείξεις δεν αποτελούν από μόνες τους απόδειξη. Συγκεντρώστε προβλέψιμα ονόματα αρχείων και τα αντίστοιχα κρυπτοκείμενά τους, διατηρήστε τα πεζά και κεφαλαία, κωδικοποιήστε κάθε απλό κείμενο σε Base32 και ευθυγραμμίστε τα σύμβολα ανά θέση. Κάθε επαναλαμβανόμενο σύμβολο του απλού κειμένου πρέπει να αντιστοιχεί στο ίδιο σύμβολο κρυπτοκειμένου, ενώ και η αντίστροφη αντιστοίχιση πρέπει να είναι μοναδική. Σε μία περίπτωση ransomware, τα `ntuser.ini` και `NTUSER.DAT` παρείχαν τέτοια ζεύγη· έτσι ανακτήθηκαν ονόματα αρχείων, **όχι περιεχόμενα αρχείων ή κλειδιά κρυπτογράφησης**.<sup>[[28]](#references)</sup>

```python
import base64
pairs = [("ntuser.ini", "zsub5mdlekr37dx4"), ("NTUSER.DAT", "4s5l5tul5kr6kv5t")]
forward, inverse = {}, {}
for name, ciphertext in pairs:
    b32 = base64.b32encode(name.encode("ascii")).decode().lower().rstrip("=")
    assert len(b32) == len(ciphertext)
    for p, c in zip(b32, ciphertext):
        assert forward.get(p, c) == c and inverse.get(c, p) == p
        forward[p], inverse[c] = c, p
target = "4s5l5tul5kr6kv5t"  # Remove the fixed suffix first
b32 = "".join(inverse[c] for c in target)
clear = base64.b32decode(b32.upper() + "=" * (-len(b32) % 8))
assert "".join(forward[c] for c in b32) == target
print(clear.decode("ascii"))
```

Αν ένας στόχος περιέχει σύμβολα χωρίς αντιστοίχιση, αποκτήστε περισσότερα γνωστά ζεύγη ή αναδιατάξτε μόνο τις αντιστοιχίσεις των αχρησιμοποίητων συμβόλων Base32. Επαναφέρετε τη συμπλήρωση ώστε το μήκος να είναι πολλαπλάσιο του οκτώ, απορρίψτε μη έγκυρα Base32 και μη εκτυπώσιμα αποκωδικοποιημένα ονόματα και, στη συνέχεια, κωδικοποιήστε ξανά τους υποψήφιους που απομένουν και συγκρίνετε το **ολόκληρο** αρχικό κρυπτοκείμενο. Τα επαναλαμβανόμενα μπλοκ κρυπτοκειμένου μπορούν να προσφέρουν πρόσθετες εικασίες: στην παραπάνω περίπτωση, το `3gpng2wv` αντιστοιχίστηκε ξανά στο Base32 `gaydambq`, το οποίο αποκωδικοποιείται σε πέντε μηδενικά ASCII. Ένας εκτυπώσιμος υποψήφιος από μόνος του δεν αποτελεί μοναδική απόδειξη.<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="caesar--rot--atbash"></span>Καίσαρας / ROT / Άτμπας

- Αυτόματος αποκωδικοποιητής κρυπτογράφησης Caesar της Nayuki.<sup>[[15]](#references)</sup>
- Εργαλείο Atbash της Rumkin.<sup>[[16]](#references)</sup>

### Vigenère

- Εργαλείο Vigenère του dCode.<sup>[[8]](#references)</sup>
- Επίλυση Vigenère της Guballa.<sup>[[17]](#references)</sup>

### <span class="translation-source-anchor" id="bacon-cipher"></span>Κρυπτογράφημα Bacon

Συχνά εμφανίζεται ως ομάδες 5 bit ή 5 γραμμάτων:

```
00111 01101 01010 00000 ...
AABBB ABBAB ABABA AAAAA ...
```

### <span class="translation-source-anchor" id="morse"></span>Μορς

```
.... --- .-.. -.-. .- .-. .- -.-. --- .-.. .-
```

### <span class="translation-source-anchor" id="runes"></span>Ρούνοι

Οι ρούνοι είναι συχνά αλφάβητα αντικατάστασης· αναζητήστε «futhark cipher» και δοκιμάστε πίνακες αντιστοίχισης.

## <span class="translation-source-anchor" id="compression-in-challenges"></span>Συμπίεση σε προκλήσεις

### <span class="translation-source-anchor" id="technique-1"></span>Τεχνική

Η συμπίεση εμφανίζεται διαρκώς ως πρόσθετο επίπεδο (zlib/deflate/gzip/xz/zstd), μερικές φορές σε ένθετη μορφή. Αν το αποτέλεσμα σχεδόν αναλύεται σωστά, αλλά μοιάζει με ακατανόητα δεδομένα, υποψιαστείτε συμπίεση.

### <span class="translation-source-anchor" id="quick-identification"></span>Γρήγορη αναγνώριση

- `file <blob>`
- Αναζητήστε μαγικά byte:
  - gzip: `1f 8b`
  - zlib: συνήθως `78 01`, `78 5e`, `78 9c` ή `78 da` (το δεύτερο byte εξαρτάται από τις σημαίες συμπίεσης)
  - zip: `50 4b 03 04`
  - bzip2: `42 5a 68` (`BZh`)
  - xz: `fd 37 7a 58 5a 00`
  - zstd: `28 b5 2f fd`

### <span class="translation-source-anchor" id="raw-deflate"></span>Ακατέργαστο DEFLATE

Το CyberChef διαθέτει **Raw Deflate/Raw Inflate**, που συχνά είναι η ταχύτερη επιλογή όταν το blob φαίνεται συμπιεσμένο, αλλά το `zlib` αποτυγχάνει.

### <span class="translation-source-anchor" id="useful-cli"></span>Χρήσιμη εντολή CLI

```bash
python3 - blob.bin <<'PY'
import sys, zlib
data = open(sys.argv[1], 'rb').read()
for wbits in [zlib.MAX_WBITS, -zlib.MAX_WBITS]:
  try:
    print(zlib.decompress(data, wbits=wbits)[:200])
  except Exception:
    pass
PY
```

## <span class="translation-source-anchor" id="common-ctf-crypto-constructs"></span>Συνηθισμένα κρυπτογραφικά μοτίβα σε CTF

### <span class="translation-source-anchor" id="technique-2"></span>Τεχνική

Αυτά εμφανίζονται συχνά επειδή πρόκειται για ρεαλιστικά λάθη προγραμματιστών ή για συνηθισμένες βιβλιοθήκες που χρησιμοποιούνται λανθασμένα. Συνήθως ο στόχος είναι η αναγνώρισή τους και η εφαρμογή μιας γνωστής διαδικασίας εξαγωγής ή ανακατασκευής.

### Fernet

Τυπική ένδειξη: δύο συμβολοσειρές Base64 (token + κλειδί).

- Αποκωδικοποιητής/σημειώσεις: αποκωδικοποιητής Fernet του Asecuritysite.<sup>[[18]](#references)</sup>
- Σε Python: `from cryptography.fernet import Fernet`

### <span class="translation-source-anchor" id="shamir-secret-sharing"></span>Διαμοιρασμός μυστικού Shamir

Αν δείτε πολλαπλά μερίδια και αναφέρεται ένα κατώφλι `t`, πιθανότατα πρόκειται για Shamir.

- Διαδικτυακό εργαλείο ανακατασκευής (μόνο για μερίδια CTF που δεν περιέχουν ευαίσθητα δεδομένα).<sup>[[19]](#references)</sup>

### <span class="translation-source-anchor" id="openssl-salted-formats"></span>Μορφές OpenSSL με salt

Μερικές φορές τα CTF παρέχουν εξόδους `openssl enc` (η επικεφαλίδα συχνά αρχίζει με `Salted__`).

Βοηθητικά εργαλεία brute force:

- `bruteforce-salted-openssl`.<sup>[[20]](#references)</sup>
- `easy_BFopensslCTF`.<sup>[[21]](#references)</sup>

### <span class="translation-source-anchor" id="general-toolset"></span>Γενικό σύνολο εργαλείων

- RsaCtfTool.<sup>[[22]](#references)</sup>
- featherduster.<sup>[[23]](#references)</sup>
- cryptovenom.<sup>[[24]](#references)</sup>

## <span class="translation-source-anchor" id="recommended-local-setup"></span>Προτεινόμενη τοπική εγκατάσταση

Πρακτικό σύνολο εργαλείων CTF:

- Python μαζί με το `pycryptodome` για συμμετρικές κρυπτογραφικές λειτουργίες και γρήγορη πρωτοτυποποίηση.<sup>[[25]](#references)</sup>
- SageMath για αρθρωτή αριθμητική, CRT, πλέγματα και εργασία με RSA/ECC.<sup>[[26]](#references)</sup>
- Z3 για προκλήσεις βασισμένες σε περιορισμούς (όταν η κρυπτογραφία ανάγεται σε περιορισμούς).<sup>[[27]](#references)</sup>

Προτεινόμενα πακέτα Python:

```bash
pip install pycryptodome gmpy2 sympy pwntools z3-solver
```



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [CrackStation](https://crackstation.net/)
- [2] [MD5Decrypt](https://md5decrypt.net/)
- [3] [αναζήτηση στο hashes.org](https://hashes.org/search.php)
- [4] [OnlineHashCrack](https://www.onlinehashcrack.com/)
- [5] [GPUHash.me](https://gpuhash.me/)
- [6] [Εργαλειοθήκη κατακερματισμού](https://hashtoolkit.com/reverse-hash)
- [7] [GCHQ CyberChef](https://gchq.github.io/CyberChef/)
- [8] [εργαλεία dCode](https://www.dcode.fr/tools-list)
- [9] [εργαλεία αποκρυπτογράφησης κωδικών του Boxentriq](https://www.boxentriq.com/code-breaking)
- [10] [CryptoHack](https://cryptohack.org/)
- [11] [Cryptopals](https://cryptopals.com/)
- [12] [Ciphey](https://github.com/Ciphey/Ciphey)
- [13] [python-codext](https://github.com/dhondta/python-codext)
- [14] [quipqiup](https://quipqiup.com/)
- [15] [Nayuki - Αυτόματη αποκρυπτογράφηση κρυπτογραφήματος Καίσαρα](https://www.nayuki.io/page/automatic-caesar-cipher-breaker-javascript)
- [16] [Rumkin - κρυπτογράφημα Atbash](https://rumkin.com/tools/cipher/atbash/)
- [17] [Επίλυση κρυπτογραφήματος Vigenère από το Guballa](https://www.guballa.de/vigenere-solver)
- [18] [Asecuritysite - αποκωδικοποιητής Fernet](https://asecuritysite.com/encryption/ferdecode)
- [19] [ανασύνθεση διαμοιρασμού μυστικού Shamir](https://christian.gen.co/secrets/)
- [20] [bruteforce-salted-openssl](https://github.com/glv2/bruteforce-salted-openssl)
- [21] [easy_BFopensslCTF](https://github.com/carlospolop/easy_BFopensslCTF)
- [22] [RsaCtfTool](https://github.com/RsaCtfTool/RsaCtfTool)
- [23] [featherduster](https://github.com/nccgroup/featherduster)
- [24] [cryptovenom](https://github.com/lockedbyte/cryptovenom)
- [25] [Τεκμηρίωση του PyCryptodome](https://pycryptodome.readthedocs.io/en/latest/)
- [26] [SageMath](https://www.sagemath.org/)
- [27] [Z3](https://github.com/Z3Prover/z3)
- [28] [Έρευνα όρασης – Σπάσιμο σχημάτων κρυπτογράφησης με τον εύκολο τρόπο](https://labs.eye.security/breaking-encryption-schemes-the-lazy-way/)
{{#include ../../banners/hacktricks-training.md}}
