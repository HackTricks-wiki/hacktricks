# <span class="translation-source-anchor" id="homograph--homoglyph-attacks-in-phishing"></span>Επιθέσεις ομόγραφων / ομόγλυφων χαρακτήρων στο phishing

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="overview"></span>Επισκόπηση

Μια επίθεση ομόγραφων (γνωστή και ως επίθεση ομόγλυφων χαρακτήρων) εκμεταλλεύεται το γεγονός ότι πολλά **σημεία κώδικα Unicode από μη λατινικές γραφές είναι οπτικά πανομοιότυπα ή εξαιρετικά παρόμοια με χαρακτήρες ASCII**. Αντικαθιστώντας έναν ή περισσότερους λατινικούς χαρακτήρες με οπτικά παρόμοιους χαρακτήρες, ένας επιτιθέμενος μπορεί να δημιουργήσει:

* Εμφανιζόμενα ονόματα, θέματα ή σώματα μηνυμάτων που φαίνονται νόμιμα στο ανθρώπινο μάτι, αλλά παρακάμπτουν τους εντοπισμούς που βασίζονται σε λέξεις-κλειδιά.
* Τομείς, υποτομείς ή διαδρομές URL που ξεγελούν τα θύματα ώστε να πιστέψουν ότι επισκέπτονται έναν αξιόπιστο ιστότοπο.<sup>[[1]](#references)</sup>

Επειδή κάθε γλύφος προσδιορίζεται εσωτερικά από το **σημείο κώδικα Unicode** του, αρκεί η αντικατάσταση ενός μόνο χαρακτήρα για να παρακαμφθούν οι απλοϊκές συγκρίσεις συμβολοσειρών (π.χ., `"Παypal.com"` έναντι `"Paypal.com"`).<sup>[[1]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="τυπικό-phishing-workflow"></span><span class="translation-source-anchor" id="typical-phishing-workflow"></span>Τυπική ροή εργασίας phishing

1. **Δημιουργία περιεχομένου μηνύματος** – Αντικαταστήστε συγκεκριμένα λατινικά γράμματα στην επωνυμία / λέξη-κλειδί που πλαστοπροσωπείται με οπτικά μη διακρίσιμους χαρακτήρες από άλλη γραφή (ελληνική, κυριλλική, αρμενική, τσερόκι κ.λπ.).
2. **Καταχώριση υποστηρικτικής υποδομής** – Προαιρετικά καταχωρίστε έναν τομέα με ομόγλυφους χαρακτήρες και αποκτήστε ένα πιστοποιητικό TLS (οι περισσότερες Αρχές Πιστοποίησης δεν πραγματοποιούν οπτικούς ελέγχους ομοιότητας).
3. **Αποστολή email / SMS** – Το μήνυμα περιέχει ομόγλυφους χαρακτήρες σε μία ή περισσότερες από τις ακόλουθες θέσεις:
   * Εμφανιζόμενο όνομα αποστολέα (π.χ., `Ηеlрdеѕk`)
   * Γραμμή θέματος (`Urgеnt Аctіon Rеquіrеd`)
   * Κείμενο υπερσυνδέσμου ή πλήρως προσδιορισμένο όνομα τομέα
4. **Αλυσίδα ανακατευθύνσεων** – Το θύμα προωθείται μέσω φαινομενικά ακίνδυνων ιστότοπων ή υπηρεσιών συντόμευσης URL πριν καταλήξει στον κακόβουλο κεντρικό υπολογιστή, ο οποίος συλλέγει διαπιστευτήρια / παραδίδει κακόβουλο λογισμικό.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="unicode-ranges-που-χρησιμοποιούνται-συχνά-καταχρηστικά"></span><span class="translation-source-anchor" id="unicode-ranges-commonly-abused"></span>Περιοχές Unicode που χρησιμοποιούνται συχνά καταχρηστικά

Τα ακόλουθα παραδείγματα είναι μπλοκ Unicode που περιέχουν χαρακτήρες οι οποίοι χρησιμοποιούνται συχνά για τη δημιουργία οπτικά παρόμοιων χαρακτήρων μεταξύ διαφορετικών γραφών.<sup>[[2]](#references)[[3]](#references)</sup>

| Γραφή | Εύρος | Παράδειγμα γλύφου | Μοιάζει με |
|--------|-------|---------------|------------|
| Ελληνική  | U+0370-03FF | `Η` (U+0397) | Λατινικό `H` |
| Ελληνική  | U+0370-03FF | `ρ` (U+03C1) | Λατινικό `p` |
| Κυριλλική | U+0400-04FF | `а` (U+0430) | Λατινικό `a` |
| Κυριλλική | U+0400-04FF | `е` (U+0435) | Λατινικό `e` |
| Αρμενική | U+0530-058F | `օ` (U+0585) | Λατινικό `o` |
| Τσερόκι | U+13A0-13FF | `Ꭲ` (U+13A2) | Λατινικό `T` |

> Συμβουλή: Χρησιμοποιήστε τους πίνακες κωδικών Unicode για να αναζητήσετε μπλοκ και σημεία κώδικα.

## <span class="translation-source-anchor" id="τεχνικές-detection"></span><span class="translation-source-anchor" id="detection-techniques"></span>Τεχνικές εντοπισμού

### <span class="translation-source-anchor" id="1-mixed-script-inspection"></span>1. Έλεγχος μικτών γραφών

Τα email phishing που στοχεύουν έναν οργανισμό αγγλόφωνων θα πρέπει σπάνια να συνδυάζουν χαρακτήρες από πολλές γραφές.  Ένας απλός αλλά αποτελεσματικός ευρετικός κανόνας είναι να:

1. Επαναλάβετε τη διαδικασία για κάθε χαρακτήρα της συμβολοσειράς που εξετάζεται.
2. Αντιστοιχίσετε το σημείο κώδικα στο όνομα της γραφής ή στο μπλοκ Unicode.
3. Ενεργοποιήσετε ειδοποίηση αν υπάρχει περισσότερη από μία γραφή **ή** αν εμφανίζονται μη λατινικές γραφές εκεί όπου δεν αναμένονται (εμφανιζόμενο όνομα, τομέας, θέμα, URL κ.λπ.).<sup>[[3]](#references)</sup>

Απόδειξη ιδέας σε Python:

```python
import unicodedata as ud
from collections import defaultdict

SUSPECT_FIELDS = {
    "display_name": "Ηоmоgraph Illusion",     # example data
    "subject": "Finаnꮯiаl Տtatеmеnt",
    "url": "https://xn--messageconnecton-2kb.blob.core.windows.net"  # punycode
}

for field, value in SUSPECT_FIELDS.items():
    blocks = defaultdict(int)
    for ch in value:
        if ch.isascii():
            blocks['Latin'] += 1
        else:
            name = ud.name(ch, 'UNKNOWN')
            block = name.split(' ')[0]     # e.g., 'CYRILLIC'
            blocks[block] += 1
    if len(blocks) > 1:
        print(f"[!] Mixed scripts in {field}: {dict(blocks)} -> {value}")
```

### <span class="translation-source-anchor" id="2-punycode-normalisation-domains"></span>2. Κανονικοποίηση Punycode (τομέων)

Τα διεθνοποιημένα ονόματα τομέων (IDN) έχουν μορφή Unicode και μορφή **Punycode** συμβατή με ASCII, με πρόθεμα `xn--`. Μετατρέψτε τα ονόματα κεντρικών υπολογιστών στη μορφή IDNA/Punycode πριν τα προσθέσετε σε λίστα επιτρεπόμενων ή τα συγκρίνετε, διατηρώντας τη μορφή Unicode για εμφάνιση.<sup>[[6]](#references)</sup>

```python
import idna
hostname = "ρаypal.com"   # Greek small rho + Cyrillic small a
puny = idna.encode(hostname).decode()
print(puny)  # xn--ypal-9nd08d.com
```

### <span class="translation-source-anchor" id="3-homoglyph-dictionaries--algorithms"></span>3. Λεξικά ομόγλυφων / αλγόριθμοι

Εργαλεία όπως το **dnstwist** (`--fuzzers homoglyph`) ή το **urlcrazy** μπορούν να απαριθμήσουν οπτικά παρόμοιες παραλλαγές τομέων και είναι χρήσιμα για προληπτική κατάργηση / παρακολούθηση.<sup>[[4]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="prevention--mitigation"></span>Πρόληψη & Μετριασμός

* Εφαρμόστε αυστηρές πολιτικές DMARC/DKIM/SPF – αποτρέψτε την πλαστογράφηση από μη εξουσιοδοτημένους τομείς.
* Εφαρμόστε την παραπάνω λογική ανίχνευσης σε **Ασφαλείς πύλες ηλεκτρονικού ταχυδρομείου** και σε playbooks **SIEM/XSOAR**.
* Επισημάνετε ή θέστε σε καραντίνα μηνύματα στα οποία ο τομέας του εμφανιζόμενου ονόματος ≠ ο τομέας του αποστολέα.
* Εκπαιδεύστε τους χρήστες: επικολλάτε ύποπτο κείμενο σε έναν επιθεωρητή Unicode, τοποθετείτε τον δείκτη πάνω από συνδέσμους και μην εμπιστεύεστε ποτέ συντομευτές URL.

## <span class="translation-source-anchor" id="real-world-examples"></span>Παραδείγματα από τον πραγματικό κόσμο

* Εμφανιζόμενο όνομα: `Сonfidеntiаl Ꭲiꮯkеt` (κυριλλικά `С`, `е`, `а`· τσερόκι `Ꭲ`· λατινικό μικρό κεφαλαίο `ꮯ`).
* Αλυσίδα τομέων: `bestseoservices.com` ➜ δημοτικός κατάλογος `/templates` ➜ `kig.skyvaulyt.ru` ➜ πλαστή σύνδεση Microsoft στο `mlcorsftpsswddprotcct.approaches.it.com`, προστατευμένη με προσαρμοσμένο CAPTCHA OTP.
* Μίμηση του Spotify: αποστολέας `Sρօtifս` με σύνδεσμο κρυμμένο πίσω από το `redirects.ca`.

Αυτά τα δείγματα προέρχονται από έρευνα της Unit 42 (Ιούλιος 2025) και δείχνουν πώς η κατάχρηση ομόγλυφων συνδυάζεται με ανακατεύθυνση URL και παράκαμψη CAPTCHA, ώστε να παρακάμπτεται η αυτοματοποιημένη ανάλυση.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Η ψευδαίσθηση των ομόγλυφων: Δεν είναι όλα όπως φαίνονται](https://unit42.paloaltonetworks.com/homograph-attacks/)
- [2] [Πίνακες κωδικών χαρακτήρων Unicode](https://www.unicode.org/charts/)
- [3] [Τεχνικό πρότυπο Unicode #39: Μηχανισμοί ασφάλειας Unicode](https://unicode.org/reports/tr39/)
- [4] [dnstwist – μηχανή παραλλαγών τομέων](https://github.com/elceef/dnstwist)
- [5] [URLCrazy – δημιουργός τυπογραφικών λαθών και παραλλαγών τομέων](https://github.com/urbanadventurer/urlcrazy)
- [6] [RFC 5890: Διεθνοποιημένα ονόματα τομέων για εφαρμογές (IDNA): Ορισμοί και πλαίσιο εγγράφου](https://www.rfc-editor.org/rfc/rfc5890)

{{#include ../../banners/hacktricks-training.md}}
