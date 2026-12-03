# <span class="translation-source-anchor" id="local-cloud-storage"></span>Τοπικός χώρος αποθήκευσης στο cloud

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="local-storage-emulators-and-account-keys"></span>Τοπικοί εξομοιωτές αποθήκευσης και κλειδιά λογαριασμού

Ένας εξομοιωτής Blob συμβατός με το Azure, που εκτελείται σε κοντέινερ, μπορεί να είναι προσβάσιμος από τον κεντρικό υπολογιστή του ή από το δίκτυο γεφύρωσης, ακόμη κι όταν η υπηρεσία αποθήκευσης δεν είναι εκτεθειμένη εξωτερικά. Ελέγξτε αναγνώσιμα τοπικά αρχεία ρυθμίσεων και μεταδεδομένα αρχείων αντιγράφων ασφαλείας για όνομα λογαριασμού και κλειδί, χωρίς να εμφανίζετε το κλειδί κατά τη συνήθη καταγραφή. [Το Azurite υποστηρίζει προσαρμοσμένα τοπικά κλειδιά λογαριασμού](https://learn.microsoft.com/en-us/azure/storage/common/storage-connect-azurite)· Η [εξουσιοδότηση με κοινόχρηστο κλειδί](https://learn.microsoft.com/en-us/azure/storage/common/authorize-data-access) μπορεί να παρέχει ευρεία πρόσβαση στα δεδομένα του αντίστοιχου λογαριασμού. Ένα αρχείο κλειδιού από μόνο του δεν αποδεικνύει κλιμάκωση προνομίων: επιβεβαιώστε ότι το τελικό σημείο είναι προσβάσιμο, ότι γίνονται δεκτά ο λογαριασμός και το κλειδί και ότι το συγκεκριμένο blob περιέχει πράγματι ένα αξιοποιήσιμο διαπιστευτήριο για ταυτότητα με υψηλότερα προνόμια. Αν περιέχει ιδιωτικό κλειδί SSH, πρέπει να είναι επίσης εξουσιοδοτημένο για αυτή την ταυτότητα το αντίστοιχο δημόσιο κλειδί και να επιτρέπεται η πρόσβαση μέσω SSH. Προστατέψτε και αλλάξτε το κλειδί μόλις επιβεβαιωθεί η έκθεσή του.

## OneDrive

Στα Windows, μπορείτε να βρείτε τον φάκελο του OneDrive στο `\Users\<username>\AppData\Local\Microsoft\OneDrive`. Και μέσα στο `logs\Personal` μπορείτε να βρείτε το αρχείο `SyncDiagnostics.log`, το οποίο περιέχει ενδιαφέροντα δεδομένα σχετικά με τα συγχρονισμένα αρχεία:<sup>[[3]](#references)</sup>

- Μέγεθος σε byte
- Ημερομηνία δημιουργίας
- Ημερομηνία τροποποίησης
- Αριθμός αρχείων στο cloud
- Αριθμός αρχείων στον φάκελο
- **CID**: Μοναδικό αναγνωριστικό του χρήστη του OneDrive
- Ώρα δημιουργίας αναφοράς
- Μέγεθος του σκληρού δίσκου του λειτουργικού συστήματος

Αφού βρείτε το CID, συνιστάται να **αναζητήσετε αρχεία που περιέχουν αυτό το αναγνωριστικό**. Ενδέχεται να βρείτε αρχεία με ονόματα όπως: _**\<CID>.ini**_ και _**\<CID>.dat**_ , τα οποία μπορεί να περιέχουν ενδιαφέρουσες πληροφορίες, όπως τα ονόματα αρχείων που συγχρονίζονται με το OneDrive.<sup>[[3]](#references)</sup>

## Google Drive

Για το παλαιότερο πρόγραμμα-πελάτη Google Drive Backup and Sync στα Windows, αναζητήστε τα σχετικά αρχεία στο `\Users\<username>\AppData\Local\Google\Drive\user_default`. Το αρχείο `sync_log.log` καταγράφει τις περιόδους λειτουργίας συγχρονισμού του προγράμματος-πελάτη, καθώς και τα συμβάντα δημιουργίας, τροποποίησης και διαγραφής αρχείων.<sup>[[4]](#references)[[6]](#references)</sup>

Το αρχείο **`Cloud_graph\Cloud_graph.db`** είναι μια βάση δεδομένων SQLite.<sup>[[6]](#references)</sup> Περιέχει τον πίνακα **`cloud_graph_entry`**. Σε αυτόν τον πίνακα μπορείτε να βρείτε το **όνομα** των **συγχρονισμένων** **αρχείων**, την ώρα τροποποίησης, το μέγεθος και το άθροισμα ελέγχου MD5 των αρχείων.

Ο σχετικός πίνακας **`cloud_entry`** της βάσης δεδομένων **`snapshot.db`** μπορεί να διατηρεί διαγραμμένες εγγραφές με ονόματα αρχείων, χρονικές σημάνσεις, μεγέθη και αθροίσματα ελέγχου.<sup>[[4]](#references)</sup>

Τα δεδομένα του πίνακα της βάσης δεδομένων **`Sync_config.db`** περιέχουν τη διεύθυνση email του λογαριασμού, τη διαδρομή των κοινόχρηστων φακέλων και την έκδοση του Google Drive.<sup>[[3]](#references)[[6]](#references)</sup>

## Dropbox

Το Dropbox χρησιμοποιεί **βάσεις δεδομένων SQLite** για τη διαχείριση των αρχείων.<sup>[[2]](#references)</sup> Σε αυτό\
Μπορείτε να βρείτε τις βάσεις δεδομένων στους φακέλους:

- `\Users\<username>\AppData\Local\Dropbox`
- `\Users\<username>\AppData\Local\Dropbox\Instance1`
- `\Users\<username>\AppData\Roaming\Dropbox`

Και οι κύριες βάσεις δεδομένων είναι:

- Sigstore.dbx
- Filecache.dbx
- Deleted.dbx
- Config.dbx

Η επέκταση «.dbx» σημαίνει ότι οι **βάσεις δεδομένων** είναι **κρυπτογραφημένες**. Το Dropbox χρησιμοποιεί **DPAPI** ([https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN](<https://docs.microsoft.com/en-us/previous-versions/ms995355(v=msdn.10)?redirectedfrom=MSDN>)).<sup>[[1]](#references)</sup>

Για να κατανοήσετε καλύτερα την κρυπτογράφηση που χρησιμοποιεί το Dropbox, μπορείτε να διαβάσετε [https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html).<sup>[[1]](#references)[[2]](#references)</sup>

Ωστόσο, οι βασικές πληροφορίες είναι οι εξής:<sup>[[1]](#references)</sup>

- **Εντροπία**: d114a55212655f74bd772e37e64aee9b
- **Αλάτι**: 0D638C092E8B82FC452883F95F355B8E
- **Αλγόριθμος**: PBKDF2
- **Επαναλήψεις**: 1066

Πέρα από αυτές τις πληροφορίες, για να αποκρυπτογραφήσετε τις βάσεις δεδομένων χρειάζεστε ακόμη:<sup>[[2]](#references)</sup>

- Το **κρυπτογραφημένο κλειδί DPAPI**: Μπορείτε να το βρείτε στο μητρώο, μέσα στο `NTUSER.DAT\Software\Dropbox\ks\client` (εξαγάγετε αυτά τα δεδομένα ως δυαδικά)
- Οι κυψέλες **`SYSTEM`** και **`SECURITY`**
- Τα **κύρια κλειδιά DPAPI**: Μπορείτε να τα βρείτε στο `\Users\<username>\AppData\Roaming\Microsoft\Protect`
- Το **όνομα χρήστη** και ο **κωδικός πρόσβασης** του χρήστη των Windows

Στη συνέχεια, μπορείτε να χρησιμοποιήσετε το εργαλείο [**DataProtectionDecryptor**](https://nirsoft.net/utils/dpapi_data_decryptor.html)**:**

![Google Drive - Dropbox: Στη συνέχεια, μπορείτε να χρησιμοποιήσετε το εργαλείο DataProtectionDecryptor](<../../../images/image (443).png>)

Αν όλα πάνε όπως αναμένεται, το εργαλείο θα υποδείξει το **κύριο κλειδί** που πρέπει να **χρησιμοποιήσετε για να ανακτήσετε το αρχικό**. Για να ανακτήσετε το αρχικό, χρησιμοποιήστε απλώς αυτή τη [συνταγή του cyber_chef](<https://gchq.github.io/CyberChef/index.html#recipe=Derive_PBKDF2_key(%7B'option':'Hex','string':'98FD6A76ECB87DE8DAB4623123402167'%7D,128,1066,'SHA1',%7B'option':'Hex','string':'0D638C092E8B82FC452883F95F355B8E'%7D)>) τοποθετώντας το κύριο κλειδί ως «φράση πρόσβασης» στη συνταγή.

Το δεκαεξαδικό αποτέλεσμα είναι το τελικό κλειδί που χρησιμοποιείται για την κρυπτογράφηση των βάσεων δεδομένων, οι οποίες μπορούν να αποκρυπτογραφηθούν με:<sup>[[2]](#references)</sup>

```bash
sqlite -k <Obtained Key> config.dbx ".backup config.db" #This decompress the config.dbx and creates a clear text backup in config.db
```

Η βάση δεδομένων **`config.dbx`** περιέχει:

- **Email**: Το email του χρήστη
- **usernamedisplayname**: Το όνομα του χρήστη
- **dropbox_path**: Η διαδρομή όπου βρίσκεται ο φάκελος Dropbox
- **Host_id: Hash** που χρησιμοποιείται για την ταυτοποίηση στο cloud. Η ανάκλησή του είναι δυνατή μόνο μέσω του ιστού.
- **Root_ns**: Αναγνωριστικό χρήστη

Η βάση δεδομένων **`filecache.db`** περιέχει πληροφορίες για όλα τα αρχεία και τους φακέλους που συγχρονίζονται με το Dropbox. Ο πίνακας `File_journal` περιέχει τις πιο χρήσιμες πληροφορίες:<sup>[[5]](#references)</sup>

- **Server_path**: Η διαδρομή όπου βρίσκεται το αρχείο στον διακομιστή (πριν από αυτήν τη διαδρομή προηγείται το `host_id` του προγράμματος-πελάτη).
- **local_sjid**: Έκδοση του αρχείου
- **local_mtime**: Ημερομηνία τροποποίησης
- **local_ctime**: Ημερομηνία δημιουργίας

Άλλοι πίνακες σε αυτήν τη βάση δεδομένων περιέχουν περισσότερες ενδιαφέρουσες πληροφορίες:

- **block_cache**: Κατακερματισμός όλων των αρχείων και φακέλων του Dropbox
- **block_ref**: Συνδέει το αναγνωριστικό κατακερματισμού του πίνακα `block_cache` με το αναγνωριστικό αρχείου στον πίνακα `file_journal`
- **mount_table**: Κοινόχρηστοι φάκελοι του Dropbox
- **deleted_fields**: Διαγραμμένα αρχεία του Dropbox
- **date_added**

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Κριτική ανάλυση της ασφάλειας του λογισμικού Dropbox (hack.lu 2012)](http://archive.hack.lu/2012/Dropbox%20security.pdf)
- [2] [Μια ανανέωση γνώσεων σχετικά με την αποκρυπτογράφηση DBX του Dropbox](https://blog.digital-forensics.it/2017/04/brush-up-on-dropbox-dbx-decryption.html)
- [3] [Εγκληματολογική ανάλυση αποθήκευσης στο cloud (Darren Quick, 2012)](https://studylib.net/doc/9417205/cloud-storage-forensic-analysis)
- [4] [Υπόθεση διαρροής δεδομένων NIST CFReDS: Απαντήσεις σχετικά με τη διαρροή](https://cfreds-archive.nist.gov/data_leakage_case/leakage-answers.pdf)
- [5] [Εγκληματολογική ανάλυση του Dropbox](https://www.forensicfocus.com/articles/dropbox-forensics/)
- [6] [Τεκμήρια χρήσης του Google Drive στα Windows](https://digitalinvestigator.blogspot.com/2021/03/artifacts-of-google-drive-usage-on.html)

{{#include ../../../banners/hacktricks-training.md}}
