# <span class="translation-source-anchor" id="euid-ruid-suid"></span>ενεργό UID, πραγματικό UID, αποθηκευμένο UID

{{#include ../../banners/hacktricks-training.md}}

### <span class="translation-source-anchor" id="user-identification-variables"></span>Μεταβλητές αναγνώρισης χρήστη

- **`ruid`**: Το **πραγματικό αναγνωριστικό χρήστη** δηλώνει τον χρήστη που ξεκίνησε τη διεργασία.<sup>[[1]](#references)</sup>
- **`euid`**: Γνωστό ως **ενεργό αναγνωριστικό χρήστη**, αντιπροσωπεύει την ταυτότητα χρήστη που χρησιμοποιεί το σύστημα για να καθορίσει τα δικαιώματα της διεργασίας. Γενικά, το `euid` είναι ίδιο με το `ruid`, εκτός από περιπτώσεις όπως η εκτέλεση ενός δυαδικού αρχείου SetUID (όταν εφαρμόζεται η μετάβαση set-user-ID), όπου το `euid` αποκτά την ταυτότητα του κατόχου του αρχείου, παρέχοντας έτσι συγκεκριμένα δικαιώματα λειτουργίας.<sup>[[1]](#references)[[5]](#references)</sup>
- **`suid`**: Αυτό το **αποθηκευμένο αναγνωριστικό χρήστη** είναι καθοριστικό όταν μια διεργασία με αυξημένα δικαιώματα (συνήθως εκτελείται ως root) χρειάζεται να αποποιηθεί προσωρινά τα δικαιώματά της για να εκτελέσει ορισμένες εργασίες και στη συνέχεια να ανακτήσει την αρχική, αυξημένη κατάστασή της.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="important-note"></span>Σημαντική σημείωση

Μια διεργασία χωρίς προνόμια μπορεί να τροποποιήσει το `euid` της μόνο ώστε να αντιστοιχεί στο τρέχον `ruid`, `euid` ή `suid`.<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="understanding-setuid-functions"></span>Κατανόηση των συναρτήσεων set\*uid

- **`setuid`**: Σε αντίθεση με ό,τι μπορεί να υποθέσει κανείς αρχικά, η `setuid` ορίζει το `euid` της καλούσας διεργασίας. Για μια διεργασία με προνόμια, ορίζει επίσης τα `ruid` και `suid` στον καθορισμένο χρήστη· αφού οριστούν όλα τα αναγνωριστικά σε root, η διεργασία δεν μπορεί να ανακτήσει προηγούμενη ταυτότητα χρησιμοποιώντας τη `setuid`. Περισσότερες λεπτομέρειες θα βρείτε στη [σελίδα εγχειριδίου της setuid](https://man7.org/linux/man-pages/man2/setuid.2.html).<sup>[[2]](#references)</sup>
- **`setreuid`** και **`setresuid`**: Η `setreuid` αλλάζει τα `ruid` και `euid`, ενώ η `setresuid` αλλάζει και τα τρία αναγνωριστικά. Για μια διεργασία χωρίς προνόμια, η `setresuid` περιορίζει κάθε προορισμό στο τρέχον `ruid`, `euid` ή `suid`· η `setreuid` περιορίζει το `euid` σε αυτές τις τιμές και το `ruid` στο τρέχον `ruid` ή `euid`. Μια διεργασία με `CAP_SETUID` μπορεί να εκχωρήσει αυθαίρετες τιμές στα αναγνωριστικά που υποστηρίζει κάθε κλήση. Περισσότερες πληροφορίες θα βρείτε στη [σελίδα εγχειριδίου της setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html) και στη [σελίδα εγχειριδίου της setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html).<sup>[[3]](#references)[[4]](#references)</sup>

Αυτές οι λειτουργίες έχουν σχεδιαστεί όχι ως μηχανισμός ασφαλείας, αλλά για να διευκολύνουν την προβλεπόμενη ροή λειτουργίας, όπως όταν ένα πρόγραμμα υιοθετεί την ταυτότητα άλλου χρήστη αλλάζοντας το ενεργό αναγνωριστικό χρήστη του.<sup>[[1]](#references)[[3]](#references)[[4]](#references)</sup>

Σημειωτέον, μια προνομιούχα κλήση της `setuid` μπορεί να ορίσει και τα τρία αναγνωριστικά, ενώ οι `setreuid` και `setresuid` παρέχουν διαφορετικούς ελέγχους· η διάκριση μεταξύ αυτών των συναρτήσεων είναι καθοριστική για την κατανόηση των μεταβάσεων αναγνωριστικού χρήστη.<sup>[[1]](#references)[[2]](#references)[[3]](#references)[[4]](#references)</sup>

### <span class="translation-source-anchor" id="program-execution-mechanisms-in-linux"></span>Μηχανισμοί εκτέλεσης προγραμμάτων στο Linux

#### <span class="translation-source-anchor" id="execve-system-call"></span>**Κλήση συστήματος `execve`**

- **Λειτουργικότητα**: Η `execve` εκκινεί ένα πρόγραμμα, το οποίο καθορίζεται από το πρώτο όρισμα. Δέχεται δύο ορίσματα πίνακα: το `argv` για τα ορίσματα και το `envp` για το περιβάλλον.<sup>[[5]](#references)</sup>
- **Συμπεριφορά**: Διατηρεί τον χώρο μνήμης του καλούντος, αλλά ανανεώνει τη στοίβα, τον σωρό και τα τμήματα δεδομένων. Ο κώδικας του προγράμματος αντικαθίσταται από το νέο πρόγραμμα.<sup>[[5]](#references)</sup>
- **Διατήρηση αναγνωριστικού χρήστη**:
  - Το `ruid` και τα συμπληρωματικά αναγνωριστικά ομάδας παραμένουν αμετάβλητα.<sup>[[5]](#references)</sup>
  - Το `euid` συνήθως παραμένει αμετάβλητο, αλλά μπορεί να αλλάξει αν το νέο πρόγραμμα έχει ορισμένο το bit SetUID.<sup>[[5]](#references)</sup>
  - Το `suid` ενημερώνεται με βάση το `euid` μετά την εκτέλεση.<sup>[[5]](#references)</sup>
- **Τεκμηρίωση**: Λεπτομερείς πληροφορίες θα βρείτε στη [σελίδα εγχειριδίου του `execve`](https://man7.org/linux/man-pages/man2/execve.2.html).<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="system-function"></span>**Η συνάρτηση `system`**

- **Λειτουργικότητα**: Σε αντίθεση με το `execve`, το `system` συμπεριφέρεται σαν να δημιουργεί μια θυγατρική διεργασία χρησιμοποιώντας το `fork` και να εκτελεί την εντολή μέσα σε αυτή τη διεργασία χρησιμοποιώντας το `execl`.<sup>[[6]](#references)</sup>
- **Εκτέλεση εντολής**: Εκτελεί την εντολή μέσω του `sh` με `execl("/bin/sh", "sh", "-c", command, (char *) NULL);`.<sup>[[6]](#references)</sup>
- **Συμπεριφορά**: Καθώς το `execl` είναι κλήση της οικογένειας `exec`, λειτουργεί παρόμοια με το `execve`, αλλά στο πλαίσιο μιας νέας θυγατρικής διεργασίας.<sup>[[1]](#references)[[5]](#references)[[6]](#references)</sup>
- **Τεκμηρίωση**: Περισσότερες πληροφορίες θα βρείτε στη [σελίδα εγχειριδίου του `system`](https://man7.org/linux/man-pages/man3/system.3.html).<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="behavior-of-bash-and-sh-with-suid"></span>**Συμπεριφορά των `bash` και `sh` με SUID**

- **`bash`**:
  - Διαθέτει επιλογή `-p` που επηρεάζει τον τρόπο με τον οποίο αντιμετωπίζονται τα `euid` και `ruid`.<sup>[[7]](#references)</sup>
  - Χωρίς το `-p`, το `bash` ορίζει το `euid` ίσο με το `ruid`, αν αρχικά διαφέρουν.<sup>[[7]](#references)</sup>
  - Με το `-p`, διατηρείται το αρχικό `euid`.<sup>[[7]](#references)</sup>
  - Περισσότερες λεπτομέρειες θα βρείτε στη [σελίδα εγχειριδίου του `bash`](https://linux.die.net/man/1/bash).<sup>[[7]](#references)</sup>
- **`sh`**:
  - Το POSIX `sh` δεν ορίζει επιλογή διατήρησης προνομίων τύπου Bash, όπως η `-p`.<sup>[[8]](#references)</sup>
  - Η λίστα επιλογών POSIX περιλαμβάνει την `-i`, η οποία επιλέγει τη διαδραστική λειτουργία και ενδέχεται να απορριφθεί όταν τα πραγματικά και τα αποτελεσματικά αναγνωριστικά διαφέρουν.<sup>[[8]](#references)</sup>
  - Πρόσθετες πληροφορίες είναι διαθέσιμες στη [σελίδα εγχειριδίου του `sh`](https://man7.org/linux/man-pages/man1/sh.1p.html).<sup>[[8]](#references)</sup>

Αυτοί οι μηχανισμοί, που διαφέρουν ως προς τη λειτουργία τους, προσφέρουν ένα ευέλικτο φάσμα επιλογών για την εκτέλεση προγραμμάτων και τη μετάβαση μεταξύ τους, με ιδιαίτερες διαφοροποιήσεις ως προς τη διαχείριση και τη διατήρηση των αναγνωριστικών χρήστη.

### <span class="translation-source-anchor" id="testing-user-id-behaviors-in-executions"></span>Δοκιμή της συμπεριφοράς των αναγνωριστικών χρήστη κατά την εκτέλεση

Παραδείγματα από το https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail, δείτε το για περισσότερες πληροφορίες.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-1-using-setuid-with-system"></span>Περίπτωση 1: Χρήση του `setuid` με το `system`

**Στόχος**: Κατανόηση της επίδρασης του `setuid` σε συνδυασμό με τα `system` και `bash` ως `sh`.

**Κώδικας C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    system("id");
    return 0;
}
```

**Μεταγλώττιση και δικαιώματα:**

```bash
oxdf@hacky$ gcc a.c -o /mnt/nfsshare/a;
oxdf@hacky$ chmod 4755 /mnt/nfsshare/a
```

```bash
bash-4.2$ $ ./a
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ανάλυση:**

- Οι `ruid` και `euid` ξεκινούν ως 99 (nobody) και 1000 (frank), αντίστοιχα.
- Σε αυτό το μη προνομιούχο περιβάλλον, η `setuid(1000)` αφήνει την `ruid` στο 99 και την `euid` στο 1000.<sup>[[1]](#references)</sup>
- Η `system` εκτελεί την `/bin/bash -c id` λόγω του συμβολικού συνδέσμου από το sh στο bash.
- Η `bash`, χωρίς το `-p`, προσαρμόζει την `euid` ώστε να ταιριάζει με την `ruid`, με αποτέλεσμα και οι δύο να είναι 99 (nobody).<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-2-using-setreuid-with-system"></span>Περίπτωση 2: Χρήση της setreuid με την system

**Κώδικας C**:

```c
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setreuid(1000, 1000);
    system("id");
    return 0;
}
```

**Μεταγλώττιση και δικαιώματα:**

```bash
oxdf@hacky$ gcc b.c -o /mnt/nfsshare/b; chmod 4755 /mnt/nfsshare/b
```

**Εκτέλεση και αποτέλεσμα:**

```bash
bash-4.2$ $ ./b
uid=1000(frank) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ανάλυση:**

- Η `setreuid` ορίζει τόσο την ruid όσο και την euid σε 1000.
- Η `system` καλεί την bash, η οποία διατηρεί τα αναγνωριστικά χρήστη λόγω της ισότητάς τους και ουσιαστικά λειτουργεί ως frank.<sup>[[1]](#references)</sup>

#### <span class="translation-source-anchor" id="case-3-using-setuid-with-execve"></span>Περίπτωση 3: Χρήση της setuid με την execve

Στόχος: Διερεύνηση της αλληλεπίδρασης μεταξύ setuid και execve.

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/usr/bin/id", NULL, NULL);
    return 0;
}
```

**Εκτέλεση και αποτέλεσμα:**

```bash
bash-4.2$ $ ./c
uid=99(nobody) gid=99(nobody) euid=1000(frank) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ανάλυση:**

- Η `ruid` παραμένει 99, αλλά η euid ορίζεται σε 1000, σύμφωνα με τη λειτουργία της setuid.<sup>[[1]](#references)</sup>

**Παράδειγμα κώδικα C 2 (Κλήση της Bash):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    setuid(1000);
    execve("/bin/bash", NULL, NULL);
    return 0;
}
```

**Εκτέλεση και αποτέλεσμα:**

```bash
bash-4.2$ $ ./d
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) groups=99(nobody) context=system_u:system_r:unconfined_service_t:s0
```

**Ανάλυση:**

- Παρόλο που η `euid` ορίζεται σε 1000 από τη `setuid`, η `bash` επαναφέρει την euid στην `ruid` (99), επειδή απουσιάζει το `-p`.<sup>[[1]](#references)</sup>

**Παράδειγμα κώδικα C 3 (Χρήση της bash -p):**

```bash
#define _GNU_SOURCE
#include <stdlib.h>
#include <unistd.h>

int main(void) {
    char *const paramList[10] = {"/bin/bash", "-p", NULL};
    setuid(1000);
    execve(paramList[0], paramList, NULL);
    return 0;
}
```

**Εκτέλεση και αποτέλεσμα:**

```bash
bash-4.2$ $ ./e
bash-4.2$ $ id
uid=99(nobody) gid=99(nobody) euid=1000(frank)
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Λαγούμι SetUID - 0xdf](https://0xdf.gitlab.io/2022/05/31/setuid-rabbithole.html#testing-on-jail)
- [2] [man7.org - σελίδα εγχειριδίου setuid](https://man7.org/linux/man-pages/man2/setuid.2.html)
- [3] [man7.org - σελίδα εγχειριδίου setresuid](https://man7.org/linux/man-pages/man2/setresuid.2.html)
- [4] [man7.org - σελίδα εγχειριδίου setreuid](https://man7.org/linux/man-pages/man2/setreuid.2.html)
- [5] [man7.org - σελίδα εγχειριδίου execve](https://man7.org/linux/man-pages/man2/execve.2.html)
- [6] [man7.org - σελίδα εγχειριδίου system](https://man7.org/linux/man-pages/man3/system.3.html)
- [7] [man7.org - σελίδα εγχειριδίου bash](https://man7.org/linux/man-pages/man1/bash.1.html)
- [8] [man7.org - σελίδα εγχειριδίου POSIX sh](https://man7.org/linux/man-pages/man1/sh.1p.html)

{{#include ../../banners/hacktricks-training.md}}
