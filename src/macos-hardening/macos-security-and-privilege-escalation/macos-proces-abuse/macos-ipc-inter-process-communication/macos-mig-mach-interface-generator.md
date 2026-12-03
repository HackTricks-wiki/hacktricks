# <span class="translation-source-anchor" id="macos-mig---mach-interface-generator"></span>macOS MIG - Γεννήτρια διεπαφών Mach

{{#include ../../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το MIG δημιουργήθηκε για να **απλοποιήσει τη διαδικασία δημιουργίας κώδικα Mach IPC** . Ουσιαστικά **δημιουργεί τον απαιτούμενο κώδικα** ώστε ο διακομιστής και ο πελάτης να επικοινωνούν με βάση έναν συγκεκριμένο ορισμό. Ακόμα κι αν ο κώδικας που παράγεται είναι άσχημος, ο προγραμματιστής θα χρειαστεί απλώς να τον εισαγάγει και ο κώδικάς του θα είναι πολύ απλούστερος από πριν.<sup>[[1]](#references)</sup>

Ο ορισμός καθορίζεται στη Γλώσσα Ορισμού Διεπαφών (IDL), με την επέκταση `.defs`.

Αυτοί οι ορισμοί έχουν 5 ενότητες:

- **Δήλωση υποσυστήματος**: Η λέξη-κλειδί subsystem χρησιμοποιείται για να υποδείξει το **όνομα** και το **αναγνωριστικό**. Είναι επίσης δυνατό να επισημανθεί ως **`KernelServer`** αν ο διακομιστής πρέπει να εκτελείται στον πυρήνα.<sup>[[4]](#references)</sup>
- **Συμπεριλήψεις και εισαγωγές**: Το MIG χρησιμοποιεί τον προεπεξεργαστή C, επομένως μπορεί να χρησιμοποιήσει εισαγωγές. Επιπλέον, είναι δυνατό να χρησιμοποιηθούν οι `uimport` και `simport` για κώδικα που παράγεται για τον πελάτη ή τον διακομιστή.
- **Δηλώσεις τύπων**: Είναι δυνατό να οριστούν τύποι δεδομένων, αν και συνήθως εισάγονται τα `mach_types.defs` και `std_types.defs`. Για προσαρμοσμένους τύπους μπορεί να χρησιμοποιηθεί κάποια σύνταξη:
  - \[i`n/out]tran`: Συνάρτηση που μεταφράζει ένα εισερχόμενο ή εξερχόμενο μήνυμα
  - `c[user/server]type`: Αντιστοίχιση σε άλλον τύπο C.
  - `destructor`: Καλεί αυτήν τη συνάρτηση όταν αποδεσμεύεται ο τύπος.
- **Λειτουργίες**: Αυτές είναι οι ορισμοί των μεθόδων RPC. Υπάρχουν 5 διαφορετικοί τύποι:
  - `routine`: Αναμένει απάντηση
  - `simpleroutine`: Δεν αναμένει απάντηση
  - `procedure`: Αναμένει απάντηση
  - `simpleprocedure`: Δεν αναμένει απάντηση
  - `function`: Αναμένει απάντηση

### <span class="translation-source-anchor" id="example"></span>Παράδειγμα

Δημιουργήστε ένα αρχείο ορισμού, σε αυτήν την περίπτωση με μια πολύ απλή συνάρτηση:

```cpp:myipc.defs
subsystem myipc 500; // Arbitrary name and id

userprefix USERPREF;        // Prefix for created functions in the client
serverprefix SERVERPREF;    // Prefix for created functions in the server

#include <mach/mach_types.defs>
#include <mach/std_types.defs>

simpleroutine Subtract(
    server_port :  mach_port_t;
    n1          :  uint32_t;
    n2          :  uint32_t);
```

Σημειώστε ότι το πρώτο **όρισμα είναι η θύρα στην οποία θα γίνει η σύνδεση** και το MIG θα **χειριστεί αυτόματα τη θύρα απάντησης** (εκτός αν κληθεί η `mig_get_reply_port()` στον κώδικα του πελάτη). Επιπλέον, τα **αναγνωριστικά των λειτουργιών** θα είναι **διαδοχικά** , ξεκινώντας από το αναγνωριστικό του υποσυστήματος που καθορίστηκε (οπότε, αν μια λειτουργία καταργηθεί, διαγράφεται και χρησιμοποιείται το `skip` για να διατηρηθεί το αναγνωριστικό της).

Τώρα χρησιμοποιήστε το MIG για να δημιουργήσετε τον κώδικα διακομιστή και πελάτη, ώστε να μπορούν να επικοινωνούν μεταξύ τους και να καλούν τη συνάρτηση Subtract:

```bash
mig -header myipcUser.h -sheader myipcServer.h myipc.defs
```

Θα δημιουργηθούν αρκετά νέα αρχεία στον τρέχοντα κατάλογο.

> [!TIP]
> Μπορείτε να βρείτε ένα πιο σύνθετο παράδειγμα στο σύστημά σας με την εντολή: `mdfind mach_port.defs`\
> Και μπορείτε να το μεταγλωττίσετε από τον ίδιο φάκελο με το αρχείο, χρησιμοποιώντας: `mig -DLIBSYSCALL_INTERFACE mach_ports.defs`<sup>[[2]](#references)</sup>

Στα αρχεία **`myipcServer.c`** και **`myipcServer.h`** μπορείτε να βρείτε τη δήλωση και τον ορισμό της δομής **`SERVERPREFmyipc_subsystem`**, η οποία ουσιαστικά ορίζει τη συνάρτηση που θα κληθεί, με βάση το αναγνωριστικό του ληφθέντος μηνύματος (ορίσαμε ως αρχικό αριθμό το 500):

{{#tabs}}
{{#tab name="myipcServer.c"}}

```c
/* Description of this subsystem, for use in direct RPC */
const struct SERVERPREFmyipc_subsystem SERVERPREFmyipc_subsystem = {
	myipc_server_routine,
	500, // start ID
	501, // end ID
	(mach_msg_size_t)sizeof(union __ReplyUnion__SERVERPREFmyipc_subsystem),
	(vm_address_t)0,
	{
          { (mig_impl_routine_t) 0,
          // Function to call
          (mig_stub_routine_t) _XSubtract, 3, 0, (routine_arg_descriptor_t)0, (mach_msg_size_t)sizeof(__Reply__Subtract_t)},
	}
};
```

{{#endtab}}

{{#tab name="myipcServer.h"}}

```c
/* Description of this subsystem, for use in direct RPC */
extern const struct SERVERPREFmyipc_subsystem {
	mig_server_routine_t	server;	/* Server routine */
	mach_msg_id_t	start;	/* Min routine number */
	mach_msg_id_t	end;	/* Max routine number + 1 */
	unsigned int	maxsize;	/* Max msg size */
	vm_address_t	reserved;	/* Reserved */
	struct routine_descriptor	/* Array of routine descriptors */
		routine[1];
} SERVERPREFmyipc_subsystem;
```

{{#endtab}}
{{#endtabs}}

Με βάση την προηγούμενη δομή, η συνάρτηση **`myipc_server_routine`** λαμβάνει το **αναγνωριστικό μηνύματος** και επιστρέφει την κατάλληλη συνάρτηση προς κλήση:

```c
mig_external mig_routine_t myipc_server_routine
	(mach_msg_header_t *InHeadP)
{
	int msgh_id;

	msgh_id = InHeadP->msgh_id - 500;

	if ((msgh_id > 0) || (msgh_id < 0))
		return 0;

	return SERVERPREFmyipc_subsystem.routine[msgh_id].stub_routine;
}
```

Σε αυτό το παράδειγμα έχουμε ορίσει μόνο 1 συνάρτηση στους ορισμούς, αλλά αν είχαμε ορίσει περισσότερες, θα βρίσκονταν στον πίνακα **`SERVERPREFmyipc_subsystem`** και στην πρώτη θα είχε αντιστοιχιστεί το αναγνωριστικό **500**, στη δεύτερη το αναγνωριστικό **501**...

Αν αναμενόταν η συνάρτηση να στείλει μια **απάντηση** , θα υπήρχε επίσης η συνάρτηση `mig_internal kern_return_t __MIG_check__Reply__<name>`.

Μάλιστα, αυτή η σχέση μπορεί να εντοπιστεί στη δομή **`subsystem_to_name_map_myipc`** από το **`myipcServer.h`** (**`subsystem*to_name_map*\***`** σε άλλα αρχεία):

```c
#ifndef subsystem_to_name_map_myipc
#define subsystem_to_name_map_myipc \
    { "Subtract", 500 }
#endif
```

Τέλος, μια άλλη σημαντική συνάρτηση για τη λειτουργία του διακομιστή είναι η **`myipc_server`**, η οποία στην πράξη θα **καλέσει τη συνάρτηση** που αντιστοιχεί στο ληφθέν αναγνωριστικό:<sup>[[3]](#references)</sup>

<pre class="language-c"><code class="lang-c">mig_external boolean_t myipc_server
	(mach_msg_header_t *InHeadP, mach_msg_header_t *OutHeadP)
{
	/*
	 * typedef struct {
	 * 	mach_msg_header_t Head;
	 * 	NDR_record_t NDR;
	 * 	kern_return_t RetCode;
	 * } mig_reply_error_t;
	 */

	mig_routine_t routine;

	OutHeadP->msgh_bits = MACH_MSGH_BITS(MACH_MSGH_BITS_REPLY(InHeadP->msgh_bits), 0);
	OutHeadP->msgh_remote_port = InHeadP->msgh_reply_port;
	/* Minimal size: routine() will update it if different */
	OutHeadP->msgh_size = (mach_msg_size_t)sizeof(mig_reply_error_t);
	OutHeadP->msgh_local_port = MACH_PORT_NULL;
	OutHeadP->msgh_id = InHeadP->msgh_id + 100;
	OutHeadP->msgh_reserved = 0;

	if ((InHeadP->msgh_id > 500) || (InHeadP->msgh_id < 500) ||
<strong>	    ((routine = SERVERPREFmyipc_subsystem.routine[InHeadP->msgh_id - 500].stub_routine) == 0)) {
</strong>		((mig_reply_error_t *)OutHeadP)->NDR = NDR_record;
		((mig_reply_error_t *)OutHeadP)->RetCode = MIG_BAD_ID;
		return FALSE;
	}
<strong>	(*routine) (InHeadP, OutHeadP);
</strong>	return TRUE;
}
</code></pre>

Ελέγξτε τις γραμμές που επισημάνθηκαν προηγουμένως και προσπελαύνουν τη συνάρτηση που πρέπει να κληθεί με βάση το αναγνωριστικό.

Ακολουθεί ο κώδικας για τη δημιουργία ενός απλού **διακομιστή** και **πελάτη** , όπου ο πελάτης μπορεί να καλεί τη συνάρτηση Subtract του διακομιστή:

{{#tabs}}
{{#tab name="myipc_server.c"}}

```c
// gcc myipc_server.c myipcServer.c -o myipc_server

#include <stdio.h>
#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcServer.h"

kern_return_t SERVERPREFSubtract(mach_port_t server_port, uint32_t n1, uint32_t n2)
{
    printf("Received: %d - %d = %d\n", n1, n2, n1 - n2);
    return KERN_SUCCESS;
}

int main() {

    mach_port_t port;
    kern_return_t kr;

    // Register the mach service
    kr = bootstrap_check_in(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_check_in() failed with code 0x%x\n", kr);
        return 1;
    }

    // myipc_server is the function that handles incoming messages (check previous exlpanation)
    mach_msg_server(myipc_server, sizeof(union __RequestUnion__SERVERPREFmyipc_subsystem), port, MACH_MSG_TIMEOUT_NONE);
}
```

{{#endtab}}

{{#tab name="myipc_client.c"}}

```c
// gcc myipc_client.c myipcUser.c -o myipc_client

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>

#include <mach/mach.h>
#include <servers/bootstrap.h>
#include "myipcUser.h"

int main() {

    // Lookup the receiver port using the bootstrap server.
    mach_port_t port;
    kern_return_t kr = bootstrap_look_up(bootstrap_port, "xyz.hacktricks.mig", &port);
    if (kr != KERN_SUCCESS) {
        printf("bootstrap_look_up() failed with code 0x%x\n", kr);
        return 1;
    }
    printf("Port right name %d\n", port);
    USERPREFSubtract(port, 40, 2);
}
```

{{#endtab}}
{{#endtabs}}

### <span class="translation-source-anchor" id="the-ndr_record"></span>Η εγγραφή NDR_record

Η NDR_record εξάγεται από τη `libsystem_kernel.dylib` και είναι μια δομή που επιτρέπει στο MIG να **μετασχηματίζει τα δεδομένα ώστε να είναι ανεξάρτητα από το σύστημα** στο οποίο χρησιμοποιείται, καθώς το MIG σχεδιάστηκε για χρήση μεταξύ διαφορετικών συστημάτων (και όχι μόνο στον ίδιο υπολογιστή).

Αυτό είναι ενδιαφέρον, επειδή αν βρεθεί το `_NDR_record` σε ένα δυαδικό αρχείο ως εξάρτηση (`jtool2 -S <binary> | grep NDR` ή με την εντολή `nm`), αυτό σημαίνει ότι το δυαδικό αρχείο είναι πελάτης ή διακομιστής MIG.

Επιπλέον, οι **διακομιστές MIG** έχουν τον πίνακα αποστολής στο `__DATA.__const` (ή στο `__CONST.__constdata` στον πυρήνα του macOS και στο `__DATA_CONST.__const` σε άλλους πυρήνες \*OS). Αυτό μπορεί να εξαχθεί με το **`jtool2`**.

Και οι **πελάτες MIG** χρησιμοποιούν το `__NDR_record` για να στέλνουν μηνύματα στους διακομιστές μέσω του `__mach_msg`.

## <span class="translation-source-anchor" id="binary-analysis"></span>Ανάλυση δυαδικών αρχείων

### jtool

Καθώς πολλά δυαδικά αρχεία χρησιμοποιούν πλέον το MIG για την έκθεση θυρών mach, είναι χρήσιμο να γνωρίζετε πώς να **εντοπίζετε τη χρήση του MIG** και τις **συναρτήσεις που εκτελεί το MIG** με κάθε αναγνωριστικό μηνύματος.

Το [**jtool2 / disarm**](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#disarm-old-jtool2) μπορεί να αναλύσει πληροφορίες MIG από ένα δυαδικό αρχείο Mach-O, υποδεικνύοντας το αναγνωριστικό μηνύματος και προσδιορίζοντας τη συνάρτηση που θα εκτελεστεί:

```bash
jtool2 -d __DATA.__const myipc_server | grep MIG
```

Επιπλέον, οι συναρτήσεις MIG είναι περιτυλίγματα γύρω από την πραγματική συνάρτηση που καλείται. Επομένως, λαμβάνοντας την αποσυναρμολόγηση και αναζητώντας το `BL`, ίσως μπορέσετε να εντοπίσετε την πραγματική συνάρτηση που καλείται:

```bash
jtool2 -d __DATA.__const myipc_server | grep BL
```

### <span class="translation-source-anchor" id="assembly"></span>Συναρμολόγηση

Όπως αναφέρθηκε προηγουμένως, η συνάρτηση που αναλαμβάνει να **καλέσει τη σωστή συνάρτηση ανάλογα με το αναγνωριστικό του ληφθέντος μηνύματος** είναι η `myipc_server`. Ωστόσο, συνήθως δεν θα έχετε τα σύμβολα του δυαδικού αρχείου (ονόματα συναρτήσεων), οπότε έχει ενδιαφέρον να **δείτε πώς φαίνεται μετά την απομεταγλώττιση** , καθώς θα είναι πάντα πολύ παρόμοιο (ο κώδικας αυτής της συνάρτησης είναι ανεξάρτητος από τις συναρτήσεις που εκτίθενται):

{{#tabs}}
{{#tab name="myipc_server decompiled 1"}}

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    if (*(int32_t *)(var_10 + 0x14) <= 0x1f4 && *(int32_t *)(var_10 + 0x14) >= 0x1f4) {
            rax = *(int32_t *)(var_10 + 0x14);
            // Call to sign_extend_64 that can help to identifyf this function
            // This stores in rax the pointer to the call that needs to be called
            // Check the used of the address 0x100004040 (functions addresses array)
            // 0x1f4 = 500 (the starting ID)
<strong>            rax = *(sign_extend_64(rax - 0x1f4) * 0x28 + 0x100004040);
</strong>            var_20 = rax;
            // If - else, the if returns false, while the else call the correct function and returns true
<strong>            if (rax == 0x0) {
</strong>                    *(var_18 + 0x18) = **_NDR_record;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
                    var_4 = 0x0;
            }
            else {
                    // Calculated address that calls the proper function with 2 arguments
<strong>                    (var_20)(var_10, var_18);
</strong>                    var_4 = 0x1;
            }
    }
    else {
            *(var_18 + 0x18) = **_NDR_record;
            *(int32_t *)(var_18 + 0x20) = 0xfffffffffffffed1;
            var_4 = 0x0;
    }
    rax = var_4;
    return rax;
}
</code></pre>

{{#endtab}}

{{#tab name="myipc_server decompiled 2"}}
Αυτή είναι η ίδια συνάρτηση απομεταγλωττισμένη σε μια διαφορετική δωρεάν έκδοση του Hopper:

<pre class="language-c"><code class="lang-c">int _myipc_server(int arg0, int arg1) {
    r31 = r31 - 0x40;
    saved_fp = r29;
    stack[-8] = r30;
    var_10 = arg0;
    var_18 = arg1;
    // Initial instructions to find the proper function ponters
    *(int32_t *)var_18 = *(int32_t *)var_10 & 0x1f | 0x0;
    *(int32_t *)(var_18 + 0x8) = *(int32_t *)(var_10 + 0x8);
    *(int32_t *)(var_18 + 0x4) = 0x24;
    *(int32_t *)(var_18 + 0xc) = 0x0;
    *(int32_t *)(var_18 + 0x14) = *(int32_t *)(var_10 + 0x14) + 0x64;
    *(int32_t *)(var_18 + 0x10) = 0x0;
    r8 = *(int32_t *)(var_10 + 0x14);
    r8 = r8 - 0x1f4;
    if (r8 > 0x0) {
            if (CPU_FLAGS & G) {
                    r8 = 0x1;
            }
    }
    if ((r8 & 0x1) == 0x0) {
            r8 = *(int32_t *)(var_10 + 0x14);
            r8 = r8 - 0x1f4;
            if (r8 < 0x0) {
                    if (CPU_FLAGS & L) {
                            r8 = 0x1;
                    }
            }
            if ((r8 & 0x1) == 0x0) {
                    r8 = *(int32_t *)(var_10 + 0x14);
                    // 0x1f4 = 500 (the starting ID)
<strong>                    r8 = r8 - 0x1f4;
</strong>                    asm { smaddl     x8, w8, w9, x10 };
                    r8 = *(r8 + 0x8);
                    var_20 = r8;
                    r8 = r8 - 0x0;
                    if (r8 != 0x0) {
                            if (CPU_FLAGS & NE) {
                                    r8 = 0x1;
                            }
                    }
                    // Same if else as in the previous version
                    // Check the used of the address 0x100004040 (functions addresses array)
<strong>                    if ((r8 & 0x1) == 0x0) {
</strong><strong>                            *(var_18 + 0x18) = **0x100004000;
</strong>                            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                            var_4 = 0x0;
                    }
                    else {
                            // Call to the calculated address where the function should be
<strong>                            (var_20)(var_10, var_18);
</strong>                            var_4 = 0x1;
                    }
            }
            else {
                    *(var_18 + 0x18) = **0x100004000;
                    *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
                    var_4 = 0x0;
            }
    }
    else {
            *(var_18 + 0x18) = **0x100004000;
            *(int32_t *)(var_18 + 0x20) = 0xfffffed1;
            var_4 = 0x0;
    }
    r0 = var_4;
    return r0;
}

</code></pre>

{{#endtab}}
{{#endtabs}}

Στην πραγματικότητα, αν μεταβείτε στη συνάρτηση **`0x100004000`** , θα βρείτε τον πίνακα δομών **`routine_descriptor`** . Το πρώτο στοιχείο της δομής είναι η **διεύθυνση** όπου υλοποιείται η **συνάρτηση** , ενώ η **δομή καταλαμβάνει 0x28 byte**, οπότε κάθε 0x28 byte (ξεκινώντας από το byte 0) μπορείτε να πάρετε 8 byte, που θα είναι η **διεύθυνση της συνάρτησης** που θα κληθεί:

<figure><img src="../../../../images/image (35).png" alt=""><figcaption></figcaption></figure>

<figure><img src="../../../../images/image (36).png" alt=""><figcaption></figcaption></figure>

Αυτά τα δεδομένα μπορούν να εξαχθούν [**με αυτό το σενάριο του Hopper**](https://github.com/knightsc/hopper/blob/master/scripts/MIG%20Detect.py).

Για μια ροή εργασιών που αρχικοποιεί και υποβάλλει σε fuzzing ακολουθίες μηνυμάτων MIG με κατάσταση, δείτε το [Fuzzing Mach IPC με διατήρηση κατάστασης](../../macos-apps-inspecting-debugging-and-fuzzing/index.html#stateful-mach-ipc-fuzzing).

### <span class="translation-source-anchor" id="debug"></span>Αποσφαλμάτωση

Ο κώδικας που δημιουργείται από το MIG καλεί επίσης το `kernel_debug` για τη δημιουργία αρχείων καταγραφής σχετικά με τις λειτουργίες κατά την είσοδο και την έξοδο. Μπορείτε να τα εξετάσετε χρησιμοποιώντας το **`trace`** ή το **`kdv`**: `kdv all | grep MIG`



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [bootstrap_cmds — `migcom.tproj` (ο ίδιος ο μεταγλωττιστής MIG)](https://github.com/apple-oss-distributions/bootstrap_cmds/tree/main/migcom.tproj)
- [2] [XNU — `osfmk/mach/mach_port.defs` (παράδειγμα ορισμού υποσυστήματος MIG)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/mach_port.defs)
- [3] [XNU — `osfmk/mach/message.h` (διάταξη κεφαλίδας μηνύματος Mach)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/message.h)
- [4] [XNU — `osfmk/mach/task.defs` (ορισμός υποσυστήματος MIG για εργασίες)](https://github.com/apple-oss-distributions/xnu/blob/main/osfmk/mach/task.defs)
{{#include ../../../../banners/hacktricks-training.md}}
