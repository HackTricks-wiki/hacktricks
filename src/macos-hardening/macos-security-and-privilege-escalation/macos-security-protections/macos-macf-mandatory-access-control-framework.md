# macOS MACF

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Το **MACF** σημαίνει **Mandatory Access Control Framework** (Πλαίσιο Υποχρεωτικού Ελέγχου Πρόσβασης), ένα σύστημα ασφαλείας ενσωματωμένο στο λειτουργικό σύστημα, που συμβάλλει στην προστασία του υπολογιστή σας. Λειτουργεί ορίζοντας **αυστηρούς κανόνες σχετικά με το ποιος ή τι μπορεί να έχει πρόσβαση σε ορισμένα μέρη του συστήματος**, όπως αρχεία, εφαρμογές και πόρους συστήματος. Εφαρμόζοντας αυτούς τους κανόνες αυτόματα, το MACF διασφαλίζει ότι μόνο εξουσιοδοτημένοι χρήστες και διεργασίες μπορούν να εκτελούν συγκεκριμένες ενέργειες, μειώνοντας τον κίνδυνο μη εξουσιοδοτημένης πρόσβασης ή κακόβουλης δραστηριότητας.

Σημειώστε ότι το MACF δεν λαμβάνει ουσιαστικά αποφάσεις, καθώς απλώς **παρεμβάλλεται** στις ενέργειες· αφήνει τις αποφάσεις στις **λειτουργικές μονάδες πολιτικής** (επεκτάσεις πυρήνα) που καλεί, όπως οι `AppleMobileFileIntegrity.kext`, `Quarantine.kext`, `Sandbox.kext`, `TMSafetyNet.kext` και `mcxalr.kext`.

- Μια πολιτική μπορεί να εφαρμόζει περιορισμούς (επιστρέφει μη μηδενική τιμή σε ορισμένες λειτουργίες)
- Μια πολιτική μπορεί να παρακολουθεί (επιστρέφει 0, ώστε να μην προβάλει αντίρρηση, αλλά να αξιοποιεί το hook για να κάνει κάτι)
- Μια στατική πολιτική MACF εγκαθίσταται κατά την εκκίνηση και δεν αφαιρείται ΠΟΤΕ
- Μια δυναμική πολιτική MACF εγκαθίσταται από ένα KEXT (kextload) και θεωρητικά μπορεί να αφαιρεθεί με kextunload
- Στο iOS επιτρέπονται μόνο στατικές πολιτικές, ενώ στο macOS στατικές και δυναμικές.<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="flow"></span>Ροή

1. Η διεργασία εκτελεί μια κλήση συστήματος ή παγίδα Mach
2. Η σχετική συνάρτηση καλείται μέσα στον πυρήνα
3. Η συνάρτηση καλεί το MACF
4. Το MACF ελέγχει τις λειτουργικές μονάδες πολιτικής που έχουν ζητήσει να προσθέσουν hook για αυτήν τη συνάρτηση στην πολιτική τους
5. Το MACF καλεί τις σχετικές πολιτικές
6. Οι πολιτικές υποδεικνύουν αν επιτρέπουν ή αρνούνται την ενέργεια

> [!CAUTION]
> Μόνο η Apple μπορεί να χρησιμοποιεί το KPI του MAC Framework.

Συνήθως, οι συναρτήσεις που ελέγχουν δικαιώματα μέσω του MACF καλούν τη μακροεντολή `MAC_CHECK`. Για παράδειγμα, στην περίπτωση της κλήσης συστήματος για τη δημιουργία υποδοχής, καλείται η συνάρτηση `mac_socket_check_create`, η οποία καλεί το `MAC_CHECK(socket_check_create, cred, domain, type, protocol);`. Επιπλέον, η μακροεντολή `MAC_CHECK` ορίζεται στο security/mac_internal.h ως εξής:<sup>[[3]](#references)</sup>
```c
Resolver tambien MAC_POLICY_ITERATE, MAC_CHECK_CALL, MAC_CHECK_RSLT


#define MAC_CHECK(check, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {                   \
	            MAC_CHECK_CALL(check, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            MAC_CHECK_RSLT(check, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

Αν μετατρέψετε το `check` σε `socket_check_create` και το `args...` σε `(cred, domain, type, protocol)`, προκύπτει:

```c
// Note the "##" just get the param name and append it to the prefix
#define MAC_CHECK(socket_check_create, args...) do {                                   \
    error = 0;                                                           \
    MAC_POLICY_ITERATE({                                                 \
	    if (mpc->mpc_ops->mpo_socket_check_create != NULL) {                   \
	            MAC_CHECK_CALL(socket_check_create, mpc);                          \
	            int __step_err = mpc->mpc_ops->mpo_socket_check_create (args); \
	            MAC_CHECK_RSLT(socket_check_create, mpc);                          \
	            error = mac_error_select(__step_err, error);         \
	    }                                                            \
    });                                                                  \
} while (0)
```

Η ανάπτυξη των βοηθητικών μακροεντολών αποκαλύπτει τη συγκεκριμένη ροή ελέγχου:

```c
do {                                                // MAC_CHECK
    error = 0;
    do {                                            // MAC_POLICY_ITERATE
        struct mac_policy_conf *mpc;
        u_int i;
        for (i = 0; i < mac_policy_list.staticmax; i++) {
            mpc = mac_policy_list.entries[i].mpc;
            if (mpc == NULL) {
                continue;
            }
            if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                DTRACE_MACF3(mac__call__socket_check_create,
                    void *, mpc, int, error, int, MAC_ITERATE_CHECK); // MAC_CHECK_CALL
                int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                DTRACE_MACF2(mac__rslt__socket_check_create,
                    void *, mpc, int, __step_err);                    // MAC_CHECK_RSLT
                error = mac_error_select(__step_err, error);
            }
        }
        if (mac_policy_list_conditional_busy() != 0) {
            for (; i <= mac_policy_list.maxindex; i++) {
                mpc = mac_policy_list.entries[i].mpc;
                if (mpc == NULL) {
                    continue;
                }
                if (mpc->mpc_ops->mpo_socket_check_create != NULL) {
                    DTRACE_MACF3(mac__call__socket_check_create,
                        void *, mpc, int, error, int, MAC_ITERATE_CHECK);
                    int __step_err = mpc->mpc_ops->mpo_socket_check_create(args);
                    DTRACE_MACF2(mac__rslt__socket_check_create,
                        void *, mpc, int, __step_err);
                    error = mac_error_select(__step_err, error);
                }
            }
            mac_policy_list_unbusy();
        }
    } while (0);
} while (0);
```

Με άλλα λόγια, η `MAC_CHECK(socket_check_create, ...)` διατρέχει πρώτα τις στατικές πολιτικές, κλειδώνει υπό προϋποθέσεις και διατρέχει τις δυναμικές πολιτικές, εκπέμπει τα probes του DTrace γύρω από κάθε hook και συμπτύσσει τον κωδικό επιστροφής κάθε hook στο ενιαίο αποτέλεσμα `error` μέσω της `mac_error_select()`.


### <span class="translation-source-anchor" id="labels"></span>Ετικέτες

Το MACF χρησιμοποιεί **ετικέτες** , τις οποίες στη συνέχεια χρησιμοποιούν οι πολιτικές για να ελέγξουν αν πρέπει να επιτρέψουν κάποια πρόσβαση. Ο κώδικας της δήλωσης της δομής labels μπορεί να [βρεθεί εδώ](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/_label.h), η οποία στη συνέχεια χρησιμοποιείται μέσα στη **`struct ucred`** , στο [**εδώ**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/ucred.h#L86), στο πεδίο **`cr_label`** . Η ετικέτα περιέχει σημαίες και έναν αριθμό **υποδοχών** που μπορούν να χρησιμοποιηθούν από **πολιτικές MACF για την εκχώρηση δεικτών**. Για παράδειγμα, το Sanbox δείχνει στο προφίλ του κοντέινερ

## <span class="translation-source-anchor" id="macf-policies"></span>Πολιτικές MACF

Μια πολιτική MACF ορίζει **κανόνες και συνθήκες που εφαρμόζονται σε ορισμένες λειτουργίες του πυρήνα**.

Μια επέκταση πυρήνα μπορεί να διαμορφώσει μια δομή `mac_policy_conf` και έπειτα να την καταχωρίσει καλώντας την `mac_policy_register`. Από [εδώ](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
 #define mpc_t	struct mac_policy_conf *

/**
  @brief Mac policy configuration

  This structure specifies the configuration information for a
  MAC policy module.  A policy module developer must supply
  a short unique policy name, a more descriptive full name, a list of label
  namespaces and count, a pointer to the registered entry-point operations,
  any load time flags, and optionally, a pointer to a label slot identifier.

  The Framework will update the runtime flags (mpc_runtime_flags) to
  indicate that the module has been registered.

  If the label slot identifier (mpc_field_off) is NULL, the Framework
  will not provide label storage for the policy.  Otherwise, the
  Framework will store the label location (slot) in this field.

  The mpc_list field is used by the Framework and should not be
  modified by policies.
*/
/* XXX - reorder these for better alignment on 64bit platforms */
struct mac_policy_conf {
	const char		*mpc_name;		/** policy name */
	const char		*mpc_fullname;		/** full name */
	const char		**mpc_labelnames;	/** managed label namespaces */
	unsigned int		 mpc_labelname_count;	/** number of managed label namespaces */
	struct mac_policy_ops	*mpc_ops;		/** operation vector */
	int			 mpc_loadtime_flags;	/** load time flags */
	int			*mpc_field_off;		/** label slot */
	int			 mpc_runtime_flags;	/** run time flags */
	mpc_t			 mpc_list;		/** List reference */
	void			*mpc_data;		/** module data */
};
```

Είναι εύκολο να εντοπιστούν οι επεκτάσεις πυρήνα που διαμορφώνουν αυτές τις πολιτικές, ελέγχοντας τις κλήσεις της `mac_policy_register`. Επιπλέον, εξετάζοντας τον αποσυναρμολογημένο κώδικα της επέκτασης, είναι επίσης δυνατό να βρεθεί η χρησιμοποιούμενη δομή `mac_policy_conf`.

Σημειώστε ότι οι πολιτικές MACF μπορούν επίσης να καταχωρίζονται και να καταργούνται **δυναμικά**.

Ένα από τα βασικά πεδία της `mac_policy_conf` είναι το **`mpc_ops`**. Αυτό το πεδίο καθορίζει ποιες λειτουργίες ενδιαφέρουν την πολιτική. Είναι εκατοντάδες, επομένως είναι δυνατό να μηδενιστούν όλες οι εγγραφές και έπειτα να επιλεγούν μόνο όσες χρειάζεται η πολιτική. Από [εδώ](https://opensource.apple.com/source/xnu/xnu-2050.18.24/security/mac_policy.h.auto.html):<sup>[[1]](#references)</sup>

```c
struct mac_policy_ops {
	mpo_audit_check_postselect_t		*mpo_audit_check_postselect;
	mpo_audit_check_preselect_t		*mpo_audit_check_preselect;
	mpo_bpfdesc_label_associate_t		*mpo_bpfdesc_label_associate;
	mpo_bpfdesc_label_destroy_t		*mpo_bpfdesc_label_destroy;
	mpo_bpfdesc_label_init_t		*mpo_bpfdesc_label_init;
	mpo_bpfdesc_check_receive_t		*mpo_bpfdesc_check_receive;
	mpo_cred_check_label_update_execve_t	*mpo_cred_check_label_update_execve;
	mpo_cred_check_label_update_t		*mpo_cred_check_label_update;
[...]
```

Σχεδόν όλα τα hooks καλούνται από το MACF όταν παρεμβάλλεται κάποια από αυτές τις λειτουργίες. Ωστόσο, τα hooks **`mpo_policy_*`** αποτελούν εξαίρεση, επειδή το `mpo_hook_policy_init()` είναι callback που καλείται κατά την καταχώριση (δηλαδή μετά το `mac_policy_register()`), ενώ το `mpo_hook_policy_initbsd()` καλείται κατά την όψιμη καταχώριση, αφού αρχικοποιηθεί σωστά το υποσύστημα BSD.

Επιπλέον, το hook **`mpo_policy_syscall`** μπορεί να καταχωριστεί από οποιοδήποτε kext, ώστε να παρέχει μια ιδιωτική **ioctl** -τύπου **διεπαφή** κλήσης. Στη συνέχεια, ένας πελάτης χρήστη θα μπορεί να καλέσει το `mac_syscall` (#381), ορίζοντας ως παραμέτρους το **όνομα της πολιτικής** , έναν ακέραιο **κωδικό** και προαιρετικά **ορίσματα**.\
Για παράδειγμα, το **`Sandbox.kext`** το χρησιμοποιεί πολύ.

Εξετάζοντας το **`__DATA.__const*`** του kext, είναι δυνατό να εντοπιστεί η δομή `mac_policy_ops` που χρησιμοποιείται κατά την καταχώριση της πολιτικής. Μπορεί να βρεθεί επειδή ο δείκτης της βρίσκεται σε συγκεκριμένη μετατόπιση μέσα στο `mpo_policy_conf`, αλλά και από το πλήθος των δεικτών NULL που υπάρχουν σε εκείνη την περιοχή.

Επιπλέον, είναι επίσης δυνατό να βρεθεί η λίστα των kext που έχουν διαμορφώσει μια πολιτική, απορρίπτοντας από τη μνήμη τη δομή **`_mac_policy_list`** , η οποία ενημερώνεται με κάθε καταχώριση πολιτικής.

Μπορείτε επίσης να χρησιμοποιήσετε το εργαλείο `xnoop` για να απορρίψετε όλες τις καταχωρισμένες πολιτικές του συστήματος:

```bash
xnoop offline .

Xn👀p> macp
mac_policy_list(@0xfffffff0447159b8): 3 Mac Policies@0xfffffff0447153f0
	0: 0xfffffff044886f18:
		mpc_name: AppleImage4
		mpc_fullName: AppleImage4 hooks
		mpc_ops: mac_policy_ops@0xfffffff044886f68
	1: 0xfffffff0448d7d40:
		mpc_name: AMFI
		mpc_fullName: Apple Mobile File Integrity
		mpc_ops: mac_policy_ops@0xfffffff0448d72c8
	2: 0xfffffff044b0b950:
		mpc_name: Sandbox
		mpc_fullName: Seatbelt sandbox policy
		mpc_ops: mac_policy_ops@0xfffffff044b0b9b0
Xn👀p> dump mac_policy_opns@0xfffffff0448d72c8
Type 'struct mac_policy_opns' is unrecognized - dumping as raw 64 bytes
Dumping 64 bytes from 0xfffffff0448d72c8 
```

Και έπειτα να απορρίψετε όλους τους ελέγχους της check policy με:

```bash
Xn👀p> dump mac_policy_ops@0xfffffff044b0b9b0
Dumping 2696 bytes from 0xfffffff044b0b9b0 (as struct mac_policy_ops)

mpo_cred_check_label_update_execve(@0x30): 0xfffffff046d7fb54(PACed)
mpo_cred_check_label_update(@0x38): 0xfffffff046d7348c(PACed)
mpo_cred_label_associate(@0x58): 0xfffffff046d733f0(PACed)
mpo_cred_label_destroy(@0x68): 0xfffffff046d733e4(PACed)
mpo_cred_label_update_execve(@0x90): 0xfffffff046d7fb60(PACed)
mpo_cred_label_update(@0x98): 0xfffffff046d73370(PACed)
mpo_file_check_fcntl(@0xe8): 0xfffffff046d73164(PACed)
mpo_file_check_lock(@0x110): 0xfffffff046d7309c(PACed)
mpo_file_check_mmap(@0x120): 0xfffffff046d72fc4(PACed)
mpo_file_check_set(@0x130): 0xfffffff046d72f2c(PACed)
mpo_reserved08(@0x168): 0xfffffff046d72e3c(PACed)
mpo_reserved09(@0x170): 0xfffffff046d72e34(PACed)
mpo_necp_check_open(@0x1f0): 0xfffffff046d72d9c(PACed)
mpo_necp_check_client_action(@0x1f8): 0xfffffff046d72cf8(PACed)
mpo_vnode_notify_setextattr(@0x218): 0xfffffff046d72ca4(PACed)
mpo_vnode_notify_setflags(@0x220): 0xfffffff046d72c84(PACed)
mpo_proc_check_get_task_special_port(@0x250): 0xfffffff046d72b98(PACed)
mpo_proc_check_set_task_special_port(@0x258): 0xfffffff046d72ab4(PACed)
mpo_vnode_notify_unlink(@0x268): 0xfffffff046d72958(PACed)
mpo_vnode_check_copyfile(@0x290): 0xfffffff046d726c0(PACed)
mpo_mount_check_quotactl(@0x298): 0xfffffff046d725c4(PACed)
...
```

## <span class="translation-source-anchor" id="macf-initialization-in-xnu"></span>Αρχικοποίηση του MACF στο XNU

### <span class="translation-source-anchor" id="early-bootstrap-and-mac_policy_init"></span>Πρώιμη εκκίνηση και mac_policy_init()

- Το MACF αρχικοποιείται πολύ νωρίς. Στο `bootstrap_thread` (στον κώδικα εκκίνησης του XNU), μετά το `ipc_bootstrap`, το XNU καλεί τη `mac_policy_init()` (στο `mac_base.c`).  
- Η `mac_policy_init()` αρχικοποιεί την καθολική `mac_policy_list` (έναν πίνακα ή κατάλογο θέσεων πολιτικών) και προετοιμάζει την υποδομή για το MAC (Υποχρεωτικός Έλεγχος Πρόσβασης) στο XNU.  
- Αργότερα καλείται η `mac_policy_initmach()`, η οποία χειρίζεται την καταχώριση πολιτικών στην πλευρά του πυρήνα για ενσωματωμένες πολιτικές ή πολιτικές που περιλαμβάνονται σε πακέτα.

### <span class="translation-source-anchor" id="mac_policy_initmach-and-loading-security-extensions"></span>Η `mac_policy_initmach()` και η φόρτωση «επεκτάσεων ασφαλείας»

- Η `mac_policy_initmach()` εξετάζει τις επεκτάσεις πυρήνα (kext) που έχουν προφορτωθεί (ή περιλαμβάνονται σε μια λίστα «εισαγωγής πολιτικών») και ελέγχει το Info.plist τους για το κλειδί `AppleSecurityExtension`.  
- Οι kext που δηλώνουν `<key>AppleSecurityExtension</key>` (ή `true`) στο Info.plist τους θεωρούνται «επεκτάσεις ασφαλείας» — δηλαδή υλοποιούν μια πολιτική MAC ή συνδέονται με την υποδομή MACF.  
- Παραδείγματα kext της Apple με αυτό το κλειδί είναι οι **ALF.kext**, **AppleMobileFileIntegrity.kext (AMFI)**, **Sandbox.kext**, **Quarantine.kext**, **TMSafetyNet.kext**, **CoreTrust.kext**, η **AppleSystemPolicy.kext**, μεταξύ άλλων (όπως ήδη αναφέρατε).  
- Ο πυρήνας διασφαλίζει ότι αυτές οι kext φορτώνονται νωρίς και, στη συνέχεια, καλεί τις ρουτίνες καταχώρισής τους (μέσω της `mac_policy_register`) κατά την εκκίνηση, προσθέτοντάς τις στη `mac_policy_list`.

  - Κάθε μονάδα πολιτικής (kext) παρέχει μια δομή `mac_policy_conf`, με hooks (`mpc_ops`) για διάφορες λειτουργίες MAC (ελέγχους vnode, ελέγχους exec, ενημερώσεις ετικετών κ.λπ.).  
  - Οι σημαίες χρόνου φόρτωσης μπορεί να περιλαμβάνουν τη `MPC_LOADTIME_FLAG_NOTLATE`, που σημαίνει «πρέπει να φορτωθεί νωρίς» (οπότε απορρίπτονται οι απόπειρες καθυστερημένης καταχώρισης).  
  - Μετά την καταχώριση, κάθε μονάδα λαμβάνει ένα handle και καταλαμβάνει μια θέση στη `mac_policy_list`.  
  - Όταν καλείται αργότερα ένα hook MAC (για παράδειγμα, για πρόσβαση σε vnode, εκτέλεση κ.λπ.), το MACF διατρέχει όλες τις καταχωρισμένες πολιτικές για να λάβει συλλογικές αποφάσεις.

- Ειδικότερα, το **AMFI** (Apple Mobile File Integrity) είναι μια τέτοια επέκταση ασφαλείας. Το Info.plist του περιλαμβάνει το `AppleSecurityExtension`, που το χαρακτηρίζει ως πολιτική ασφαλείας. 
- Κατά την εκκίνηση του πυρήνα, η λογική φόρτωσής του διασφαλίζει ότι η «πολιτική ασφαλείας» (AMFI κ.λπ.) είναι ήδη ενεργή προτού εξαρτηθούν από αυτήν πολλά υποσυστήματα. Για παράδειγμα, ο πυρήνας «προετοιμάζεται για τις επερχόμενες εργασίες φορτώνοντας … την πολιτική ασφαλείας, συμπεριλαμβανομένων των AppleMobileFileIntegrity (AMFI), Sandbox και της πολιτικής Quarantine». 

```bash
cd /System/Library/Extensions
find . -name Info.plist | xargs grep AppleSecurityExtension 2>/dev/null

./AppleImage4.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./ALF.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./CoreTrust.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleMobileFileIntegrity.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Quarantine.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./Sandbox.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
./AppleSystemPolicy.kext/Contents/Info.plist:	<key>AppleSecurityExtension</key>
```

## <span class="translation-source-anchor" id="kpi-dependency--comapplekpidsep-in-mac-policy-kexts"></span>Εξάρτηση από KPI και com.apple.kpi.dsep σε kext πολιτικών MAC

Όταν γράφετε μια kext που χρησιμοποιεί το πλαίσιο MAC (δηλαδή καλεί τη `mac_policy_register()` κ.λπ.), πρέπει να δηλώσετε εξαρτήσεις από KPI (Διεπαφές Προγραμματισμού Πυρήνα), ώστε ο σύνδεσμος kext (kxld) να μπορεί να επιλύσει αυτά τα σύμβολα. Επομένως, για να δηλώσετε ότι μια `kext` εξαρτάται από το MACF, πρέπει να το καθορίσετε στο `Info.plist` με το `com.apple.kpi.dsep` (`find . Info.plist | grep AppleSecurityExtension`) και, στη συνέχεια, η kext θα αναφέρεται σε σύμβολα όπως το `mac_policy_register`, το `mac_policy_unregister` και δείκτες συναρτήσεων για hook MAC. Για να επιλυθούν αυτά, πρέπει να καταχωρίσετε το `com.apple.kpi.dsep` ως εξάρτηση.

Παράδειγμα αποσπάσματος Info.plist (μέσα στο .kext σας):

```xml
<key>OSBundleLibraries</key>
<dict>
  <key>com.apple.kpi.dsep</key>
  <string>18.0</string>
  <key>com.apple.kpi.libkern</key>
  <string>18.0</string>
  <key>com.apple.kpi.bsd</key>
  <string>18.0</string>
  <key>com.apple.kpi.mach</key>
  <string>18.0</string>
  … (other kpi dependencies as needed)
</dict>
```



## <span class="translation-source-anchor" id="macf-on-modern-macos-releases"></span>Το MACF στις σύγχρονες εκδόσεις του macOS

Στο σύγχρονο macOS, οι πολιτικές ασφαλείας της Apple συνήθως δεν προσεγγίζονται καλύτερα ως χαλαρά, αυτόνομα πακέτα `.kext`. Από το **macOS 11**, οι επεκτάσεις πυρήνα συνδέονται σε **συλλογές πυρήνα**· στο **Apple Silicon** δεν υπάρχει ξεχωριστό **SystemKC**, και οι kext τρίτων κατασκευαστών μπορούν να φορτωθούν μόνο αφού ενσωματωθούν στην **Auxiliary Kernel Collection (AuxKC)** και γίνει επανεκκίνηση. Για την έρευνα MACF αυτό σημαίνει ότι οι ενσωματωμένες πολιτικές, όπως οι **Sandbox**, **AMFI**, **AppleSystemPolicy**, οι **CoreTrust** ή **Quarantine** , συνήθως απαριθμούνται ευκολότερα με το `kmutil` παρά με παρωχημένα εργαλεία, όπως το `kextstat`.

```bash
# Loaded policies from the running kernel
kmutil showloaded --collection boot | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
kmutil showloaded --collection aux  | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'

# Policies present in the on-disk BootKC
kmutil inspect --show-fileset-entries   -B /System/Library/KernelCollections/BootKernelExtensions.kc   | egrep 'Sandbox|AppleMobileFileIntegrity|AppleSystemPolicy|CoreTrust|Quarantine'
```

> [!TIP]
> Στο Apple Silicon, αν μια kext ασφαλείας δεν βρίσκεται στο BootKC, ελέγξτε στη συνέχεια το AuxKC. Αυτό είναι συνήθως πιο χρήσιμο από το να ψάχνετε για αυτόνομο πακέτο στον κατάλογο `/System/Library/Extensions`.

## <span class="translation-source-anchor" id="macf-callouts"></span>Κλήσεις επανάκλησης MACF

Είναι συνηθισμένο να βρίσκει κανείς κλήσεις επανάκλησης προς το MACF ορισμένες σε κώδικα όπως τα εξής: **`#if CONFIG_MAC`** μπλοκ υπό συνθήκη. Επιπλέον, μέσα σε αυτά τα μπλοκ είναι δυνατό να βρεθούν κλήσεις προς το `mac_proc_check*`, το οποίο καλεί το MACF για να **ελέγξει τα δικαιώματα** εκτέλεσης ορισμένων ενεργειών. Επιπλέον, η μορφή των κλήσεων επανάκλησης MACF είναι: **`mac_<object>_<opType>_opName`**.

Το αντικείμενο είναι ένα από τα εξής: `bpfdesc`, `cred`, `file`, `proc`, `vnode`, `mount`, `devfs`, `ifnet`, `inpcb`, `mbuf`, `ipq`, `pipe`, `sysv[msg/msq/shm/sem]`, `posix[shm/sem]`, `socket`, `kext`.\
Το `opType` είναι συνήθως το check, το οποίο χρησιμοποιείται για να επιτρέψει ή να απορρίψει την ενέργεια. Ωστόσο, είναι επίσης δυνατό να βρεθεί το `notify`, το οποίο επιτρέπει στην kext να αντιδρά στην εν λόγω ενέργεια.

Μπορείτε να βρείτε ένα παράδειγμα στο [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_mman.c#L621):

<pre class="language-c"><code class="lang-c">int
mmap(proc_t p, struct mmap_args *uap, user_addr_t *retval)
{
[...]
#if CONFIG_MACF
<strong>			error = mac_file_check_mmap(vfs_context_ucred(ctx),
</strong>			    fp->fp_glob, prot, flags, file_pos + pageoff,
			    &maxprot);
			if (error) {
				(void)vnode_put(vp);
				goto bad;
			}
#endif /* MAC */
[...]
</code></pre>

Στη συνέχεια, μπορείτε να βρείτε τον κώδικα του `mac_file_check_mmap` στο [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_file.c#L174)

```c
mac_file_check_mmap(struct ucred *cred, struct fileglob *fg, int prot,
    int flags, uint64_t offset, int *maxprot)
{
	int error;
	int maxp;

	maxp = *maxprot;
	MAC_CHECK(file_check_mmap, cred, fg, NULL, prot, flags, offset, &maxp);
	if ((maxp | *maxprot) != *maxprot) {
		panic("file_check_mmap increased max protections");
	}
	*maxprot = maxp;
	return error;
}
```

Ο οποίος καλεί τη μακροεντολή `MAC_CHECK`, της οποίας ο κώδικας βρίσκεται στο [https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L261)<sup>[[3]](#references)</sup>

```c
/*
 * MAC_CHECK performs the designated check by walking the policy
 * module list and checking with each as to how it feels about the
 * request.  Note that it returns its value via 'error' in the scope
 * of the caller.
 */
#define MAC_CHECK(check, args...) do {                              \
    error = 0;                                                      \
    MAC_POLICY_ITERATE({                                            \
	    if (mpc->mpc_ops->mpo_ ## check != NULL) {              \
	            DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_CHECK); \
	            int __step_err = mpc->mpc_ops->mpo_ ## check (args); \
	            DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_err); \
	            error = mac_error_select(__step_err, error);         \
	    }                                                           \
    });                                                             \
} while (0)
```

Αυτό διατρέχει τις καταχωρισμένες πολιτικές και συνδυάζει τα αποτελέσματά τους με το `mac_error_select()`. Μια μηδενική τιμή επιστροφής από μεταγενέστερο έλεγχο δεν μπορεί να αναιρέσει μια προηγούμενη άρνηση· αν αρνηθούν πολλές πολιτικές, η συνάρτηση επιλέγει το σφάλμα βάσει προτεραιότητας (για παράδειγμα, `EACCES` πριν από το `EPERM`).<sup>[[2]](#references)</sup>

> [!TIP]
> Ωστόσο, θυμηθείτε ότι δεν χρησιμοποιούνται όλες οι κλήσεις επανάκλησης MACF αποκλειστικά για την απόρριψη ενεργειών. Για παράδειγμα, το `mac_priv_grant` καλεί τη μακροεντολή [**MAC_GRANT**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac_internal.h#L274), η οποία παραχωρεί το ζητούμενο προνόμιο αν οποιαδήποτε πολιτική απαντήσει με 0:
>
> ```c
> /*
> * MAC_GRANT performs the designated check by walking the policy
> * module list and checking with each as to how it feels about the
> * request.  Unlike MAC_CHECK, it grants if any policies return '0',
> * and otherwise returns EPERM.  Note that it returns its value via
> * 'error' in the scope of the caller.
> */
> #define MAC_GRANT(check, args...) do {                              \
>    error = EPERM;                                                  \
>    MAC_POLICY_ITERATE({                                            \
> 	if (mpc->mpc_ops->mpo_ ## check != NULL) {                  \
> 	        DTRACE_MACF3(mac__call__ ## check, void *, mpc, int, error, int, MAC_ITERATE_GRANT); \
> 	        int __step_res = mpc->mpc_ops->mpo_ ## check (args); \
> 	        if (__step_res == 0) {                              \
> 	                error = 0;                                  \
> 	        }                                                   \
> 	        DTRACE_MACF2(mac__rslt__ ## check, void *, mpc, int, __step_res); \
> 	    }                                                           \
>    });                                                             \
> } while (0)
> ```

### <span class="translation-source-anchor" id="priv_check--priv_grant"></span>priv_check και priv_grant

Αυτές οι κλήσεις χρησιμεύουν για τον έλεγχο και την παροχή δεκάδων **προνομίων** που ορίζονται στο [**bsd/sys/priv.h**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/sys/priv.h).\
Κάποιος κώδικας πυρήνα καλεί το `priv_check_cred()` από το [**bsd/kern/kern_priv.c**](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/kern/kern_priv.c) με τα διαπιστευτήρια KAuth της διεργασίας και έναν από τους κωδικούς προνομίων, ο οποίος θα καλέσει το `mac_priv_check` για να διαπιστώσει αν κάποια πολιτική **αρνείται** την παραχώρηση του προνομίου· στη συνέχεια καλεί το `mac_priv_grant` για να διαπιστώσει αν κάποια πολιτική παραχωρεί το `privilege`.<sup>[[4]](#references)</sup>

### proc_check_syscall_unix

Αυτό το hook επιτρέπει την αναχαίτιση όλων των κλήσεων συστήματος. Στο `bsd/dev/[i386|arm]/systemcalls.c` μπορείτε να δείτε τη δηλωμένη συνάρτηση [`unix_syscall`](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/bsd/dev/arm/systemcalls.c#L160C1-L167C25), η οποία περιέχει τον εξής κώδικα:

```c
#if CONFIG_MACF
	if (__improbable(proc_syscall_filter_mask(proc) != NULL && !bitstr_test(proc_syscall_filter_mask(proc), syscode))) {
		error = mac_proc_check_syscall_unix(proc, syscode);
		if (error) {
			goto skip_syscall;
		}
	}
#endif /* CONFIG_MACF */
```

Ο κώδικας ελέγχει στο **bitmask** της διεργασίας που κάνει την κλήση αν η τρέχουσα κλήση συστήματος πρέπει να καλέσει το `mac_proc_check_syscall_unix`. Αυτό συμβαίνει επειδή οι κλήσεις συστήματος εκτελούνται τόσο συχνά, ώστε είναι προτιμότερο να αποφεύγεται η κλήση του `mac_proc_check_syscall_unix` κάθε φορά.

Σημειώστε ότι η συνάρτηση `proc_set_syscall_filter_mask()`, η οποία ορίζει τη μάσκα bit των κλήσεων συστήματος σε μια διεργασία, καλείται από το Sandbox για να ορίσει μάσκες σε διεργασίες που εκτελούνται σε sandbox.

## <span class="translation-source-anchor" id="exposed-macf-syscalls"></span>Εκτεθειμένες κλήσεις συστήματος MACF

Είναι δυνατή η αλληλεπίδραση με το MACF μέσω ορισμένων κλήσεων συστήματος που ορίζονται στο [security/mac.h](https://github.com/apple-oss-distributions/xnu/blob/94d3b452840153a99b38a3a9659680b2a006908e/security/mac.h#L151):

```c
/*
 * Extended non-POSIX.1e interfaces that offer additional services
 * available from the userland and kernel MAC frameworks.
 */
#ifdef __APPLE_API_PRIVATE
__BEGIN_DECLS
int      __mac_execve(char *fname, char **argv, char **envv, mac_t _label);
int      __mac_get_fd(int _fd, mac_t _label);
int      __mac_get_file(const char *_path, mac_t _label);
int      __mac_get_link(const char *_path, mac_t _label);
int      __mac_get_pid(pid_t _pid, mac_t _label);
int      __mac_get_proc(mac_t _label);
int      __mac_set_fd(int _fildes, const mac_t _label);
int      __mac_set_file(const char *_path, mac_t _label);
int      __mac_set_link(const char *_path, mac_t _label);
int      __mac_mount(const char *type, const char *path, int flags, void *data,
    struct mac *label);
int      __mac_get_mount(const char *path, struct mac *label);
int      __mac_set_proc(const mac_t _label);
int      __mac_syscall(const char *_policyname, int _call, void *_arg);
__END_DECLS
#endif /*__APPLE_API_PRIVATE*/
```

Για επιθετική ανάλυση αντίστροφης μηχανικής, το **`__mac_syscall`** παραμένει ένα από τα καλύτερα σημεία συμφόρησης στο userland. Μεταφέρει ένα **όνομα πολιτικής** (για παράδειγμα `"Sandbox"` ή `"AMFI"`), έναν **επιλογέα/κωδικό ειδικό για την πολιτική** και έναν δείκτη προς το **αδιαφανές blob ορισμάτων** που θα χειριστεί η `mpo_policy_syscall`. Αυτό είναι πολύ χρήσιμο κατά την ανάλυση αντίστροφης μηχανικής μη τεκμηριωμένων λειτουργιών αρχικά από το userland και τη μετάβαση στον πυρήνα μόνο αργότερα. Το Sandbox συνήθως αποκτά πρόσβαση σε αυτό μέσω του `__sandbox_ms`, ενώ το AMFI χρησιμοποιεί τον ίδιο μηχανισμό για αποφάσεις πολιτικής του dyld.<sup>[[2]](#references)[[5]](#references)</sup>

## <span class="translation-source-anchor" id="practical-offensive-research-notes"></span>Πρακτικές σημειώσεις για επιθετική έρευνα

Τα πρόσφατα σφάλματα στο macOS σπάνια «παρακάμπτουν άμεσα το MACF». Αντίθετα, συνήθως εκμεταλλεύονται έναν **ασυγχρονισμό ανάμεσα σε μια απόφαση MACF / Sandbox / TCC και την προνομιούχα ενέργεια που πραγματοποιείται αργότερα**.

### <span class="translation-source-anchor" id="policy-specific-spawn-attributes-as-a-macf-input"></span>Χαρακτηριστικά εκκίνησης ειδικά για την πολιτική ως είσοδος MACF

Η `posix_spawnattr_setmacpolicyinfo_np()` επισυνάπτει ένα όνομα πολιτικής και αδιαφανή byte σε ένα αίτημα `posix_spawn()`. Το XNU αναζητά αυτά τα byte με βάση το `mpc_name` κάθε καταχωρισμένης πολιτικής και τα περνά στο hook ετικέτας εκτέλεσης της συγκεκριμένης πολιτικής· το hook περιορισμών εκκίνησης διαβάζει επίσης τα αντίστοιχα byte. Αυτή είναι μια ξεχωριστή διαδρομή εισόδου MACF, ελεγχόμενη από τον επιτιθέμενο, σε σχέση με το `__mac_syscall`. Ελέγξτε αν η πολιτική αντιμετωπίζει αυτά τα byte ως *πρόσθετο περιορισμό* ή αν τους επιτρέπει να αντικαταστήσουν την υπάρχουσα πολιτική του γονέα ή του εκτελέσιμου.<sup>[[9]](#references)[[10]](#references)[[11]](#references)</sup>

Για μια ελεγχόμενη δοκιμή, ξεκινήστε με έναν περιορισμένο γονέα και εκκινήστε το ίδιο παιδί **χωρίς** και **με** ένα χαρακτηριστικό ειδικό για την πολιτική. Συγκρίνετε την πραγματική πρόσβαση του παιδιού σε έναν πόρο που ο γονέας δεν μπορεί να χρησιμοποιήσει· μια επιτυχής εκκίνηση από μόνη της δεν αποδεικνύει ότι παραβιάστηκε κάποιο όριο.<sup>[[12]](#references)[[13]](#references)</sup>

Κατά την ανάλυση αντίστροφης μηχανικής της πολιτικής, ακολουθήστε τα `mpo_cred_label_update_execve` και `mpo_proc_check_launch_constraints`, και, στη συνέχεια, ελέγξτε αν ο καλών μπορεί να παρέχει το χαρακτηριστικό.<sup>[[10]](#references)[[11]](#references)</sup> Ιστορικά, το AMFI δεχόταν παρεχόμενους περιορισμούς εκκίνησης αντί για τους ενσωματωμένους· Το Sandbox μπορούσε να εφαρμόσει σε ένα παιδί ένα κατονομασμένο ενσωματωμένο προφίλ αντί να διατηρήσει τους περιορισμούς του γονέα.<sup>[[13]](#references)[[12]](#references)</sup> Και οι δύο συμπεριφορές διορθώθηκαν, επομένως μην θεωρείτε δεδομένο ότι ισχύει κάποια από τις δύο στα τρέχοντα συστήματα.<sup>[[13]](#references)[[12]](#references)</sup>

Δείτε την [ανάλυση περιορισμών εκκίνησης](macos-launch-environment-constraints.md) για την περίπτωση του AMFI και την [αποσφαλμάτωση του Sandbox](macos-sandbox/macos-sandbox-debug-and-bypass/) για τη δοκιμή της πραγματικής πολιτικής του παιδιού.

### <span class="translation-source-anchor" id="broker-path-checks-vs-real-privileged-action"></span>Έλεγχοι διαδρομών από broker έναντι πραγματικής προνομιούχας ενέργειας

Ένα επαναλαμβανόμενο μοτίβο είναι ένας προνομιούχος δαίμονας να εκτελεί έναν **προκαταρκτικό έλεγχο στο userland** (για παράδειγμα, `sandbox_check_by_audit_token()`) σε μία εκδοχή μιας διαδρομής και, αργότερα, να εκτελεί την πραγματική προνομιούχα λειτουργία με μια **διαφορετική ή μη κανονικοποιημένη διαδρομή που ελέγχεται από τον επιτιθέμενο**. Πρόσφατη έρευνα για τα `diskarbitrationd` / `storagekitd` αποτελεί καλό παράδειγμα: η **διάσχιση καταλόγων** σε συνδυασμό με **εναλλαγές συμβολικών συνδέσμων** επιτρέπουν στον επιτιθέμενο να περάσει την επικύρωση sandbox του δαίμονα και, στη συνέχεια, να προσαρτήσει συστήματα αρχείων σε ευαίσθητες τοποθεσίες όπως η `~/Library/Application Support/com.apple.TCC`, μετατρέποντας το σφάλμα σε **διαφυγή από το sandbox**, **τοπική κλιμάκωση προνομίων** ή **παράκαμψη TCC** , ανάλογα με το επιλεγμένο σημείο προσάρτησης.<sup>[[6]](#references)</sup>

Κατά τον έλεγχο broker με δικαιώματα root που είναι προσβάσιμοι από το sandbox, αναζητήστε πρώτα:

- `sandbox_check`, `sandbox_check_by_audit_token`
- `realpath`, `CFURL*`, βοηθητικές συναρτήσεις κανονικοποίησης διαδρομών
- προνομιακοί προορισμοί, όπως τα `mount`, `rename`, `copyfile`, οι μέθοδοι XPC εργαλείων-βοηθών ή οτιδήποτε άλλο αγγίζει αργότερα διαδρομές που ελέγχει ο επιτιθέμενος με δικαιώματα root

### <span class="translation-source-anchor" id="trusted-deputies-with-private-entitlements"></span>Έμπιστοι διαμεσολαβητές με ιδιωτικά δικαιώματα

Μια ακόμη πρακτική προσέγγιση είναι να μην επιτίθεστε απευθείας στα άγκιστρα MACF, αλλά να εκμεταλλεύεστε μια **έμπιστη διεργασία** που διαθέτει ήδη τα δικαιώματα που απαιτούνται για να περάσει το όριο. Πρόσφατη έρευνα για το Safari/TCC είναι ένα καλό παράδειγμα: η ενδιαφέρουσα πρωτογενής δυνατότητα δεν ήταν «απενεργοποίηση του TCC στον πυρήνα», αλλά η τροποποίηση της τοπικής πολιτικής/διαμόρφωσης, ώστε μια διεργασία υπογεγραμμένη από την Apple με **`com.apple.private.tcc.allow`** να εκτελεί την ευαίσθητη ενέργεια για λογαριασμό σας.<sup>[[8]](#references)</sup> Στην πράξη, στόχοι ελέγχου υψηλής αξίας είναι οι δαίμονες/εφαρμογές της Apple που συνδυάζουν:

- **ιδιωτικά δικαιώματα** ή πρόσβαση παρόμοια με το FDA
- ένα εγγράψιμο αρχείο διαμόρφωσης / βάση δεδομένων / σημείο προσάρτησης / αρχείο πολιτικής
- μια μεταγενέστερη ευαίσθητη λειτουργία που ελέγχεται από το **Sandbox**, το **AMFI**, το **TCC** ή κάποια άλλη πολιτική MACF

Για εις βάθος αντίστροφη μηχανική ειδικά για κάθε προϊόν, δείτε τις ειδικές σελίδες για το [macOS Sandbox](macos-sandbox/README.md) και το [macOS TCC](macos-tcc/README.md).



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [XNU — `security/mac_policy.h` (το πλήρες διάνυσμα λειτουργιών πολιτικής MACF)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_policy.h)
- [2] [XNU — `security/mac_base.c` (`mac_policy_register`, `__mac_syscall`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_base.c)
- [3] [XNU — `security/mac_internal.h` (μακροεντολές `MAC_CHECK` / `MAC_GRANT` / `MAC_POLICY_ITERATE`)](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_internal.h)
- [4] [XNU — `bsd/sys/priv.h` (κωδικοί προνομίων που χρησιμοποιούνται από τις `priv_check`/`priv_grant`)](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/sys/priv.h)
- [5] [Κλήση συστήματος AMFI (Offensive Security)](https://www.offsec.com/blog/amfi-syscall/)
- [6] [Αποκάλυψη ευπαθειών της Apple: έλεγχος των diskarbitrationd και storagekitd, μέρος 2](https://blog.kandji.io/macos-audit-story-part2)
- [7] [XXR — εργαλείο διασταυρούμενης αναφοράς του XNU](https://newosxbook.com/xxr/index.php)
- [8] [Νέα ευπάθεια στο macOS, το «HM Surf», θα μπορούσε να οδηγήσει σε μη εξουσιοδοτημένη πρόσβαση σε δεδομένα (ιστολόγιο ασφαλείας της Microsoft)](https://www.microsoft.com/en-us/security/blog/2024/10/17/new-macos-vulnerability-hm-surf-could-lead-to-unauthorized-data-access/)
- [9] [XNU — ορισμός γνωρίσματος πολιτικής posix_spawn](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/spawn/posix_spawn.c)
- [10] [XNU — διανομή γνωρίσματος ετικέτας exec ειδικής για πολιτική](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_vfs.c)
- [11] [XNU — διανομή πολιτικής περιορισμών εκκίνησης](https://github.com/apple-oss-distributions/xnu/blob/main/security/mac_process.c)
- [12] [Διαφυγή από το Apple Sandbox με εκκίνηση εκτελέσιμου αρχείου](https://wts.dev/posts/sandbox-spawnattrs-escape/)
- [13] [Παράκαμψη των περιορισμών εκκίνησης στο macOS](https://wts.dev/posts/bypassing-launch-constraints/)
{{#include ../../../banners/hacktricks-training.md}}
