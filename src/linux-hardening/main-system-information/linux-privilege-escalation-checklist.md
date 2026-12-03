# <span class="translation-source-anchor" id="linux-privilege-escalation-checklist"></span>Λίστα ελέγχου για κλιμάκωση προνομίων στο Linux

{{#include ../../banners/hacktricks-training.md}}

# <span class="translation-source-anchor" id="checklist---linux-privilege-escalation"></span>Λίστα ελέγχου - Κλιμάκωση προνομίων στο Linux



### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Καλύτερο εργαλείο για την αναζήτηση διανυσμάτων τοπικής κλιμάκωσης προνομίων στο Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

### <span class="translation-source-anchor" id="system-information"></span>[Πληροφορίες συστήματος](../linux-basics/linux-privilege-escalation/index.html#system-information)

- [ ] Λήψη πληροφοριών **λειτουργικού συστήματος**
- [ ] Έλεγχος του [**PATH**](../linux-basics/linux-privilege-escalation/index.html#path) — υπάρχει **εγγράψιμος φάκελος**;
- [ ] Έλεγχος των [**μεταβλητών περιβάλλοντος**](../linux-basics/linux-privilege-escalation/index.html#env-info) — υπάρχουν ευαίσθητες πληροφορίες;
- [ ] Αναζήτηση για [**ευπάθειες πυρήνα**](../linux-basics/linux-privilege-escalation/index.html#kernel-exploits) **με χρήση σεναρίων** (DirtyCow;)
- [ ] Πριν εκτελέσετε ένα PoC πυρήνα, επαληθεύστε τις **πραγματικές προϋποθέσεις** του και όχι μόνο το `uname -r`: αρχιτεκτονική, απαιτούμενες επιλογές/λειτουργικές μονάδες `CONFIG_*`, δημιουργία χώρων ονομάτων και ενεργές μετριάσεις. Για παράδειγμα, ελέγξτε αν είναι διαθέσιμοι οι χώροι ονομάτων χρήστη/δικτύου με `unshare -Urn true`· οι σύγχρονες ευπάθειες netfilter ενδέχεται να απαιτούν τα `CONFIG_USER_NS`, μη προνομιούχους χώρους ονομάτων χρήστη και `CONFIG_NF_TABLES`.<sup>[[3]](#references)</sup>
- [ ] **Ελέγξτε** αν η [**έκδοση του sudo** είναι ευάλωτη](../linux-basics/linux-privilege-escalation/index.html#sudo-version)
- [ ] [**Dmesg** — η επαλήθευση υπογραφής απέτυχε](../linux-basics/linux-privilege-escalation/index.html#dmesg-signature-verification-failed)
- [ ] Εξετάστε [**τις εσφαλμένες ρυθμίσεις των λειτουργικών μονάδων πυρήνα και της φόρτωσής τους**](kernel-modules-and-modprobe.md#kernel-module-and-module-loading-misconfigurations): `insmod`, `modinfo`, `lsmod`, `dmesg`, επιβολή επαλήθευσης υπογραφών και `modules_disabled`.
- [ ] Ελέγξτε τις [**οδούς κατάχρησης των kernel.modprobe / modprobe_path**](kernel-modules-and-modprobe.md#kernelmodprobe--modprobe_path-abuse-checks), αν η διαδρομή του βοηθητικού προγράμματος μπορεί να τροποποιηθεί ή να ενεργοποιηθεί.
- [ ] Ελέγξτε για [**εγγράψιμες διαδρομές στο /lib/modules**](kernel-modules-and-modprobe.md#writable-libmodules-review), συμπεριλαμβανομένων εγγράψιμων αρχείων `.ko*` και μεταδεδομένων `modules.*`.
- [ ] Περισσότερη απαρίθμηση συστήματος ([ημερομηνία, στατιστικά συστήματος, πληροφορίες CPU, εκτυπωτές](../linux-basics/linux-privilege-escalation/index.html#more-system-enumeration))
- [ ] [Απαριθμήστε περισσότερες άμυνες](../linux-basics/linux-privilege-escalation/index.html#enumerate-possible-defenses)

### <span class="translation-source-anchor" id="drives"></span>[Μονάδες δίσκου](../linux-basics/linux-privilege-escalation/index.html#drives)

- [ ] **Καταγράψτε τις προσαρτημένες** μονάδες δίσκου
- [ ] **Υπάρχει μη προσαρτημένη μονάδα δίσκου;**
- [ ] **Υπάρχουν διαπιστευτήρια στο fstab;**

### <span class="translation-source-anchor" id="installed-software"></span>[**Εγκατεστημένο λογισμικό**](../linux-basics/linux-privilege-escalation/index.html#installed-software)

- [ ] **Ελέγξτε αν είναι**[ **χρήσιμο λογισμικό**](../linux-basics/linux-privilege-escalation/index.html#useful-software) **εγκατεστημένο**
- [ ] **Έλεγχος για** [**ευάλωτο λογισμικό**](../linux-basics/linux-privilege-escalation/index.html#vulnerable-software-installed) **που είναι εγκατεστημένο**
- [ ] Σε Debian/Ubuntu, ελέγξτε αν είναι εγκατεστημένη/ενεργοποιημένη η **σάρωση διερμηνευτών του needrestart** : `dpkg-query -W needrestart 2>/dev/null; grep -R interpscan /etc/needrestart 2>/dev/null`. Οι ευάλωτες εκδόσεις παραβίαζαν το όριο δικαιωμάτων επαναχρησιμοποιώντας ελεγχόμενα από τον επιτιθέμενο `PYTHONPATH`/`RUBYLIB`, εκμεταλλευόμενες συνθήκες ανταγωνισμού `/proc/<pid>/exe` ή σαρώνοντας διαδρομές Perl που ελέγχονταν από τον επιτιθέμενο, όταν το APT ή το `unattended-upgrades` εκτελούσε το needrestart ως root.<sup>[[4]](#references)</sup>

### <span class="translation-source-anchor" id="processes"></span>[Διεργασίες](../linux-basics/linux-privilege-escalation/index.html#processes)

- [ ] Εκτελείται κάποιο **άγνωστο λογισμικό**;
- [ ] Εκτελείται κάποιο λογισμικό με **περισσότερα δικαιώματα από όσα θα έπρεπε**;
- [ ] Αναζητήστε **εκμεταλλεύσεις για εκτελούμενες διεργασίες** (ιδίως για την έκδοση που εκτελείται).
- [ ] Μπορείτε να **τροποποιήσετε το δυαδικό αρχείο** κάποιας εκτελούμενης διεργασίας;
- [ ] **Παρακολουθήστε τις διεργασίες** και ελέγξτε αν κάποια ενδιαφέρουσα διεργασία εκτελείται συχνά.
- [ ] Μπορείτε να **διαβάσετε** κάποια ενδιαφέρουσα **μνήμη διεργασίας** (όπου θα μπορούσαν να έχουν αποθηκευτεί κωδικοί πρόσβασης);

### <span class="translation-source-anchor" id="scheduledcron-jobs"></span>[Προγραμματισμένες εργασίες/Cron;](../linux-basics/linux-privilege-escalation/index.html#scheduled-jobs)

- [ ] Τροποποιείται το [**PATH** ](../linux-basics/linux-privilege-escalation/index.html#cron-path)από κάποιο cron και μπορείτε να **γράψετε** σε αυτό;
- [ ] Υπάρχει κάποιος [**χαρακτήρας μπαλαντέρ** ](../linux-basics/linux-privilege-escalation/index.html#cron-using-a-script-with-a-wildcard-wildcard-injection)σε εργασία cron;
- [ ] [**Τροποποιήσιμο σενάριο** ](../linux-basics/linux-privilege-escalation/index.html#cron-script-overwriting-and-symlink) **εκτελείται** ή βρίσκεται μέσα σε **τροποποιήσιμο φάκελο**;
- [ ] Έχετε εντοπίσει κάποιο **σενάριο** που ενδέχεται να [**εκτελείται** πολύ **συχνά**](../linux-basics/linux-privilege-escalation/index.html#frequent-cron-jobs) ή εκτελείται ήδη έτσι; (κάθε 1, 2 ή 5 λεπτά)

### <span class="translation-source-anchor" id="services"></span>[Υπηρεσίες](../linux-basics/linux-privilege-escalation/index.html#services)

- [ ] Υπάρχει κάποιο **εγγράψιμο αρχείο .service** ;
- [ ] Υπάρχει κάποιο **εγγράψιμο δυαδικό αρχείο** που εκτελείται από μια **υπηρεσία**;
- [ ] Υπάρχει κάποιο εγγράψιμο **βοηθητικό αρχείο, αρχείο ρυθμίσεων ή περιβάλλοντος που αναφέρεται από μονάδα root** (`ExecStartPre=`, `ExecStartPost=`, `EnvironmentFile=`); Επιθεωρήστε τη συγχωνευμένη μονάδα με το `systemctl cat <unit>` και εξετάστε την [κατάχρηση αρχείων υπηρεσίας/socket](../interesting-files-permissions/write-to-root.md).
- [ ] Εκτελεί κάποια προνομιούχα ροή εργασιών κατ' απαίτηση ένα βοηθητικό πρόγραμμα από εγγράψιμο κατάλογο με χαμηλότερα δικαιώματα; Ελέγξτε τόσο το βοηθητικό πρόγραμμα όσο και τον γονικό του κατάλογο για [εκτέλεση ως root διαδρομών που μπορούν να τροποποιηθούν από χρήστες](../interesting-files-permissions/write-to-root.md#root-executing-user-writable-scriptsbinaries)· τα βοηθητικά προγράμματα σύντομης διάρκειας ενδέχεται να εμφανίζονται μόνο όσο εκτελείται η ροή εργασιών.
- [ ] Υπάρχει κάποιος **εγγράψιμος φάκελος στο PATH του systemd**;
- [ ] Υπάρχει κάποιο **εγγράψιμο drop-in μονάδας systemd** στο `/etc/systemd/system/<unit>.d/*.conf` που μπορεί να παρακάμψει τα `ExecStart`/`User`;<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="timers"></span>[Χρονόμετρα](../linux-basics/linux-privilege-escalation/index.html#timers)

- [ ] Υπάρχει κάποιο **χρονοδιάγραμμα με δυνατότητα εγγραφής**;

### <span class="translation-source-anchor" id="sockets"></span>[Υποδοχές](../linux-basics/linux-privilege-escalation/index.html#sockets)

- [ ] Υπάρχει κάποιο αρχείο **.socket με δυνατότητα εγγραφής** ;
- [ ] Μπορείς να **επικοινωνήσεις με οποιαδήποτε υποδοχή**;
- [ ] Υπάρχουν **υποδοχές HTTP** με ενδιαφέρουσες πληροφορίες;
- [ ] Μπορείς να αποκτήσεις πρόσβαση σε ένα [**API χρόνου εκτέλεσης κοντέινερ ή πράκτορα κόμβου**](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md), όπως τα `docker.sock`, `containerd.sock`, `crio.sock`, `podman.sock`, `buildkitd.sock` ή ένα endpoint του kubelet; Δοκίμασε το ακατέργαστο API HTTP/gRPC, ακόμη κι αν απουσιάζει το συνηθισμένο CLI του.

### [D-Bus](../linux-basics/linux-privilege-escalation/index.html#d-bus)

- [ ] Μπορείς να **επικοινωνήσεις μέσω οποιουδήποτε D-Bus**;

### <span class="translation-source-anchor" id="network"></span>[Δίκτυο](../linux-basics/linux-privilege-escalation/index.html#network)

- [ ] Κάνε αποτύπωση του δικτύου για να μάθεις πού βρίσκεσαι
- [ ] Υπάρχουν **ανοιχτές θύρες στις οποίες δεν είχες πρόσβαση** πριν αποκτήσεις κέλυφος στο μηχάνημα;
- [ ] Μπορείς να **υποκλέψεις την κίνηση** χρησιμοποιώντας το `tcpdump`;

### <span class="translation-source-anchor" id="users"></span>[Χρήστες](../linux-basics/linux-privilege-escalation/index.html#users)

- [ ] Γενική **καταγραφή** χρηστών/ομάδων
- [ ] Έχεις **πολύ μεγάλο UID**; Είναι το **μηχάνημα** **ευάλωτο**;
- [ ] Μπορείς να [**κλιμακώσεις τα προνόμιά σου χάρη σε μια ομάδα**](../user-information/interesting-groups-linux-pe/index.html) στην οποία ανήκεις;
- [ ] Δεδομένα **προχείρου** ;
- [ ] Πολιτική κωδικών πρόσβασης;
- [ ] Δοκίμασε να **χρησιμοποιήσεις** κάθε **γνωστό κωδικό πρόσβασης** που ανακάλυψες προηγουμένως, για να συνδεθείς **με κάθε** πιθανό **χρήστη**. Δοκίμασε επίσης να συνδεθείς χωρίς κωδικό πρόσβασης.

### <span class="translation-source-anchor" id="writable-path"></span>[Εγγράψιμη μεταβλητή PATH](../linux-basics/linux-privilege-escalation/index.html#writable-path-abuses)

- [ ] Αν έχεις **δικαιώματα εγγραφής σε κάποιον φάκελο της PATH** , ίσως μπορέσεις να κλιμακώσεις τα προνόμιά σου

### <span class="translation-source-anchor" id="sudo-and-suid-commands"></span>[Εντολές SUDO και SUID](../linux-basics/linux-privilege-escalation/index.html#sudo-and-suid)

- [ ] Μπορείτε να εκτελέσετε **οποιαδήποτε εντολή με sudo**; Μπορείτε να το χρησιμοποιήσετε για να ΔΙΑΒΑΣΕΤΕ, να ΕΓΓΡΑΨΕΤΕ ή να ΕΚΤΕΛΕΣΕΤΕ οτιδήποτε ως root; ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Αν το `sudo -l` επιτρέπει το `sudoedit`, ελέγξτε για **έγχυση ορισμάτων στο sudoedit** (CVE-2023-22809) μέσω των `SUDO_EDITOR`/`VISUAL`/`EDITOR`, ώστε να επεξεργαστείτε αυθαίρετα αρχεία σε ευάλωτες εκδόσεις (`sudo -V` < 1.9.12p2). Παράδειγμα: `SUDO_EDITOR="vim -- /etc/sudoers" sudoedit /etc/hosts`.<sup>[[1]](#references)</sup>
- [ ] Υπάρχει κάποιο **εκμεταλλεύσιμο δυαδικό αρχείο SUID**; ([**GTFOBins**](https://gtfobins.github.io))
- [ ] Οι εντολές [**sudo** **περιορίζονται** από τη **διαδρομή**; μπορείτε να **παρακάμψετε** τους περιορισμούς](../linux-basics/linux-privilege-escalation/index.html#sudo-execution-bypassing-paths);
- [ ] [**Δυαδικό αρχείο Sudo/SUID χωρίς καθορισμένη διαδρομή**](../linux-basics/linux-privilege-escalation/index.html#sudo-command-suid-binary-without-command-path);
- [ ] [**Δυαδικό αρχείο SUID με καθορισμένη διαδρομή**](../linux-basics/linux-privilege-escalation/index.html#suid-binary-with-command-path); Παράκαμψη
- [ ] [**Ευπάθεια LD_PRELOAD**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#ld_preload-ld_library_path-and-suid)
- [ ] [**Έλλειψη βιβλιοθήκης .so σε δυαδικό αρχείο SUID**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#missing-shared-object-injection) από εγγράψιμο φάκελο;
- [ ] [**RPATH/RUNPATH SUID ή εγγράψιμη διαδρομή βιβλιοθήκης**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#rpath-and-runpath);
- [ ] [**Διαθέσιμα διακριτικά SUDO**](../linux-basics/linux-privilege-escalation/index.html#reusing-sudo-tokens); [**Μπορείτε να δημιουργήσετε ένα διακριτικό SUDO**](../linux-basics/linux-privilege-escalation/index.html#var-run-sudo-ts-less-than-username-greater-than);
- [ ] Μπορείτε να [**διαβάσετε ή να τροποποιήσετε αρχεία sudoers**](../linux-basics/linux-privilege-escalation/index.html#etc-sudoers-etc-sudoers-d);
- [ ] Μπορείτε να [**τροποποιήσετε το /etc/ld.so.conf.d/**](../interesting-files-permissions/suid-shared-library-and-linker-abuse.md#linker-configuration);
- [ ] Εντολή [**OpenBSD DOAS**](../linux-basics/linux-privilege-escalation/index.html#doas)

### <span class="translation-source-anchor" id="capabilities"></span>[Δυνατότητες](../linux-basics/linux-privilege-escalation/index.html#capabilities)

- [ ] Έχει κάποιο δυαδικό αρχείο κάποια **μη αναμενόμενη δυνατότητα**;

### <span class="translation-source-anchor" id="acls"></span>[ACL](../linux-basics/linux-privilege-escalation/index.html#acls)

- [ ] Έχει κάποιο αρχείο κάποια **μη αναμενόμενη ACL**;

### <span class="translation-source-anchor" id="open-shell-sessions"></span>[Ανοιχτές συνεδρίες κελύφους](../linux-basics/linux-privilege-escalation/index.html#open-shell-sessions)

- [ ] **οθόνη**
- [ ] **tmux**

### [SSH](../linux-basics/linux-privilege-escalation/index.html#ssh)

- [ ] **Debian** [**Προβλέψιμη γεννήτρια ψευδοτυχαίων αριθμών OpenSSL - CVE-2008-0166**](../linux-basics/linux-privilege-escalation/index.html#debian-openssl-predictable-prng-cve-2008-0166)
- [ ] [**Ενδιαφέρουσες ρυθμίσεις παραμέτρων SSH**](../linux-basics/linux-privilege-escalation/index.html#ssh-interesting-configuration-values)

### <span class="translation-source-anchor" id="interesting-files"></span>[Ενδιαφέροντα αρχεία](../linux-basics/linux-privilege-escalation/index.html#interesting-files)

- [ ] **Αρχεία προφίλ** - Ανάγνωση ευαίσθητων δεδομένων; Εγγραφή για κλιμάκωση προνομίων;
- [ ] **Αρχεία passwd/shadow** - Ανάγνωση ευαίσθητων δεδομένων; Εγγραφή για κλιμάκωση προνομίων;
- [ ] **Ελέγξτε φακέλους που συχνά περιέχουν ενδιαφέροντα στοιχεία** για ευαίσθητα δεδομένα
- [ ] **Αρχεία σε ασυνήθιστες τοποθεσίες/που σας ανήκουν,** στα οποία ίσως έχετε πρόσβαση ή μπορείτε να τροποποιήσετε εκτελέσιμα αρχεία
- [ ] **Τροποποιήθηκαν** τα τελευταία λεπτά
- [ ] **Αρχεία βάσεων δεδομένων SQLite**
- [ ] **Κρυφά αρχεία**
- [ ] **Σενάρια/δυαδικά αρχεία στο PATH**
- [ ] **Αρχεία ιστού** (κωδικοί πρόσβασης;)
- [ ] **Αντίγραφα ασφαλείας**;
- [ ] **Γνωστά αρχεία που περιέχουν κωδικούς πρόσβασης**: Χρησιμοποιήστε τα **Linpeas** και **LaZagne**
- [ ] **Γενική αναζήτηση**

### <span class="translation-source-anchor" id="writable-files"></span>[**Εγγράψιμα αρχεία**](../linux-basics/linux-privilege-escalation/index.html#writable-files)

- [ ] **Τροποποίηση βιβλιοθήκης Python** για εκτέλεση αυθαίρετων εντολών;
- [ ] Μπορείτε να **τροποποιήσετε αρχεία καταγραφής**; Εκμετάλλευση **Logtotten**
- [ ] Μπορείτε να **τροποποιήσετε το /etc/sysconfig/network-scripts/**; Εκμετάλλευση για CentOS/RedHat
- [ ] Μπορείτε να [**γράψετε σε αρχεία ini, int.d, systemd ή rc.d**](../linux-basics/linux-privilege-escalation/index.html#init-init-d-systemd-and-rc-d);

### <span class="translation-source-anchor" id="other-tricks"></span>[**Άλλα κόλπα**](../linux-basics/linux-privilege-escalation/index.html#other-tricks)

- [ ] Μπορείτε να [**εκμεταλλευτείτε το NFS για να κλιμακώσετε τα προνόμια**](../linux-basics/linux-privilege-escalation/index.html#nfs-privilege-escalation);
- [ ] Χρειάζεται να [**ξεφύγετε από ένα περιοριστικό κέλυφος**](../linux-basics/linux-privilege-escalation/index.html#escaping-from-restricted-shells);



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Συμβουλή ασφαλείας sudo: επεξεργασία αυθαίρετου αρχείου μέσω sudoedit](https://www.sudo.ws/security/advisories/sudoedit_any/)
- [2] [Τεκμηρίωση Oracle Linux: διαμόρφωση systemd drop-in](https://docs.oracle.com/en/operating-systems/oracle-linux/8/systemd/ModifyingsystemdConfigurationFiles.html)
- [3] [Notselwyn: απαιτήσεις εκμετάλλευσης CVE-2024-1086 και έρευνα](https://github.com/Notselwyn/CVE-2024-1086)
- [4] [Συμβουλευτικό δελτίο ασφαλείας της Qualys: LPE στο needrestart](https://www.qualys.com/2024/11/19/needrestart/needrestart.txt)
{{#include ../../banners/hacktricks-training.md}}
