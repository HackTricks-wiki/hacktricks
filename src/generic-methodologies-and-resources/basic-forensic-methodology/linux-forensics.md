# <span class="translation-source-anchor" id="linux-forensics"></span>Ψηφιακή εγκληματολογία Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Επιλέξτε με βάση τα στοιχεία ή την εργασία

| Αποδεικτικό στοιχείο ή εργασία | Ξεκινήστε εδώ |
| --- | --- |
| Ενεργό σύστημα Linux | [Αρχική συλλογή πληροφοριών](#initial-information-gathering) |
| Μη αναμενόμενα προγράμματα ή χάρτες BPF | [Τηλεμετρία eBPF και αναζήτηση rootkit](#ebpf-telemetry-and-rootkit-hunting) |
| Αρχεία καταγραφής συστήματος ή ελέγχου ταυτότητας | [Ανάλυση αρχείων καταγραφής Linux](linux-log-analysis.md#system-and-authentication-log-files) |
| Ημερολόγια systemd, σε ενεργό σύστημα ή αντίγραφο | [Διατήρηση ημερολογίων και επιθεώρηση εκτός σύνδεσης](linux-log-analysis.md#systemd-journal-triage-journalctl) |
| Εγγραφές ελέγχου | [Απόδοση ενεργειών στο auditd και αναζητήσεις με κλειδιά](linux-log-analysis.md#audit-framework-triage-auditd) |
| Ίχνος κλήσεων συστήματος διεργασίας | [Διαλογή με strace, SQLite και FTS5](#syscall-trace-triage-with-sqlite-and-fts5) |
| Εικόνα δίσκου | [Προανάλυση εικόνας δίσκου](#disk-image-pre-analysis) |

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Αρχική συλλογή πληροφοριών

### <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Καταρχάς, συνιστάται να έχετε ένα **USB** με **γνωστά και αξιόπιστα εκτελέσιμα αρχεία και βιβλιοθήκες** (μπορείτε απλώς να κατεβάσετε το Ubuntu και να αντιγράψετε τους φακέλους _/bin_, _/sbin_, _/lib,_ και _/lib64_) και, στη συνέχεια, να προσαρτήσετε το USB, και να τροποποιήσετε τις μεταβλητές περιβάλλοντος ώστε να χρησιμοποιούνται αυτά τα εκτελέσιμα αρχεία:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Αφού ρυθμίσετε το σύστημα ώστε να χρησιμοποιεί αξιόπιστα εκτελέσιμα αρχεία, μπορείτε να ξεκινήσετε **την εξαγωγή ορισμένων βασικών πληροφοριών**:

```bash
date #Date and time (Clock may be skewed, Might be at a different timezone)
uname -a #OS info
ifconfig -a || ip a #Network interfaces (promiscuous mode?)
ps -ef #Running processes
netstat -anp #Proccess and ports
lsof -V #Open files
netstat -rn; route #Routing table
df; mount #Free space and mounted devices
free #Meam and swap space
w #Who is connected
last -Faiwx #Logins
lsmod #What is loaded
cat /etc/passwd #Unexpected data?
cat /etc/shadow #Unexpected data?
find /directory -type f -mtime -1 -print #Find modified files during the last minute in the directory
```

#### <span class="translation-source-anchor" id="suspicious-information"></span>Ύποπτες πληροφορίες

Κατά τη συλλογή των βασικών πληροφοριών, θα πρέπει να ελέγξετε για περίεργα πράγματα όπως:

- **Οι διεργασίες root** συνήθως εκτελούνται με χαμηλά PID, οπότε αν βρείτε μια διεργασία root με μεγάλο PID, μπορεί να υποψιαστείτε
- Ελέγξτε τις **καταχωρισμένες συνδέσεις** χρηστών χωρίς κέλυφος στο `/etc/passwd`
- Ελέγξτε για **κατακερματισμούς κωδικών πρόσβασης** στο `/etc/shadow` για χρήστες χωρίς κέλυφος

### <span class="translation-source-anchor" id="memory-dump"></span>Αποτύπωση μνήμης

Για να αποκτήσετε το περιεχόμενο της μνήμης του συστήματος που εκτελείται, συνιστάται να χρησιμοποιήσετε το [**LiME**](https://github.com/504ensicsLabs/LiME).\
Για να το **μεταγλωττίσετε** , πρέπει να χρησιμοποιήσετε τον **ίδιο πυρήνα** που χρησιμοποιεί το μηχάνημα-θύμα.

> [!TIP]
> Να θυμάστε ότι **δεν μπορείτε να εγκαταστήσετε το LiME ή οτιδήποτε άλλο** στο μηχάνημα-θύμα, καθώς αυτό θα επιφέρει αρκετές αλλαγές σε αυτό

Επομένως, αν έχετε μια πανομοιότυπη έκδοση του Ubuntu, μπορείτε να χρησιμοποιήσετε την εντολή `apt-get install lime-forensics-dkms`\
Σε άλλες περιπτώσεις, πρέπει να κατεβάσετε το [**LiME**](https://github.com/504ensicsLabs/LiME) από το GitHub και να το μεταγλωττίσετε με τις σωστές κεφαλίδες πυρήνα. Για να **αποκτήσετε τις ακριβείς κεφαλίδες πυρήνα** του μηχανήματος-θύματος, μπορείτε απλώς να **αντιγράψετε τον κατάλογο** `/lib/modules/<kernel version>` στο δικό σας μηχάνημα και, στη συνέχεια, να **μεταγλωττίσετε** το LiME χρησιμοποιώντας τις:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

Το LiME υποστηρίζει 3 **μορφότυπα**:

- Raw (κάθε τμήμα συνενώνεται με τα υπόλοιπα)
- Padded (όπως το raw, αλλά με μηδενικά στα δεξιά bit)
- Lime (συνιστώμενος μορφότυπος με μεταδεδομένα

Το LiME μπορεί επίσης να χρησιμοποιηθεί για **αποστολή της αποτύπωσης μέσω δικτύου** , αντί για αποθήκευσή της στο σύστημα, χρησιμοποιώντας κάτι όπως: `path=tcp:4444`

Για την ανάλυση της αποκτηθείσας εικόνας της μνήμης συστήματος, συνεχίστε με τα [σύμβολα και τα προφίλ λειτουργικών συστημάτων του Volatility](memory-dump-analysis/volatility-cheatsheet.md#os-profiles).

### <span class="translation-source-anchor" id="disk-imaging"></span>Απεικόνιση δίσκου

#### <span class="translation-source-anchor" id="shutting-down"></span>Τερματισμός λειτουργίας

Πρώτα απ' όλα, θα χρειαστεί να **τερματίσετε τη λειτουργία του συστήματος**. Αυτό δεν είναι πάντα εφικτό, καθώς μερικές φορές το σύστημα μπορεί να είναι διακομιστής παραγωγής, τον οποίο η εταιρεία δεν έχει την πολυτέλεια να θέσει εκτός λειτουργίας.\
Υπάρχουν **2 τρόποι** τερματισμού του συστήματος: ο **κανονικός τερματισμός** και ο τερματισμός με **«τράβηγμα του καλωδίου»**. Ο πρώτος τρόπος επιτρέπει στις **διεργασίες να τερματιστούν κανονικά** και στο **σύστημα αρχείων** να **συγχρονιστεί**, αλλά δίνει επίσης τη δυνατότητα στο πιθανό **κακόβουλο λογισμικό** να **καταστρέψει αποδεικτικά στοιχεία**. Η προσέγγιση «τραβάω το καλώδιο» μπορεί να οδηγήσει σε **απώλεια ορισμένων πληροφοριών** (δεν θα χαθούν πολλές πληροφορίες, καθώς έχουμε ήδη λάβει αποτύπωση της μνήμης) και το **κακόβουλο λογισμικό δεν θα έχει καμία ευκαιρία** να κάνει οτιδήποτε γι' αυτό. Επομένως, αν **υποψιάζεστε** ότι μπορεί να υπάρχει **κακόβουλο λογισμικό**, απλώς εκτελέστε την **εντολή** **`sync`** στο σύστημα και τραβήξτε το καλώδιο.

#### <span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Λήψη αποτύπωσης του δίσκου

Είναι σημαντικό να σημειωθεί ότι **πριν συνδέσετε τον υπολογιστή σας με οτιδήποτε σχετίζεται με την υπόθεση**, πρέπει να βεβαιωθείτε ότι θα είναι **προσαρτημένος μόνο για ανάγνωση** , ώστε να αποφύγετε την τροποποίηση οποιασδήποτε πληροφορίας.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Προανάλυση εικόνας δίσκου

Απεικόνιση εικόνας δίσκου χωρίς περισσότερα δεδομένα.

```bash
#Find out if it's a disk image using "file" command
file disk.img
disk.img: Linux rev 1.0 ext4 filesystem data, UUID=59e7a736-9c90-4fab-ae35-1d6a28e5de27 (extents) (64bit) (large files) (huge files)

#Check which type of disk image it's
img_stat -t evidence.img
raw
#You can list supported types with
img_stat -i list
Supported image format types:
        raw (Single or split raw file (dd))
        aff (Advanced Forensic Format)
        afd (AFF Multiple File)
        afm (AFF with external metadata)
        afflib (All AFFLIB image formats (including beta ones))
        ewf (Expert Witness Format (EnCase))

#Data of the image
fsstat -i raw -f ext4 disk.img
FILE SYSTEM INFORMATION
--------------------------------------------
File System Type: Ext4
Volume Name:
Volume ID: 162850f203fd75afab4f1e4736a7e776

Last Written at: 2020-02-06 06:22:48 (UTC)
Last Checked at: 2020-02-06 06:15:09 (UTC)

Last Mounted at: 2020-02-06 06:15:18 (UTC)
Unmounted properly
Last mounted on: /mnt/disk0

Source OS: Linux
[...]

#ls inside the image
fls -i raw -f ext4 disk.img
d/d 11: lost+found
d/d 12: Documents
d/d 8193:       folder1
d/d 8194:       folder2
V/V 65537:      $OrphanFiles

#ls inside folder
fls -i raw -f ext4 disk.img 12
r/r 16: secret.txt

#cat file inside image
icat -i raw -f ext4 disk.img 16
ThisisTheMasterSecret
```

## <span class="translation-source-anchor" id="search-for-known-malware"></span>Αναζήτηση για γνωστό κακόβουλο λογισμικό

### <span class="translation-source-anchor" id="modified-system-files"></span>Τροποποιημένα αρχεία συστήματος

Το Linux παρέχει εργαλεία για τη διασφάλιση της ακεραιότητας των στοιχείων του συστήματος, κάτι κρίσιμο για τον εντοπισμό δυνητικά προβληματικών αρχείων.<sup>[[1]](#references)</sup>

- **Συστήματα βασισμένα στο RedHat**: Χρησιμοποιήστε το `rpm -Va` για έναν ολοκληρωμένο έλεγχο.
- **Συστήματα βασισμένα στο Debian**: Χρησιμοποιήστε το `dpkg --verify` για έναν αρχικό έλεγχο και, στη συνέχεια, το `debsums | grep -v "OK$"` (αφού εγκαταστήσετε το `debsums` με την εντολή `apt-get install debsums`) για να εντοπίσετε τυχόν προβλήματα.

### <span class="translation-source-anchor" id="ebpf-telemetry-and-rootkit-hunting"></span>Τηλεμετρία eBPF και εντοπισμός rootkit

Η έρευνα για τα rootkit έχει καταδείξει τόσο εμφυτεύματα βασισμένα στο eBPF, όπως το TripleCross, όσο και κερκόπορτες βασισμένες στο BPF, όπως οι παραλλαγές του BPFDoor. Αντιμετωπίστε τα μη αναμενόμενα προγράμματα BPF, τις συνδέσεις ή τους χάρτες ως στοιχεία για περαιτέρω διερεύνηση και όχι ως απόδειξη παραβίασης.<sup>[[8]](#references)[[9]](#references)</sup> Δημιουργήστε γραμμή βάσης για εξουσιοδοτημένα συστήματα με τα `bpftool` ή `eBPFmon`: Το `bpftool` μπορεί να απαριθμήσει προγράμματα και χάρτες, να εξαγάγει τις εντολές προγραμμάτων και να ελέγξει τις υποστηριζόμενες δυνατότητες, ενώ το eBPFmon παρουσιάζει αυτές τις πληροφορίες σε ένα TUI.<sup>[[7]](#references)[[10]](#references)[[11]](#references)</sup>

```bash
#Enumerate all eBPF programs, attach points, owning PIDs and map IDs
sudo bpftool prog

#Inspect suspicious bytecode + helper calls (replace 835 with the target program id)
sudo bpftool prog dump xlated id 835 | less

#List and dump program maps to reveal covert sockets/credentials (replace 104 accordingly)
sudo bpftool map show id 104
sudo bpftool map dump id 104 | hexdump -C

#Verify kernel feature support before loading/patching custom probes
sudo bpftool feature probe | less

#TUI wrapper that tracks program/map diffs in real time (wraps bpftool perf/net output)
sudo ebpfmon
```

Συσχετίστε την έξοδο του `bpftool` με τις αναμενόμενες συνδέσεις NIC/cgroup· ένα ξαφνικά εμφανιζόμενο πρόγραμμα `xdp` ή `kprobe` που ανήκει σε μη εγκεκριμένο PID αποτελεί στοιχείο για διερεύνηση, όχι αδιάσειστη απόδειξη έγχυσης payload.<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Ανιχνευτές κακόβουλου λογισμικού/rootkit

Διαβάστε την ακόλουθη σελίδα για να μάθετε σχετικά με εργαλεία που μπορούν να βοηθήσουν στον εντοπισμό κακόβουλου λογισμικού:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Αναζήτηση εγκατεστημένων προγραμμάτων

Για να αναζητήσετε αποτελεσματικά εγκατεστημένα προγράμματα σε συστήματα Debian και RedHat, εξετάστε το ενδεχόμενο να αξιοποιήσετε τα αρχεία καταγραφής και τις βάσεις δεδομένων του συστήματος, παράλληλα με μη αυτόματους ελέγχους σε συνηθισμένους καταλόγους.<sup>[[1]](#references)</sup>

- Για το Debian, εξετάστε τα _**`/var/lib/dpkg/status`**_ και _**`/var/log/dpkg.log`**_ για να αντλήσετε λεπτομέρειες σχετικά με τις εγκαταστάσεις πακέτων και χρησιμοποιήστε το `grep` για να φιλτράρετε συγκεκριμένες πληροφορίες.
- Οι χρήστες RedHat μπορούν να αναζητήσουν στη βάση δεδομένων RPM με την εντολή `rpm -qa --root=/mntpath/var/lib/rpm` για να εμφανίσουν τα εγκατεστημένα πακέτα.

Για να εντοπίσετε λογισμικό που εγκαταστάθηκε μη αυτόματα ή εκτός αυτών των διαχειριστών πακέτων, εξερευνήστε καταλόγους όπως οι _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ και _**`/sbin`**_. Συνδυάστε τις λίστες καταλόγων με εντολές ειδικές για το σύστημα, για να εντοπίσετε εκτελέσιμα αρχεία που δεν σχετίζονται με γνωστά πακέτα και να διευρύνετε την αναζήτησή σας σε όλα τα εγκατεστημένα προγράμματα.

```bash
# Debian package and log details
cat /var/lib/dpkg/status | grep -E "Package:|Status:"
cat /var/log/dpkg.log | grep installed
# RedHat RPM database query
rpm -qa --root=/mntpath/var/lib/rpm
# Listing directories for manual installations
ls /usr/sbin /usr/bin /bin /sbin
# Identifying non-package executables (Debian)
find /sbin/ -exec dpkg -S {} \; | grep "no path found"
# Identifying non-package executables (RedHat)
find /sbin/ –exec rpm -qf {} \; | grep "is not"
# Find exacuable files
find / -type f -executable | grep <something>
```

## <span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Ανάκτηση διαγραμμένων εκτελούμενων δυαδικών αρχείων

Φανταστείτε μια διεργασία που εκτελέστηκε από το /tmp/exec και στη συνέχεια διαγράφηκε. Είναι δυνατό να την εξαγάγετε

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Διαλογή κλήσεων συστήματος με SQLite και FTS5

Όταν μια διεργασία εξακολουθεί να εκτελείται ή μπορεί να εκτελεστεί ξανά σε εργαστηριακό περιβάλλον, το **`strace`** μπορεί να παρέχει γρήγορη ιχνηλάτηση συμπεριφοράς χωρίς να απαιτούνται μονάδες πυρήνα ή πλήρη τηλεμετρία EDR. Για μεγάλα ίχνη, αποφύγετε να διαβάζετε απευθείας το ακατέργαστο αρχείο καταγραφής ή να το επικολλάτε σε ένα LLM: αποθηκεύστε το σε μια βάση δεδομένων **SQLite** και υποβάλετε ερωτήματα μόνο για το ελάχιστο υποσύνολο που χρειάζεστε.<sup>[[4]](#references)[[5]](#references)[[6]](#references)</sup>

> [!WARNING]
> Η σύνδεση του `strace` αλλάζει τον χρονισμό της διεργασίας και μπορεί να επηρεάσει συνθήκες ανταγωνισμού ή άλλα εύθραυστα σφάλματα. Όπου είναι δυνατό, προτιμήστε την αναπαραγωγή σε αντίγραφο ή σε εργαστηριακό σύστημα.

### <span class="translation-source-anchor" id="capture"></span>Καταγραφή

Για νέα διεργασία:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Για ενεργή διεργασία:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Χρήσιμες επιλογές:

- `-ff`: παρακολούθηση διακλαδώσεων/νημάτων και διατήρηση εξόδων ανά διεργασία
- `-ttt`: χρονοσήμανση εποχής για εύκολη συσχέτιση χρονολογικής ακολουθίας
- `-yy`: αντιστοίχιση περιγραφέων αρχείων με τις υποκείμενες διαδρομές/υποδοχές, όπου είναι δυνατό
- `-s 4096`: διατήρηση μεγάλων ορισμάτων διαδρομών και ενδιάμεσων αποθηκευτών χωρίς περικοπή

### <span class="translation-source-anchor" id="normalize"></span>Κανονικοποίηση

Ένα πρακτικό σχήμα είναι μία γραμμή ανά κλήση συστήματος και μία γραμμή ανά όρισμα:

```sql
CREATE TABLE syscalls (
    id        INTEGER PRIMARY KEY,
    pid       INTEGER NOT NULL,
    timestamp REAL    NOT NULL,
    name      TEXT    NOT NULL,
    ret_val   INTEGER,
    errno     TEXT
);

CREATE TABLE syscall_args (
    id         INTEGER PRIMARY KEY,
    syscall_id INTEGER NOT NULL REFERENCES syscalls(id),
    position   INTEGER NOT NULL,
    raw        TEXT    NOT NULL,
    type       INTEGER NOT NULL
);
```

Έτσι αποφεύγεται η προσπάθεια ισοπέδωσης ετερογενών γραμμών κλήσεων συστήματος σε έναν ενιαίο ευρύ πίνακα και διατηρούνται προβλέψιμες οι συνδέσεις κατά τη διαλογή.

### <span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Ευρετηρίαση κειμενοβριθών ορισμάτων με FTS5

Η αφελής αναζήτηση διαδρομών με `LIKE "%...%"` γίνεται πολύ αργή σε μεγάλα ίχνη. Δημιουργήστε ευρετήριο FTS5 για το κείμενο των ορισμάτων και αναζητήστε σε αυτό:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Παράδειγμα: ανάκτηση δραστηριότητας αρχείων κάτω από το `/tmp` χωρίς σάρωση κάθε γραμμής:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="high-signal-investigations"></span>Έρευνες υψηλής διαγνωστικής αξίας

- **Παραβίαση PATH / πλαστό sudo**: αναζητήστε εγγραφές και δραστηριότητα `chmod`/`rename` κάτω από το `~/.local/bin/` και, στη συνέχεια, συσχετίστε τα ευρήματα με μεταγενέστερο `execve` ονομάτων που φαίνονται προνομιούχα, όπως το `sudo`.
- **TOCTOU σε προσωρινά αρχεία**: ακολουθήστε την ίδια διαδρομή `/tmp/...` σε `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` και `execve` για να εντοπίσετε κενά μεταξύ ελέγχου και χρήσης.
- **Βασική αιτία κατάρρευσης**: συσχετίστε την `mmap` ενός αρχείου με εγγραφές ή περικοπή του ίδιου inode/της ίδιας διαδρομής από άλλη διεργασία και, στη συνέχεια, εξετάστε την ακολουθία σήματος/τερματισμού για `SIGBUS`.
- **Ανάκτηση προορισμού δικτύου**: φιλτράρετε τα `connect`, `sendto`, `sendmsg`, `recvfrom` και τα ορίσματα που σχετίζονται με υποδοχές, για να εξαγάγετε IP και θύρες ομότιμων.

### <span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Ανάλυση ιχνών με τη βοήθεια LLM

Αν θέλετε τη βοήθεια ενός LLM, δώστε του πρόσβαση σε μια **μόνο για ανάγνωση** σύνδεση SQLite και παρέχετε ολόκληρο το σχήμα. Αφήστε το να εκτελεί απευθείας SQL αντί να κρύβετε τη βάση δεδομένων πίσω από περιορισμένες βοηθητικές συναρτήσεις. Αυτό συνήθως λειτουργεί καλύτερα για συνενώσεις, χρονική συσχέτιση και αναζητήσεις FTS.

Πρακτικοί κανόνες:

- Διατηρήστε τη βάση δεδομένων μόνο για ανάγνωση, για παράδειγμα με `sqlite3 'file:trace.db?mode=ro'`.
- Δώστε στο μοντέλο παραδείγματα έγκυρων ερωτημάτων `JOIN` και `FTS5 MATCH`.
- **Μην** επικολλάτε ακατέργαστα αρχεία καταγραφής `strace` πολλών GB στην προτροπή.
- Κάντε συγκεκριμένες ερωτήσεις, όπως:
  - «Καταγράψτε τα μόνιμα αρχεία που έγραψε αυτό το πρόγραμμα.»
  - «Δημιούργησε ή αντικατέστησε εκτελέσιμα αρχεία σε καταλόγους PATH που ελέγχονται από τον χρήστη;»
  - «Εξηγήστε γιατί αυτό το ίχνος καταλήγει σε SIGBUS.»

## <span class="translation-source-anchor" id="inspect-autostart-locations"></span>Επιθεωρήστε τις τοποθεσίες αυτόματης εκκίνησης

### <span class="translation-source-anchor" id="scheduled-tasks"></span>Προγραμματισμένες εργασίες

```bash
cat /var/spool/cron/crontabs/*  \
/var/spool/cron/atjobs \
/var/spool/anacron \
/etc/cron* \
/etc/at* \
/etc/anacrontab \
/etc/incron.d/* \
/var/spool/incron/* \

#MacOS
ls -l /usr/lib/cron/tabs/ /Library/LaunchAgents/ /Library/LaunchDaemons/ ~/Library/LaunchAgents/
```

#### <span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Αναζήτηση: Κατάχρηση Cron/Anacron μέσω του 0anacron και ύποπτων στελεχών
Οι εισβολείς συχνά τροποποιούν το στέλεχος 0anacron που υπάρχει σε κάθε κατάλογο /etc/cron.*/, ώστε να διασφαλίσουν την περιοδική εκτέλεση.<sup>[[3]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Αναζήτηση: Αναίρεση της ενίσχυσης ασφάλειας του SSH και κελύφη παρασκηνίου
Οι αλλαγές στο sshd_config και στα κελύφη λογαριασμών συστήματος είναι συνηθισμένες μετά την παραβίαση, ώστε να διατηρηθεί η πρόσβαση.<sup>[[3]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Αναζήτηση: Δείκτες Cloud C2 (Dropbox/Cloudflare Tunnel)
- Οι αναγνωριστικές κλήσεις API του Dropbox χρησιμοποιούν συνήθως τα api.dropboxapi.com ή content.dropboxapi.com μέσω HTTPS, με διακριτικά Authorization: Bearer.
  - Αναζητήστε σε proxy/Zeek/NetFlow μη αναμενόμενη εξερχόμενη κίνηση Dropbox από διακομιστές.
- Το Cloudflare Tunnel (`cloudflared`) παρέχει εφεδρικό C2 μέσω εξερχόμενης κίνησης στη θύρα 443.<sup>[[3]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

Διαδρομές όπου μπορεί να εγκατασταθεί κακόβουλο λογισμικό ως υπηρεσία:

- **/etc/inittab**: Καλεί σενάρια αρχικοποίησης, όπως το rc.sysinit, τα οποία με τη σειρά τους κατευθύνουν σε σενάρια εκκίνησης.
- **/etc/rc.d/** και **/etc/rc.boot/**: Περιέχουν σκριπτ εκκίνησης υπηρεσιών· το δεύτερο βρίσκεται σε παλαιότερες εκδόσεις Linux.
- **/etc/init.d/**: Χρησιμοποιείται σε ορισμένες εκδόσεις Linux, όπως το Debian, για την αποθήκευση σκριπτ εκκίνησης.
- Οι υπηρεσίες μπορούν επίσης να ενεργοποιηθούν μέσω του **/etc/inetd.conf** ή του **/etc/xinetd/**, ανάλογα με την παραλλαγή Linux.
- **/etc/systemd/system**: Κατάλογος για σκριπτ διαχείρισης συστήματος και υπηρεσιών.
- **/etc/systemd/system/multi-user.target.wants/**: Περιέχει συνδέσμους προς υπηρεσίες που πρέπει να εκκινούν σε επίπεδο εκτέλεσης πολλών χρηστών.
- **/usr/local/etc/rc.d/**: Για προσαρμοσμένες υπηρεσίες ή υπηρεσίες τρίτων.
- **\~/.config/autostart/**: Για εφαρμογές αυτόματης εκκίνησης που αφορούν συγκεκριμένο χρήστη· μπορεί να αποτελέσει κρυφό σημείο για κακόβουλο λογισμικό που στοχεύει χρήστες.
- **/lib/systemd/system/**: Προεπιλεγμένα αρχεία μονάδων σε επίπεδο συστήματος, τα οποία παρέχονται από εγκατεστημένα πακέτα.

#### <span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Αναζητήστε χρονοδιακόπτες systemd και παροδικές μονάδες

Η διατήρηση παρουσίας μέσω systemd δεν περιορίζεται σε αρχεία `.service`. Ερευνήστε μονάδες `.timer`, μονάδες σε επίπεδο χρήστη και **παροδικές μονάδες** που δημιουργούνται κατά την εκτέλεση.

```bash
# Enumerate timers and inspect referenced services
systemctl list-timers --all
systemctl cat <name>.timer
systemctl cat <name>.service

# Search common system and user paths
find /etc/systemd/system /run/systemd/system /usr/lib/systemd/system -maxdepth 3 \( -name '*.service' -o -name '*.timer' \) -ls
find /home -path '*/.config/systemd/user/*' -type f \( -name '*.service' -o -name '*.timer' \) -ls

# Transient units created via systemd-run often land here
find /run/systemd/transient -maxdepth 2 -type f -ls 2>/dev/null

# Pull execution history for a suspicious unit
journalctl -u <name>.service
journalctl _SYSTEMD_UNIT=<name>.service
```

Οι παροδικές μονάδες είναι εύκολο να παραβλεφθούν, επειδή το `/run/systemd/transient/` είναι **μη μόνιμο**. Αν συλλέγετε ένα ενεργό στιγμιότυπο, αντιγράψτε το πριν από τον τερματισμό.

### <span class="translation-source-anchor" id="kernel-modules"></span>Μονάδες πυρήνα

Οι μονάδες πυρήνα του Linux, τις οποίες το κακόβουλο λογισμικό χρησιμοποιεί συχνά ως στοιχεία rootkit, φορτώνονται κατά την εκκίνηση του συστήματος. Οι κατάλογοι και τα αρχεία που είναι κρίσιμα για αυτές τις μονάδες περιλαμβάνουν:

- **/lib/modules/$(uname -r)**: Περιέχει μονάδες για την έκδοση του πυρήνα που εκτελείται.
- **/etc/modprobe.d**: Περιέχει αρχεία ρυθμίσεων για τον έλεγχο της φόρτωσης μονάδων.
- **/etc/modprobe** και **/etc/modprobe.conf**: Αρχεία καθολικών ρυθμίσεων μονάδων.

### <span class="translation-source-anchor" id="other-autostart-locations"></span>Άλλες θέσεις αυτόματης εκκίνησης

Το Linux χρησιμοποιεί διάφορα αρχεία για την αυτόματη εκτέλεση προγραμμάτων κατά τη σύνδεση του χρήστη, τα οποία ενδέχεται να φιλοξενούν κακόβουλο λογισμικό:

- **/etc/profile.d/**\*, **/etc/profile** και **/etc/bash.bashrc**: Εκτελούνται κατά τη σύνδεση οποιουδήποτε χρήστη.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** και **\~/.config/autostart**: Αρχεία ειδικά για τον χρήστη, τα οποία εκτελούνται κατά τη σύνδεσή του.
- **/etc/rc.local**: Εκτελείται αφού ξεκινήσουν όλες οι υπηρεσίες συστήματος, σηματοδοτώντας την ολοκλήρωση της μετάβασης σε περιβάλλον πολλών χρηστών.

## <span class="translation-source-anchor" id="examine-logs"></span>Εξετάστε τα αρχεία καταγραφής

Για αρχεία καταγραφής συστήματος και ελέγχου ταυτότητας, journald, auditd, ιστορικά εντολών και εφαρμογών, καθώς και ιστορικό συμβάντων USB, χρησιμοποιήστε την [ανάλυση αρχείων καταγραφής Linux](linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Ελέγξτε τους λογαριασμούς χρηστών και τις δραστηριότητες σύνδεσης

Εξετάστε τα _**/etc/passwd**_, _**/etc/shadow**_ και **αρχεία καταγραφής ασφαλείας** για ασυνήθιστα ονόματα ή λογαριασμούς που δημιουργήθηκαν ή χρησιμοποιήθηκαν κοντά χρονικά σε γνωστά περιστατικά μη εξουσιοδοτημένης πρόσβασης. Ελέγξτε επίσης για πιθανές επιθέσεις brute force μέσω sudo.\
Επιπλέον, ελέγξτε αρχεία όπως τα _**/etc/sudoers**_ και _**/etc/groups**_ για απρόσμενα δικαιώματα που έχουν δοθεί σε χρήστες.\
Τέλος, αναζητήστε λογαριασμούς με **χωρίς κωδικούς πρόσβασης** ή με **εύκολα προβλέψιμους** κωδικούς πρόσβασης.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="examine-file-system"></span>Εξέταση συστήματος αρχείων

### <span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Ανάλυση δομών συστήματος αρχείων κατά τη διερεύνηση κακόβουλου λογισμικού

Κατά τη διερεύνηση περιστατικών κακόβουλου λογισμικού, η δομή του συστήματος αρχείων αποτελεί κρίσιμη πηγή πληροφοριών, καθώς αποκαλύπτει τόσο τη χρονική ακολουθία των συμβάντων όσο και το περιεχόμενο του κακόβουλου λογισμικού. Ωστόσο, οι δημιουργοί κακόβουλου λογισμικού αναπτύσσουν τεχνικές που δυσχεραίνουν αυτή την ανάλυση, όπως την τροποποίηση των χρονικών σημάνσεων αρχείων ή την αποφυγή του συστήματος αρχείων για την αποθήκευση δεδομένων.<sup>[[1]](#references)</sup>

Για την αντιμετώπιση αυτών των αντιεγκληματολογικών μεθόδων, είναι απαραίτητο να:

- **Πραγματοποιείτε διεξοδική ανάλυση χρονολογίου** με εργαλεία όπως το **Autopsy** για την οπτικοποίηση χρονολογίων συμβάντων ή το **Sleuth Kit** `mactime` για λεπτομερή δεδομένα χρονολογίου.
- **Διερευνάτε απρόσμενα σενάρια** στη μεταβλητή $PATH του συστήματος, τα οποία ενδέχεται να περιλαμβάνουν σενάρια κελύφους ή PHP που χρησιμοποιούν οι εισβολείς.
- **Εξετάζετε το `/dev` για ασυνήθιστα αρχεία**, καθώς παραδοσιακά περιέχει ειδικά αρχεία, αλλά μπορεί να φιλοξενεί αρχεία που σχετίζονται με κακόβουλο λογισμικό.
- **Αναζητάτε κρυφά αρχεία ή καταλόγους** με ονόματα όπως ".. " (δύο τελείες και κενό) ή "..^G" (δύο τελείες και control-G), τα οποία θα μπορούσαν να αποκρύπτουν κακόβουλο περιεχόμενο.
- **Εντοπίζετε αρχεία setuid root** χρησιμοποιώντας την εντολή: `find / -user root -perm -04000 -print` Αυτή εντοπίζει αρχεία με αυξημένα δικαιώματα, τα οποία θα μπορούσαν να αποτελέσουν αντικείμενο εκμετάλλευσης από εισβολείς.
- **Εξετάζετε τις χρονικές σημάνσεις διαγραφής** στους πίνακες inode για να εντοπίσετε μαζικές διαγραφές αρχείων, που ενδέχεται να υποδηλώνουν την παρουσία rootkit ή trojan.
- **Επιθεωρείτε διαδοχικά inode** για γειτονικά κακόβουλα αρχεία αφού εντοπίσετε ένα, καθώς ενδέχεται να έχουν τοποθετηθεί μαζί.
- **Ελέγχετε τους συνήθεις καταλόγους δυαδικών αρχείων** (_/bin_, _/sbin_) για αρχεία που τροποποιήθηκαν πρόσφατα, καθώς ενδέχεται να έχουν αλλοιωθεί από κακόβουλο λογισμικό.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Σημειώστε ότι ένας **εισβολέας** μπορεί να **τροποποιήσει** τον **χρόνο** ώστε τα **αρχεία να φαίνονται** **νόμιμα**, αλλά δεν **μπορεί** να τροποποιήσει το **inode**. Αν διαπιστώσετε ότι ένα **αρχείο** δείχνει πως δημιουργήθηκε και τροποποιήθηκε την **ίδια στιγμή** με τα υπόλοιπα αρχεία του ίδιου φακέλου, αλλά το **inode** είναι **απροσδόκητα μεγαλύτερο**, τότε **οι χρονικές σημάνσεις αυτού του αρχείου έχουν τροποποιηθεί**.

### <span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Γρήγορη αρχική διαλογή με έμφαση στα inode

Αν υποπτεύεστε αντιεγκληματολογικές ενέργειες, εκτελέστε από νωρίς αυτούς τους ελέγχους με έμφαση στα inode:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Όταν ένα ύποπτο inode βρίσκεται σε εικόνα ή συσκευή συστήματος αρχείων EXT, εξετάστε απευθείας τα μεταδεδομένα του inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Χρήσιμα πεδία:
- **Σύνδεσμοι**: αν είναι `0`, καμία καταχώριση καταλόγου δεν αναφέρεται αυτήν τη στιγμή στο inode.
- **dtime**: χρονική σήμανση διαγραφής που ορίζεται όταν αποσυνδέεται το inode.
- **ctime/mtime**: βοηθά στη συσχέτιση των αλλαγών στα μεταδεδομένα/στο περιεχόμενο με το χρονολόγιο του περιστατικού.

### <span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Δυνατότητες, εκτεταμένα γνωρίσματα και rootkit χώρου χρήστη που βασίζονται σε preload

Η σύγχρονη επιμονή στο Linux συχνά αποφεύγει τα προφανή δυαδικά αρχεία `setuid` και αντ’ αυτού καταχράται τις **δυνατότητες αρχείων**, τα **εκτεταμένα γνωρίσματα** και τον δυναμικό φορτωτή.

```bash
# Enumerate file capabilities (think cap_setuid, cap_sys_admin, cap_dac_override)
getcap -r / 2>/dev/null

# Inspect extended attributes on suspicious binaries and libraries
getfattr -d -m - /path/to/suspicious/file 2>/dev/null

# Global preload hook affecting every dynamically linked binary
cat /etc/ld.so.preload 2>/dev/null
stat /etc/ld.so.preload 2>/dev/null

# If a suspicious library is referenced, inspect its metadata and links
ls -lah /lib /lib64 /usr/lib /usr/lib64 /usr/local/lib 2>/dev/null | grep -E '\\.so(\\.|$)'
ldd /bin/ls
```

Δώστε ιδιαίτερη προσοχή σε βιβλιοθήκες που αναφέρονται από **εγγράψιμες** διαδρομές, όπως `/tmp`, `/dev/shm`, `/var/tmp` ή ασυνήθιστες τοποθεσίες κάτω από το `/usr/local/lib`. Ελέγξτε επίσης για δυαδικά αρχεία με δυνατότητες εκτός της κανονικής ιδιοκτησίας πακέτων και συσχετίστε τα με τα αποτελέσματα επαλήθευσης πακέτων (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Σύγκριση εκδόσεων διαφορετικών συστημάτων αρχείων

### <span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Σύνοψη σύγκρισης εκδόσεων συστήματος αρχείων

Για να συγκρίνουμε εκδόσεις συστήματος αρχείων και να εντοπίσουμε τις αλλαγές, χρησιμοποιούμε απλοποιημένες εντολές `git diff`:<sup>[[2]](#references)</sup>

- **Για να βρείτε νέα αρχεία**, συγκρίνετε δύο καταλόγους:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Για τροποποιημένο περιεχόμενο**, εμφανίστε τις αλλαγές αγνοώντας συγκεκριμένες γραμμές:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Για να εντοπίσετε διαγραμμένα αρχεία**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- Οι **επιλογές φιλτραρίσματος** (`--diff-filter`) βοηθούν να περιορίσετε τα αποτελέσματα σε συγκεκριμένες αλλαγές, όπως προσθήκες (`A`), διαγραφές (`D`) ή τροποποιήσεις (`M`) αρχείων.
  - `A`: Προστιθέμενα αρχεία
  - `C`: Αντιγραμμένα αρχεία
  - `D`: Διαγραμμένα αρχεία
  - `M`: Τροποποιημένα αρχεία
  - `R`: Μετονομασμένα αρχεία
  - `T`: Αλλαγές τύπου (π.χ. από αρχείο σε συμβολικό σύνδεσμο)
  - `U`: Αρχεία χωρίς συγχώνευση
  - `X`: Άγνωστα αρχεία
  - `B`: Κατεστραμμένα αρχεία

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οδηγός επιτόπιας εγκληματολογικής ανάλυσης κακόβουλου λογισμικού για συστήματα Linux: Οδηγοί ψηφιακής εγκληματολογικής ανάλυσης – Κεφάλαιο 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [git diff Documentation – --diff-filter option](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [3] [Red Canary – Διορθώσεις για επιμονή: Πώς το κακόβουλο λογισμικό DripDropper για Linux εξαπλώνεται στο cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [4] [Πείτε γεια στο Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [5] [strace](https://strace.io/)
- [6] [Επέκταση SQLite FTS5](https://www.sqlite.org/fts5.html)
- [7] [eBPFmon: Ένα νέο εργαλείο για την εξερεύνηση και την αλληλεπίδραση με εφαρμογές eBPF](https://redcanary.com/blog/linux-security/ebpfmon/)
- [8] [h3xduck/TripleCross](https://github.com/h3xduck/TripleCross)
- [9] [Rapid7 Labs: Το BPFdoor σε τηλεπικοινωνιακά δίκτυα](https://www.rapid7.com/blog/post/tr-bpfdoor-telecom-networks-sleeper-cells-threat-research-report/)
- [10] [Τεκμηρίωση BPF — Τεκμηρίωση του πυρήνα Linux](https://docs.kernel.org/bpf/)
- [11] [libbpf/bpftool](https://github.com/libbpf/bpftool)

{{#include ../../banners/hacktricks-training.md}}
