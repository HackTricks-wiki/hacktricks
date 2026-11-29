# <span class="translation-source-anchor" id="linux-forensics"></span>Forensics Linux

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="initial-information-gathering"></span>Αρχική συλλογή πληροφοριών

### <span class="translation-source-anchor" id="basic-information"></span>Βασικές πληροφορίες

Πρώτα απ’ όλα, συνιστάται να έχετε ένα **USB** με **γνωστά και αξιόπιστα δυαδικά αρχεία και βιβλιοθήκες** (μπορείτε απλώς να κατεβάσετε το ubuntu και να αντιγράψετε τους φακέλους _/bin_, _/sbin_, _/lib,_ και _/lib64_), έπειτα να προσαρτήσετε το USB και να τροποποιήσετε τις μεταβλητές περιβάλλοντος ώστε να χρησιμοποιούνται αυτά τα δυαδικά αρχεία:

```bash
export PATH=/mnt/usb/bin:/mnt/usb/sbin
export LD_LIBRARY_PATH=/mnt/usb/lib:/mnt/usb/lib64
```

Αφού ρυθμίσετε το σύστημα ώστε να χρησιμοποιεί έμπιστα και γνωστά δυαδικά αρχεία, μπορείτε να ξεκινήσετε **την εξαγωγή ορισμένων βασικών πληροφοριών**:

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

Κατά τη συλλογή των βασικών πληροφοριών, θα πρέπει να ελέγχετε για ασυνήθιστα πράγματα, όπως:

- Οι διεργασίες **root** συνήθως εκτελούνται με χαμηλά PIDS, οπότε αν βρείτε μια διεργασία root με μεγάλο PID, μπορείτε να υποψιαστείτε κάτι
- Ελέγξτε τις **καταχωρισμένες συνδέσεις** χρηστών χωρίς shell μέσα στο `/etc/passwd`
- Ελέγξτε για **hashes κωδικών πρόσβασης** μέσα στο `/etc/shadow` για χρήστες χωρίς shell

### <span class="translation-source-anchor" id="memory-dump"></span>Απόρριψη μνήμης

Για να συλλέξετε τη μνήμη του συστήματος που εκτελείται, συνιστάται να χρησιμοποιήσετε το [**LiME**](https://github.com/504ensicsLabs/LiME).\
Για να το **μεταγλωττίσετε**, πρέπει να χρησιμοποιήσετε τον **ίδιο kernel** που χρησιμοποιεί το μηχάνημα του θύματος.

> [!TIP]
> Να θυμάστε ότι **δεν μπορείτε να εγκαταστήσετε το LiME ή οτιδήποτε άλλο** στο μηχάνημα του θύματος, καθώς αυτό θα επιφέρει αρκετές αλλαγές σε αυτό

Επομένως, αν έχετε μια ίδια έκδοση του Ubuntu, μπορείτε να χρησιμοποιήσετε το `apt-get install lime-forensics-dkms`\
Σε άλλες περιπτώσεις, πρέπει να κατεβάσετε το [**LiME**](https://github.com/504ensicsLabs/LiME) από το GitHub και να το μεταγλωττίσετε με τις σωστές κεφαλίδες kernel. Για να **αποκτήσετε τις ακριβείς κεφαλίδες kernel** του μηχανήματος του θύματος, μπορείτε απλώς να **αντιγράψετε τον κατάλογο** `/lib/modules/<kernel version>` στο μηχάνημά σας και, στη συνέχεια, να **μεταγλωττίσετε** το LiME χρησιμοποιώντας τις κεφαλίδες αυτές:

```bash
make -C /lib/modules/<kernel version>/build M=$PWD
sudo insmod lime.ko "path=/home/sansforensics/Desktop/mem_dump.bin format=lime"
```

Το LiME υποστηρίζει 3 **μορφότυπα**:

- Raw (κάθε τμήμα συνενώνεται με τα υπόλοιπα)
- Padded (όπως το raw, αλλά με μηδενικά στα δεξιά)
- Lime (συνιστώμενο μορφότυπο με μεταδεδομένα

Το LiME μπορεί επίσης να χρησιμοποιηθεί για **αποστολή του dump μέσω δικτύου** αντί για αποθήκευσή του στο σύστημα, χρησιμοποιώντας κάτι όπως: `path=tcp:4444`

### <span class="translation-source-anchor" id="disk-imaging"></span>Απεικόνιση δίσκου

#### <span class="translation-source-anchor" id="shutting-down"></span>Τερματισμός λειτουργίας

Πρώτα απ’ όλα, θα χρειαστεί να **τερματίσετε τη λειτουργία του συστήματος**. Αυτό δεν είναι πάντα εφικτό, καθώς μερικές φορές το σύστημα μπορεί να είναι διακομιστής παραγωγής, του οποίου η λειτουργία η εταιρεία δεν μπορεί να διακόψει.\
Υπάρχουν **2 τρόποι** τερματισμού λειτουργίας του συστήματος: ένας **κανονικός τερματισμός** και ένας τερματισμός με **«βγάλσιμο του φις»**. Ο πρώτος θα επιτρέψει στις **διεργασίες να τερματιστούν κανονικά** και στο **σύστημα αρχείων** να **συγχρονιστεί**, αλλά θα δώσει επίσης την ευκαιρία στο πιθανό **κακόβουλο λογισμικό** να **καταστρέψει στοιχεία**. Η προσέγγιση «βγάλτε το φις» ενδέχεται να προκαλέσει **κάποια απώλεια πληροφοριών** (δεν πρόκειται να χαθούν πολλές πληροφορίες, καθώς έχουμε ήδη δημιουργήσει ένα είδωλο της μνήμης) και το **κακόβουλο λογισμικό δεν θα έχει καμία ευκαιρία** να κάνει οτιδήποτε σχετικά με αυτό. Επομένως, αν **υποψιάζεστε** ότι μπορεί να υπάρχει **κακόβουλο λογισμικό**, απλώς εκτελέστε την **εντολή** **`sync`** στο σύστημα και βγάλτε το φις.

#### <span class="translation-source-anchor" id="λήψη-image-του-disk"></span><span class="translation-source-anchor" id="taking-an-image-of-the-disk"></span>Λήψη ειδώλου του δίσκου

Είναι σημαντικό να σημειωθεί ότι **πριν συνδέσετε τον υπολογιστή σας με οτιδήποτε σχετίζεται με την υπόθεση**, πρέπει να βεβαιωθείτε ότι θα **προσαρτηθεί μόνο για ανάγνωση**, ώστε να αποφύγετε την τροποποίηση οποιασδήποτε πληροφορίας.

```bash
#Create a raw copy of the disk
dd if=<subject device> of=<image file> bs=512

#Raw copy with hashes along the way (more secure as it checks hashes while it's copying the data)
dcfldd if=<subject device> of=<image file> bs=512 hash=<algorithm> hashwindow=<chunk size> hashlog=<hash file>
dcfldd if=/dev/sdc of=/media/usb/pc.image hash=sha256 hashwindow=1M hashlog=/media/usb/pc.hashes
```

### <span class="translation-source-anchor" id="προανάλυση-εικόνας-δίσκου"></span><span class="translation-source-anchor" id="disk-image-pre-analysis"></span>Προανάλυση ειδώλου δίσκου

Δημιουργία ειδώλου δίσκου χωρίς περισσότερα δεδομένα.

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

## <span class="translation-source-anchor" id="αναζήτηση-γνωστού-malware"></span><span class="translation-source-anchor" id="search-for-known-malware"></span>Αναζήτηση γνωστού κακόβουλου λογισμικού

### <span class="translation-source-anchor" id="modified-system-files"></span>Τροποποιημένα αρχεία συστήματος

Το Linux προσφέρει εργαλεία για τη διασφάλιση της ακεραιότητας των στοιχείων του συστήματος, κάτι κρίσιμο για τον εντοπισμό δυνητικά προβληματικών αρχείων.<sup>[[1]](#references)</sup>

- **Συστήματα βασισμένα στο RedHat**: Χρησιμοποιήστε το `rpm -Va` για έναν ολοκληρωμένο έλεγχο.
- **Συστήματα βασισμένα στο Debian**: Χρησιμοποιήστε το `dpkg --verify` για έναν αρχικό έλεγχο και στη συνέχεια το `debsums | grep -v "OK$"` (αφού εγκαταστήσετε το `debsums` με `apt-get install debsums`) για να εντοπίσετε τυχόν προβλήματα.

### <span class="translation-source-anchor" id="ανιχνευτές-malwarerootkit"></span><span class="translation-source-anchor" id="malwarerootkit-detectors"></span>Ανιχνευτές κακόβουλου λογισμικού/Rootkit

Διαβάστε την παρακάτω σελίδα για να μάθετε σχετικά με εργαλεία που μπορούν να βοηθήσουν στον εντοπισμό κακόβουλου λογισμικού:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="search-installed-programs"></span>Αναζήτηση εγκατεστημένων προγραμμάτων

Για να αναζητήσετε αποτελεσματικά εγκατεστημένα προγράμματα τόσο σε συστήματα Debian όσο και σε συστήματα RedHat, εξετάστε το ενδεχόμενο να αξιοποιήσετε αρχεία καταγραφής συστήματος και βάσεις δεδομένων παράλληλα με μη αυτόματους ελέγχους σε συνηθισμένους καταλόγους.<sup>[[1]](#references)</sup>

- Για το Debian, εξετάστε τα _**`/var/lib/dpkg/status`**_ και _**`/var/log/dpkg.log`**_ για να αντλήσετε λεπτομέρειες σχετικά με τις εγκαταστάσεις πακέτων, χρησιμοποιώντας το `grep` για να φιλτράρετε συγκεκριμένες πληροφορίες.
- Οι χρήστες RedHat μπορούν να αναζητήσουν στη βάση δεδομένων RPM με την εντολή `rpm -qa --root=/mntpath/var/lib/rpm` για να εμφανίσουν τα εγκατεστημένα πακέτα.

Για να εντοπίσετε λογισμικό που εγκαταστάθηκε μη αυτόματα ή εκτός αυτών των διαχειριστών πακέτων, εξερευνήστε καταλόγους όπως οι _**`/usr/local`**_, _**`/opt`**_, _**`/usr/sbin`**_, _**`/usr/bin`**_, _**`/bin`**_ και _**`/sbin`**_. Συνδυάστε τις καταχωρίσεις καταλόγων με εντολές ειδικές για το σύστημα, ώστε να εντοπίσετε εκτελέσιμα αρχεία που δεν σχετίζονται με γνωστά πακέτα και να βελτιώσετε την αναζήτησή σας για όλα τα εγκατεστημένα προγράμματα.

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

## <span class="translation-source-anchor" id="ανάκτηση-διαγραμμένων-εκτελούμενων-binaries"></span><span class="translation-source-anchor" id="recover-deleted-running-binaries"></span>Ανάκτηση διαγραμμένων εκτελούμενων δυαδικών αρχείων

Φανταστείτε μια διεργασία που εκτελέστηκε από το /tmp/exec και στη συνέχεια διαγράφηκε. Είναι δυνατό να την εξαγάγετε.

```bash
cd /proc/3746/ #PID with the exec file deleted
head -1 maps #Get address of the file. It was 08048000-08049000
dd if=mem bs=1 skip=08048000 count=1000 of=/tmp/exec2 #Recorver it
```

## <span class="translation-source-anchor" id="triage-καταγραφής-syscall-με-sqlite-και-fts5"></span><span class="translation-source-anchor" id="syscall-trace-triage-with-sqlite-and-fts5"></span>Διαλογή ιχνών syscall με SQLite και FTS5

Όταν μια διεργασία εξακολουθεί να εκτελείται ή μπορεί να εκτελεστεί ξανά σε ένα εργαστήριο, το **`strace`** μπορεί να παρέχει γρήγορα ένα ίχνος συμπεριφοράς, χωρίς να χρειάζονται modules πυρήνα ή πλήρη τηλεμετρία EDR. Για μεγάλα ίχνη, αποφύγετε να διαβάζετε απευθείας το ακατέργαστο αρχείο καταγραφής ή να το επικολλάτε σε ένα LLM: αποθηκεύστε το σε μια βάση δεδομένων **SQLite** και υποβάλετε ερωτήματα μόνο για το ελάχιστο υποσύνολο που χρειάζεστε.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

> [!WARNING]
> Η σύνδεση του `strace` αλλάζει τον χρονισμό της διεργασίας και μπορεί να επηρεάσει συνθήκες ανταγωνισμού ή άλλα εύθραυστα σφάλματα. Όπου είναι δυνατό, προτιμήστε να αναπαράγετε το πρόβλημα σε αντίγραφο/σύστημα εργαστηρίου.

### <span class="translation-source-anchor" id="capture"></span>Καταγραφή

Για μια νέα διεργασία:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log <command>
```

Για μια ενεργή διεργασία:

```bash
strace -ff -ttt -yy -s 4096 -o /tmp/trace.log -p <PID>
```

Χρήσιμες επιλογές:

- `-ff`: ακολουθεί τις διακλαδώσεις/τα νήματα και διατηρεί εξόδους ανά διεργασία
- `-ttt`: χρονοσφραγίδες epoch για εύκολη συσχέτιση στη χρονογραμμή
- `-yy`: αντιστοιχίζει τους περιγραφείς αρχείων σε διαδρομές/υποδοχές υποστήριξης, όταν είναι δυνατό
- `-s 4096`: αποτρέπει την περικοπή μεγάλων διαδρομών και ορισμάτων buffer

### <span class="translation-source-anchor" id="normalize"></span>Κανονικοποίηση

Ένα πρακτικό σχήμα έχει μία γραμμή ανά κλήση συστήματος και μία γραμμή ανά όρισμα:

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

Αυτό αποφεύγει την προσπάθεια ισοπέδωσης ετερογενών γραμμών syscall σε έναν ενιαίο, ευρύ πίνακα και διατηρεί τις συνενώσεις προβλέψιμες κατά τη διαλογή.

### <span class="translation-source-anchor" id="ευρετηρίαση-text-heavy-arguments-με-fts5"></span><span class="translation-source-anchor" id="index-text-heavy-arguments-with-fts5"></span>Δημιουργία ευρετηρίου για ορίσματα με πολύ κείμενο μέσω FTS5

Η αφελής αναζήτηση διαδρομών με `LIKE "%...%"` γίνεται πολύ αργή σε μεγάλα ίχνη. Δημιουργήστε ένα ευρετήριο FTS5 για το κείμενο των ορισμάτων και κάντε αναζήτηση σε αυτό:

```sql
CREATE VIRTUAL TABLE syscall_args_fts
USING fts5(raw, content='syscall_args', content_rowid='id');

INSERT INTO syscall_args_fts(rowid, raw)
SELECT id, raw FROM syscall_args;
```

Παράδειγμα: ανακτήστε τη δραστηριότητα αρχείων στο `/tmp` χωρίς να σαρώσετε κάθε γραμμή:

```sql
SELECT s.timestamp, s.pid, s.name, a.position, a.raw
FROM syscall_args_fts f
JOIN syscall_args a ON a.id = f.rowid
JOIN syscalls s ON s.id = a.syscall_id
WHERE syscall_args_fts MATCH 'tmp'
  AND s.name IN ('openat', 'stat', 'lstat', 'rename', 'unlink', 'execve')
ORDER BY s.timestamp;
```

### <span class="translation-source-anchor" id="έρευνες-υψηλού-σήματος"></span><span class="translation-source-anchor" id="high-signal-investigations"></span>Διερευνήσεις υψηλής αξίας

- **Υφαρπαγή του PATH / πλαστό sudo**: αναζητήστε εγγραφές και δραστηριότητα `chmod`/`rename` στον κατάλογο `~/.local/bin/` και, στη συνέχεια, συσχετίστε τις με μεταγενέστερες κλήσεις `execve` για ονόματα που φαίνονται προνομιούχα, όπως το `sudo`.
- **TOCTOU σε προσωρινά αρχεία**: ακολουθήστε την ίδια διαδρομή `/tmp/...` στις κλήσεις `stat`, `access`, `openat`, `rename`, `unlink`, `link`, `symlink` και `execve`, για να εντοπίσετε κενά μεταξύ ελέγχου και χρήσης.
- **Βασική αιτία κατάρρευσης**: συσχετίστε την κλήση `mmap` ενός αρχείου με εγγραφές ή περικοπή του ίδιου inode/της ίδιας διαδρομής από άλλη διεργασία και, στη συνέχεια, εξετάστε την ακολουθία σημάτων/εξόδου για `SIGBUS`.
- **Ανάκτηση προορισμού δικτύου**: φιλτράρετε τις κλήσεις `connect`, `sendto`, `sendmsg`, `recvfrom` και τα ορίσματα που σχετίζονται με sockets, ώστε να εξαγάγετε IP και θύρες ομότιμων κόμβων.

### <span class="translation-source-anchor" id="ανάλυση-trace-με-τη-βοήθεια-llm"></span><span class="translation-source-anchor" id="llm-assisted-trace-analysis"></span>Ανάλυση ίχνους με τη βοήθεια LLM

Αν θέλετε τη βοήθεια ενός LLM, εκθέστε έναν χειριστή SQLite **μόνο για ανάγνωση** και δώστε του ολόκληρο το σχήμα. Αφήστε το να εκτελεί ακατέργαστα ερωτήματα SQL αντί να περνάτε τη βάση δεδομένων μέσα από στενές βοηθητικές συναρτήσεις. Αυτό συνήθως λειτουργεί καλύτερα για συνενώσεις, χρονική συσχέτιση και αναζητήσεις FTS.

Πρακτικοί κανόνες:

- Διατηρήστε τη βάση δεδομένων μόνο για ανάγνωση, για παράδειγμα με `sqlite3 'file:trace.db?mode=ro'`.
- Δώστε στο μοντέλο παραδείγματα έγκυρων ερωτημάτων `JOIN` και `FTS5 MATCH`.
- **Μην** επικολλάτε ακατέργαστα αρχεία καταγραφής `strace` πολλών GB στην προτροπή.
- Κάντε συγκεκριμένες ερωτήσεις, όπως:
  - «Κατάγραψε τα μόνιμα αρχεία που έγραψε αυτό το πρόγραμμα.»
  - «Δημιούργησε ή αντικατέστησε εκτελέσιμα αρχεία σε καταλόγους PATH που ελέγχονται από τον χρήστη;»
  - «Εξήγησε γιατί αυτό το ίχνος καταλήγει σε SIGBUS.»

## <span class="translation-source-anchor" id="έλεγχος-τοποθεσιών-autostart"></span><span class="translation-source-anchor" id="inspect-autostart-locations"></span>Επιθεώρηση θέσεων αυτόματης εκκίνησης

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

#### <span class="translation-source-anchor" id="hunt-κατάχρηση-των-cronanacron-μέσω-του-0anacron-και-ύποπτων-stubs"></span><span class="translation-source-anchor" id="hunt-cronanacron-abuse-via-0anacron-and-suspicious-stubs"></span>Αναζήτηση: Κατάχρηση Cron/Anacron μέσω του 0anacron και ύποπτων stubs
Οι επιτιθέμενοι συχνά τροποποιούν το stub 0anacron που υπάρχει σε κάθε κατάλογο /etc/cron.*/ για να διασφαλίσουν την περιοδική εκτέλεση.<sup>[[4]](#references)</sup>

```bash
# List 0anacron files and their timestamps/sizes
for d in /etc/cron.*; do [ -f "$d/0anacron" ] && stat -c '%n %y %s' "$d/0anacron"; done

# Look for obvious execution of shells or downloaders embedded in cron stubs
grep -R --line-number -E 'curl|wget|/bin/sh|python|bash -c' /etc/cron.*/* 2>/dev/null
```

#### <span class="translation-source-anchor" id="hunt-rollback-του-ssh-hardening-και-backdoor-shells"></span><span class="translation-source-anchor" id="hunt-ssh-hardening-rollback-and-backdoor-shells"></span>Αναζήτηση: Αναίρεση της σκλήρυνσης SSH και κελύφη κερκόπορτας
Οι αλλαγές στο sshd_config και στα κελύφη λογαριασμών συστήματος είναι συνηθισμένες ενέργειες μετά την εκμετάλλευση για τη διατήρηση της πρόσβασης.<sup>[[4]](#references)</sup>

```bash
# Root login enablement (flag "yes" or lax values)
grep -E '^\s*PermitRootLogin' /etc/ssh/sshd_config

# System accounts with interactive shells (e.g., games → /bin/sh)
awk -F: '($7 ~ /bin\/(sh|bash|zsh)/ && $1 ~ /^(games|lp|sync|shutdown|halt|mail|operator)$/) {print}' /etc/passwd
```

#### <span class="translation-source-anchor" id="hunt-δείκτες-cloud-c2-dropboxcloudflare-tunnel"></span><span class="translation-source-anchor" id="hunt-cloud-c2-markers-dropboxcloudflare-tunnel"></span>Αναζήτηση: δείκτες Cloud C2 (Dropbox/Cloudflare Tunnel)
- Τα beacons του Dropbox API χρησιμοποιούν συνήθως τα api.dropboxapi.com ή content.dropboxapi.com μέσω HTTPS με tokens Authorization: Bearer.
  - Αναζητήστε σε proxy/Zeek/NetFlow μη αναμενόμενη εξερχόμενη κίνηση Dropbox από διακομιστές.
- Το Cloudflare Tunnel (`cloudflared`) παρέχει εφεδρικό C2 μέσω εξερχόμενης θύρας 443.<sup>[[4]](#references)</sup>

```bash
ps aux | grep -E '[c]loudflared|trycloudflare'
systemctl list-units | grep -i cloudflared
```

### <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

Διαδρομές στις οποίες μπορεί να εγκατασταθεί κακόβουλο λογισμικό ως υπηρεσία:

- **/etc/inittab**: Καλεί σενάρια αρχικοποίησης όπως το rc.sysinit, τα οποία κατευθύνουν σε περαιτέρω σενάρια εκκίνησης.
- **/etc/rc.d/** και **/etc/rc.boot/**: Περιέχουν σενάρια για την εκκίνηση υπηρεσιών, με το δεύτερο να υπάρχει σε παλαιότερες εκδόσεις του Linux.
- **/etc/init.d/**: Χρησιμοποιείται σε ορισμένες εκδόσεις Linux, όπως το Debian, για την αποθήκευση σεναρίων εκκίνησης.
- Οι υπηρεσίες μπορούν επίσης να ενεργοποιηθούν μέσω των **/etc/inetd.conf** ή **/etc/xinetd/**, ανάλογα με την παραλλαγή του Linux.
- **/etc/systemd/system**: Ένας κατάλογος για σενάρια του διαχειριστή συστήματος και υπηρεσιών.
- **/etc/systemd/system/multi-user.target.wants/**: Περιέχει συνδέσμους προς υπηρεσίες που πρέπει να εκκινούνται σε επίπεδο εκτέλεσης πολλών χρηστών.
- **/usr/local/etc/rc.d/**: Για προσαρμοσμένες υπηρεσίες ή υπηρεσίες τρίτων.
- **\~/.config/autostart/**: Για εφαρμογές αυτόματης εκκίνησης που αφορούν συγκεκριμένους χρήστες και μπορεί να αποτελέσει κρυψώνα για κακόβουλο λογισμικό που στοχεύει χρήστες.
- **/lib/systemd/system/**: Αρχεία μονάδων προεπιλογής για όλο το σύστημα, τα οποία παρέχονται από εγκατεστημένα πακέτα.

#### <span class="translation-source-anchor" id="αναζήτηση-systemd-timers-και-transient-units"></span><span class="translation-source-anchor" id="hunt-systemd-timers-and-transient-units"></span>Έρευνα: Χρονοδιακόπτες systemd και παροδικές μονάδες

Η διατήρηση πρόσβασης μέσω systemd δεν περιορίζεται στα αρχεία `.service`. Ερευνήστε μονάδες `.timer`, μονάδες επιπέδου χρήστη και **παροδικές μονάδες** που δημιουργούνται κατά τον χρόνο εκτέλεσης.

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

Οι μονάδες προσωρινής διάρκειας είναι εύκολο να παραβλεφθούν, επειδή το `/run/systemd/transient/` είναι **μη μόνιμο**. Αν συλλέγετε μια ζωντανή εικόνα, αντιγράψτε το πριν από τον τερματισμό λειτουργίας.

### <span class="translation-source-anchor" id="kernel-modules"></span>Μονάδες πυρήνα

Οι μονάδες του πυρήνα Linux, που χρησιμοποιούνται συχνά από κακόβουλο λογισμικό ως στοιχεία rootkit, φορτώνονται κατά την εκκίνηση του συστήματος. Οι κατάλογοι και τα αρχεία που είναι κρίσιμα για αυτές τις μονάδες περιλαμβάνουν:

- **/lib/modules/$(uname -r)**: Περιέχει μονάδες για την έκδοση του πυρήνα που εκτελείται.
- **/etc/modprobe.d**: Περιέχει αρχεία ρυθμίσεων για τον έλεγχο της φόρτωσης μονάδων.
- **/etc/modprobe** και **/etc/modprobe.conf**: Αρχεία για καθολικές ρυθμίσεις μονάδων.

### <span class="translation-source-anchor" id="άλλες-τοποθεσίες-autostart"></span><span class="translation-source-anchor" id="other-autostart-locations"></span>Άλλες τοποθεσίες αυτόματης εκκίνησης

Το Linux χρησιμοποιεί διάφορα αρχεία για την αυτόματη εκτέλεση προγραμμάτων κατά τη σύνδεση χρήστη, τα οποία ενδέχεται να φιλοξενούν κακόβουλο λογισμικό:

- **/etc/profile.d/**\*, **/etc/profile** και **/etc/bash.bashrc**: Εκτελούνται κατά τη σύνδεση οποιουδήποτε χρήστη.
- **\~/.bashrc**, **\~/.bash_profile**, **\~/.profile** και **\~/.config/autostart**: Αρχεία συγκεκριμένα για κάθε χρήστη, τα οποία εκτελούνται κατά τη σύνδεσή του.
- **/etc/rc.local**: Εκτελείται αφού ξεκινήσουν όλες οι υπηρεσίες του συστήματος, σηματοδοτώντας το τέλος της μετάβασης σε περιβάλλον πολλών χρηστών.

## <span class="translation-source-anchor" id="εξέταση-logs"></span><span class="translation-source-anchor" id="examine-logs"></span>Εξέταση αρχείων καταγραφής

Τα συστήματα Linux καταγράφουν τις δραστηριότητες των χρηστών και τα συμβάντα του συστήματος μέσω διαφόρων αρχείων καταγραφής. Αυτά τα αρχεία είναι καθοριστικά για τον εντοπισμό μη εξουσιοδοτημένης πρόσβασης, μολύνσεων από κακόβουλο λογισμικό και άλλων περιστατικών ασφαλείας.<sup>[[2]](#references)</sup> Τα βασικά αρχεία καταγραφής περιλαμβάνουν:

- **/var/log/syslog** (Debian) ή **/var/log/messages** (RedHat): Καταγράφουν μηνύματα και δραστηριότητες σε επίπεδο συστήματος.
- **/var/log/auth.log** (Debian) ή **/var/log/secure** (RedHat): Καταγράφουν απόπειρες ελέγχου ταυτότητας και επιτυχημένες και αποτυχημένες συνδέσεις.
  - Χρησιμοποιήστε το `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` για να φιλτράρετε σχετικά συμβάντα ελέγχου ταυτότητας.
- **/var/log/boot.log**: Περιέχει μηνύματα εκκίνησης του συστήματος.
- **/var/log/maillog** ή **/var/log/mail.log**: Καταγράφουν δραστηριότητες του διακομιστή email και είναι χρήσιμα για την παρακολούθηση υπηρεσιών που σχετίζονται με το email.
- **/var/log/kern.log**: Αποθηκεύει μηνύματα του πυρήνα, συμπεριλαμβανομένων σφαλμάτων και προειδοποιήσεων.
- **/var/log/dmesg**: Περιέχει μηνύματα προγραμμάτων οδήγησης συσκευών.
- **/var/log/faillog**: Καταγράφει αποτυχημένες απόπειρες σύνδεσης, διευκολύνοντας τη διερεύνηση παραβιάσεων ασφαλείας.
- **/var/log/cron**: Καταγράφει τις εκτελέσεις εργασιών cron.
- **/var/log/daemon.log**: Παρακολουθεί τις δραστηριότητες υπηρεσιών παρασκηνίου.
- **/var/log/btmp**: Καταγράφει αποτυχημένες απόπειρες σύνδεσης.
- **/var/log/httpd/**: Περιέχει αρχεία καταγραφής σφαλμάτων και πρόσβασης του Apache HTTPD.
- **/var/log/mysqld.log** ή **/var/log/mysql.log**: Καταγράφουν δραστηριότητες της βάσης δεδομένων MySQL.
- **/var/log/xferlog**: Καταγράφει μεταφορές αρχείων FTP.
- **/var/log/**: Ελέγχετε πάντα για μη αναμενόμενα αρχεία καταγραφής εδώ.

> [!TIP]
> Τα αρχεία καταγραφής συστήματος και τα υποσυστήματα ελέγχου του Linux ενδέχεται να είναι απενεργοποιημένα ή διαγραμμένα σε περίπτωση εισβολής ή περιστατικού κακόβουλου λογισμικού. Επειδή τα αρχεία καταγραφής σε συστήματα Linux περιέχουν γενικά μερικές από τις πιο χρήσιμες πληροφορίες σχετικά με κακόβουλες δραστηριότητες, οι εισβολείς τα διαγράφουν συστηματικά. Επομένως, κατά την εξέταση των διαθέσιμων αρχείων καταγραφής, είναι σημαντικό να αναζητάτε κενά ή εγγραφές εκτός χρονικής σειράς που ενδέχεται να υποδεικνύουν διαγραφή ή αλλοίωση.

### <span class="translation-source-anchor" id="triage-του-journald-journalctl"></span><span class="translation-source-anchor" id="journald-triage-journalctl"></span>Αρχική διαλογή του Journald (`journalctl`)

Σε σύγχρονους κεντρικούς υπολογιστές Linux, το **systemd journal** είναι συνήθως η σημαντικότερη πηγή για **εκτέλεση υπηρεσιών**, **συμβάντα ελέγχου ταυτότητας**, **λειτουργίες πακέτων** και **μηνύματα πυρήνα/χώρου χρήστη**. Κατά τη ζωντανή απόκριση, προσπαθήστε να διατηρήσετε τόσο το **μόνιμο** journal (`/var/log/journal/`) όσο και το **εκτελούμενο** journal (`/run/log/journal/`), επειδή η δραστηριότητα επιτιθέμενων μικρής διάρκειας μπορεί να υπάρχει μόνο στο δεύτερο.<sup>[[5]](#references)</sup>

```bash
# List available boots and pivot around the suspicious one
journalctl --list-boots
journalctl -b -1

# Review a mounted image or copied journal directory offline
journalctl --directory /mnt/image/var/log/journal --list-boots
journalctl --directory /mnt/image/var/log/journal -b -1

# Inspect a single journal file and check integrity/corruption
journalctl --file system.journal --header
journalctl --file system.journal --verify

# High-signal filters
journalctl -u ssh.service
journalctl _SYSTEMD_UNIT=cron.service
journalctl _UID=0
journalctl _EXE=/usr/sbin/useradd
```

Χρήσιμα πεδία journal για την αρχική αξιολόγηση περιλαμβάνουν τα `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` και `MESSAGE`. Αν το journald είχε ρυθμιστεί χωρίς μόνιμη αποθήκευση, αναμένετε να υπάρχουν μόνο πρόσφατα δεδομένα στο `/run/log/journal/`.

### <span class="translation-source-anchor" id="triage-του-audit-framework-auditd"></span><span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Αρχική αξιολόγηση του πλαισίου ελέγχου (`auditd`)

Αν το `auditd` είναι ενεργοποιημένο, προτιμήστε το όποτε χρειάζεστε **απόδοση ενεργειών σε διεργασίες** για αλλαγές αρχείων, εκτέλεση εντολών, δραστηριότητα σύνδεσης ή εγκατάσταση πακέτων.<sup>[[6]](#references)</sup>

```bash
# Fast summaries
aureport --start today --summary -i
aureport --start today --login --failed -i
aureport --start today --executable -i

# Search raw events
ausearch --start today -m EXECVE -i
ausearch --start today -ua 1000 -m USER_CMD,EXECVE -i
ausearch --start today -m SERVICE_START,SERVICE_STOP -i

# Software installation/update events (especially useful on RHEL-like systems)
ausearch -m SOFTWARE_UPDATE -i
```

Όταν οι κανόνες είχαν αναπτυχθεί με κλειδιά, χρησιμοποιήστε τα ως σημείο εκκίνησης αντί να κάνετε grep στα ακατέργαστα αρχεία καταγραφής:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

**Το Linux διατηρεί ιστορικό εντολών για κάθε χρήστη**, αποθηκευμένο στα:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_history

Επιπλέον, η εντολή `last -Faiwx` παρέχει μια λίστα με τις συνδέσεις χρηστών. Ελέγξτε τη για άγνωστες ή απρόσμενες συνδέσεις.

Ελέγξτε αρχεία που μπορούν να παραχωρήσουν επιπλέον προνόμια:

- Ελέγξτε το `/etc/sudoers` για μη αναμενόμενα προνόμια χρηστών που ενδέχεται να έχουν παραχωρηθεί.
- Ελέγξτε το `/etc/sudoers.d/` για μη αναμενόμενα προνόμια χρηστών που ενδέχεται να έχουν παραχωρηθεί.
- Εξετάστε το `/etc/groups` για να εντοπίσετε ασυνήθιστες συμμετοχές σε ομάδες ή δικαιώματα.
- Εξετάστε το `/etc/passwd` για να εντοπίσετε ασυνήθιστες συμμετοχές σε ομάδες ή δικαιώματα.

Ορισμένες εφαρμογές δημιουργούν επίσης τα δικά τους αρχεία καταγραφής:

- **SSH**: Εξετάστε τα _\~/.ssh/authorized_keys_ και _\~/.ssh/known_hosts_ για μη εξουσιοδοτημένες απομακρυσμένες συνδέσεις.
- **Gnome Desktop**: Ελέγξτε το _\~/.recently-used.xbel_ για αρχεία στα οποία έγινε πρόσφατη πρόσβαση μέσω εφαρμογών Gnome.
- **Firefox/Chrome**: Ελέγξτε το ιστορικό περιήγησης και τις λήψεις στα _\~/.mozilla/firefox_ ή _\~/.config/google-chrome_ για ύποπτες δραστηριότητες.
- **VIM**: Ελέγξτε το _\~/.viminfo_ για λεπτομέρειες χρήσης, όπως διαδρομές αρχείων στα οποία έγινε πρόσβαση και ιστορικό αναζητήσεων.
- **Open Office**: Ελέγξτε την πρόσφατη πρόσβαση σε έγγραφα, η οποία μπορεί να υποδεικνύει παραβιασμένα αρχεία.
- **FTP/SFTP**: Ελέγξτε τα αρχεία καταγραφής στα _\~/.ftp_history_ ή _\~/.sftp_history_ για μεταφορές αρχείων που ενδέχεται να μην είναι εξουσιοδοτημένες.
- **MySQL**: Ερευνήστε το _\~/.mysql_history_ για ερωτήματα MySQL που εκτελέστηκαν, τα οποία ενδέχεται να αποκαλύψουν μη εξουσιοδοτημένες δραστηριότητες βάσεων δεδομένων.
- **Less**: Αναλύστε το _\~/.lesshst_ για το ιστορικό χρήσης, συμπεριλαμβανομένων των αρχείων που προβλήθηκαν και των εντολών που εκτελέστηκαν.
- **Git**: Εξετάστε το _\~/.gitconfig_ και το έργο _.git/logs_ για αλλαγές σε αποθετήρια.

### <span class="translation-source-anchor" id="usb-logs"></span>Αρχεία καταγραφής USB

Το [**usbrip**](https://github.com/snovvcrash/usbrip) είναι ένα μικρό λογισμικό γραμμένο εξ ολοκλήρου σε Python 3, το οποίο αναλύει αρχεία καταγραφής Linux (`/var/log/syslog*` ή `/var/log/messages*`, ανάλογα με τη διανομή) για να δημιουργήσει πίνακες ιστορικού συμβάντων USB.

Είναι χρήσιμο να **γνωρίζετε όλες τις συσκευές USB που έχουν χρησιμοποιηθεί**, και θα είναι ακόμη πιο χρήσιμο αν έχετε μια εξουσιοδοτημένη λίστα συσκευών USB, ώστε να εντοπίσετε «συμβάντα παραβίασης» (τη χρήση συσκευών USB που δεν περιλαμβάνονται σε αυτήν τη λίστα).

### <span class="translation-source-anchor" id="installation"></span>Εγκατάσταση

```bash
pip3 install usbrip
usbrip ids download #Download USB ID database
```

### <span class="translation-source-anchor" id="examples"></span>Παραδείγματα

```bash
usbrip events history #Get USB history of your curent linux machine
usbrip events history --pid 0002 --vid 0e0f --user kali #Search by pid OR vid OR user
#Search for vid and/or pid
usbrip ids download #Downlaod database
usbrip ids search --pid 0002 --vid 0e0f #Search for pid AND vid
```

Περισσότερα παραδείγματα και πληροφορίες στο github: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="review-user-accounts-and-logon-activities"></span>Έλεγχος λογαριασμών χρηστών και δραστηριοτήτων σύνδεσης

Εξετάστε τα _**/etc/passwd**_, _**/etc/shadow**_ και τα **αρχεία καταγραφής ασφαλείας** για ασυνήθιστα ονόματα ή λογαριασμούς που δημιουργήθηκαν ή/και χρησιμοποιήθηκαν κοντά χρονικά σε γνωστά μη εξουσιοδοτημένα συμβάντα. Επίσης, ελέγξτε για πιθανές επιθέσεις brute-force μέσω sudo.\
Επιπλέον, ελέγξτε αρχεία όπως τα _**/etc/sudoers**_ και _**/etc/groups**_ για απροσδόκητα δικαιώματα που έχουν παραχωρηθεί σε χρήστες.\
Τέλος, αναζητήστε λογαριασμούς **χωρίς κωδικούς πρόσβασης** ή με **εύκολα μαντεύσιμους** κωδικούς πρόσβασης.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="εξέταση-του-file-system"></span><span class="translation-source-anchor" id="examine-file-system"></span>Εξέταση συστήματος αρχείων

### <span class="translation-source-anchor" id="ανάλυση-δομών-file-system-σε-malware-investigation"></span><span class="translation-source-anchor" id="analyzing-file-system-structures-in-malware-investigation"></span>Ανάλυση δομών συστήματος αρχείων σε έρευνες περιστατικών malware

Κατά τη διερεύνηση περιστατικών malware, η δομή του συστήματος αρχείων αποτελεί κρίσιμη πηγή πληροφοριών, καθώς αποκαλύπτει τόσο τη σειρά των συμβάντων όσο και το περιεχόμενο του malware. Ωστόσο, οι δημιουργοί malware αναπτύσσουν τεχνικές για να δυσχεραίνουν αυτήν την ανάλυση, όπως η τροποποίηση των χρονικών σημάνσεων αρχείων ή η αποφυγή χρήσης του συστήματος αρχείων για την αποθήκευση δεδομένων.<sup>[[1]](#references)</sup>

Για την αντιμετώπιση αυτών των anti-forensic μεθόδων, είναι απαραίτητο να:

- **Πραγματοποιήσετε ενδελεχή ανάλυση χρονολογίου** χρησιμοποιώντας εργαλεία όπως το **Autopsy** για την οπτικοποίηση των χρονολογίων συμβάντων ή το `mactime` του **Sleuth Kit** για λεπτομερή δεδομένα χρονολογίου.
- **Διερευνήσετε απροσδόκητα scripts** στο $PATH του συστήματος, τα οποία ενδέχεται να περιλαμβάνουν shell ή PHP scripts που χρησιμοποιούν οι εισβολείς.
- **Εξετάσετε το `/dev` για ασυνήθιστα αρχεία**, καθώς παραδοσιακά περιέχει ειδικά αρχεία, αλλά ενδέχεται να φιλοξενεί αρχεία που σχετίζονται με malware.
- **Αναζητήσετε κρυφά αρχεία ή καταλόγους** με ονόματα όπως ".. " (τελεία τελεία κενό) ή "..^G" (τελεία τελεία control-G), τα οποία θα μπορούσαν να αποκρύπτουν κακόβουλο περιεχόμενο.
- **Εντοπίσετε αρχεία setuid root** χρησιμοποιώντας την εντολή: `find / -user root -perm -04000 -print` Αυτή εντοπίζει αρχεία με αυξημένα δικαιώματα, τα οποία θα μπορούσαν να αξιοποιηθούν καταχρηστικά από εισβολείς.
- **Εξετάσετε τις χρονικές σημάνσεις διαγραφής** στους πίνακες inode για να εντοπίσετε μαζικές διαγραφές αρχείων, οι οποίες ενδεχομένως να υποδηλώνουν την παρουσία rootkit ή trojan.
- **Επιθεωρήσετε τα διαδοχικά inode** για κοντινά κακόβουλα αρχεία μετά τον εντοπισμό ενός τέτοιου αρχείου, καθώς ενδέχεται να έχουν τοποθετηθεί μαζί.
- **Ελέγξετε τους συνηθισμένους καταλόγους δυαδικών αρχείων** (_/bin_, _/sbin_) για αρχεία που τροποποιήθηκαν πρόσφατα, καθώς ενδέχεται να έχουν αλλοιωθεί από malware.

````bash
# List recent files in a directory:
ls -laR --sort=time /bin```

# Sort files in a directory by inode:
ls -lai /bin | sort -n```
````

> [!TIP]
> Σημειώστε ότι ένας **επιτιθέμενος** μπορεί να **τροποποιήσει** τον **χρόνο** ώστε τα **αρχεία να φαίνονται** **νόμιμα**, αλλά **δεν μπορεί** να τροποποιήσει το **inode**. Αν διαπιστώσετε ότι ένα **αρχείο** δείχνει πως δημιουργήθηκε και τροποποιήθηκε την **ίδια ώρα** με τα υπόλοιπα αρχεία του ίδιου φακέλου, αλλά το **inode** είναι **απροσδόκητα μεγαλύτερο**, τότε **οι χρονικές σημάνσεις αυτού του αρχείου τροποποιήθηκαν**.

### <span class="translation-source-anchor" id="γρήγορο-triage-με-επίκεντρο-το-inode"></span><span class="translation-source-anchor" id="inode-focused-quick-triage"></span>Ταχεία αρχική αξιολόγηση με έμφαση στα inode

Αν υποπτεύεστε αντι-εγκληματολογικές τεχνικές, εκτελέστε έγκαιρα αυτούς τους ελέγχους με έμφαση στα inode:

```bash
# Filesystem inode pressure (possible inode exhaustion DoS)
df -i

# Identify all names that point to one inode
find / -xdev -inum <inode_number> 2>/dev/null

# Find deleted files still open by running processes
lsof +L1
lsof | grep '(deleted)'
```

Όταν ένα ύποπτο inode βρίσκεται σε εικόνα/συσκευή συστήματος αρχείων EXT, επιθεωρήστε απευθείας τα μεταδεδομένα του inode:

```bash
sudo debugfs -R "stat <inode_number>" /dev/sdX
```

Χρήσιμα πεδία:
- **Links**: αν είναι `0`, καμία καταχώριση καταλόγου δεν αναφέρεται αυτήν τη στιγμή στο inode.
- **dtime**: χρονική σήμανση διαγραφής που ορίζεται όταν αποσυνδέεται το inode.
- **ctime/mtime**: βοηθά στη συσχέτιση αλλαγών στα μεταδεδομένα/στο περιεχόμενο με το χρονολόγιο του περιστατικού.

### <span class="translation-source-anchor" id="capabilities-xattrs-και-preload-based-userland-rootkits"></span><span class="translation-source-anchor" id="capabilities-xattrs-and-preload-based-userland-rootkits"></span>Capabilities, xattrs και rootkits userland που βασίζονται σε preload

Η σύγχρονη επιμονή στο Linux συχνά αποφεύγει τα προφανή δυαδικά αρχεία `setuid` και αντ’ αυτού καταχράται τις **file capabilities**, τα **extended attributes** και τον dynamic loader.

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

Δώστε ιδιαίτερη προσοχή στις βιβλιοθήκες που βρίσκονται σε **εγγράψιμες** διαδρομές, όπως `/tmp`, `/dev/shm`, `/var/tmp` ή ασυνήθιστες τοποθεσίες κάτω από το `/usr/local/lib`. Ελέγξτε επίσης για εκτελέσιμα αρχεία με capabilities εκτός της κανονικής διαχείρισης πακέτων και συσχετίστε τα με τα αποτελέσματα επαλήθευσης πακέτων (`rpm -Va`, `dpkg --verify`, `debsums`).

## <span class="translation-source-anchor" id="σύγκριση-αρχείων-διαφορετικών-εκδόσεων-filesystem"></span><span class="translation-source-anchor" id="compare-files-of-different-filesystem-versions"></span>Σύγκριση εκδόσεων συστήματος αρχείων

### <span class="translation-source-anchor" id="σύνοψη-σύγκρισης-εκδόσεων-filesystem"></span><span class="translation-source-anchor" id="filesystem-version-comparison-summary"></span>Σύνοψη σύγκρισης εκδόσεων συστήματος αρχείων

Για να συγκρίνουμε εκδόσεις συστήματος αρχείων και να εντοπίσουμε με ακρίβεια τις αλλαγές, χρησιμοποιούμε απλοποιημένες εντολές `git diff`:<sup>[[3]](#references)</sup>

- **Για να βρείτε νέα αρχεία**, συγκρίνετε δύο καταλόγους:

```bash
git diff --no-index --diff-filter=A path/to/old_version/ path/to/new_version/
```

- **Για τροποποιημένο περιεχόμενο**, καταγράψτε τις αλλαγές αγνοώντας συγκεκριμένες γραμμές:

```bash
git diff --no-index --diff-filter=M path/to/old_version/ path/to/new_version/ | grep -E "^\+" | grep -v "Installed-Time"
```

- **Για τον εντοπισμό διαγραμμένων αρχείων**:

```bash
git diff --no-index --diff-filter=D path/to/old_version/ path/to/new_version/
```

- **Οι επιλογές φιλτραρίσματος** (`--diff-filter`) βοηθούν στον περιορισμό των αποτελεσμάτων σε συγκεκριμένες αλλαγές, όπως αρχεία που προστέθηκαν (`A`), διαγράφηκαν (`D`) ή τροποποιήθηκαν (`M`).
  - `A`: Αρχεία που προστέθηκαν
  - `C`: Αρχεία που αντιγράφηκαν
  - `D`: Αρχεία που διαγράφηκαν
  - `M`: Αρχεία που τροποποιήθηκαν
  - `R`: Αρχεία που μετονομάστηκαν
  - `T`: Αλλαγές τύπου (π.χ. από αρχείο σε συμβολικό σύνδεσμο)
  - `U`: Αρχεία με ανεπίλυτες συγκρούσεις
  - `X`: Άγνωστα αρχεία
  - `B`: Κατεστραμμένα αρχεία

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Οδηγός πεδίου για την εγκληματολογική ανάλυση κακόβουλου λογισμικού σε συστήματα Linux: Οδηγοί πεδίου ψηφιακής εγκληματολογίας – Κεφάλαιο 3](https://cdn.ttgtmedia.com/rms/security/Malware%20Forensics%20Field%20Guide%20for%20Linux%20Systems_Ch3.pdf)
- [2] [Επεξήγηση των αρχείων καταγραφής του Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [3] [Τεκμηρίωση του git diff – επιλογή --diff-filter](https://git-scm.com/docs/git-diff#Documentation/git-diff.txt---diff-filterACDMRTUXB82308203)
- [4] [Red Canary – Δημιουργία επιμονής μέσω ενημερώσεων κώδικα: Πώς το κακόβουλο λογισμικό DripDropper για Linux κινείται στο cloud](https://redcanary.com/blog/threat-intelligence/dripdropper-linux-malware/)
- [5] [Εγκληματολογική ανάλυση ημερολογίων Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [6] [Red Hat Enterprise Linux 9 - Έλεγχος του συστήματος](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [7] [Πείτε γεια στον Pike!](https://www.synacktiv.com/en/publications/say-hi-to-pike.html)
- [8] [strace](https://strace.io/)
- [9] [Επέκταση SQLite FTS5](https://www.sqlite.org/fts5.html)

{{#include ../../banners/hacktricks-training.md}}
