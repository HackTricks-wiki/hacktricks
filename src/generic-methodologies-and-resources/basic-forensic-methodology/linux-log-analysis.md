# <span class="translation-source-anchor" id="linux-log-analysis-syslog-journalctl-auditd"></span>Ανάλυση αρχείων καταγραφής Linux (syslog, journalctl, auditd)

{{#include ../../banners/hacktricks-training.md}}

Χρησιμοποιήστε αυτό το κεφάλαιο για αρχεία καταγραφής συστήματος και ελέγχου ταυτότητας Linux, αντίγραφα ημερολογίων systemd, αρχεία ελέγχου, ιστορικά εντολών και ιστορικό συμβάντων USB. Για συλλογή δεδομένων από ενεργό υπολογιστή, μνήμη, στοιχεία συστήματος αρχείων και αναζήτηση rootkit, χρησιμοποιήστε το [Linux Forensics](linux-forensics.md#initial-information-gathering).

## <span class="translation-source-anchor" id="system-and-authentication-log-files"></span>Αρχεία καταγραφής συστήματος και ελέγχου ταυτότητας

Τα συστήματα Linux παρακολουθούν τις δραστηριότητες των χρηστών και τα συμβάντα του συστήματος μέσω διαφόρων αρχείων καταγραφής. Αυτά τα αρχεία είναι καθοριστικής σημασίας για τον εντοπισμό μη εξουσιοδοτημένης πρόσβασης, μολύνσεων από κακόβουλο λογισμικό και άλλων περιστατικών ασφαλείας.<sup>[[1]](#references)</sup> Στα βασικά αρχεία καταγραφής περιλαμβάνονται:

- **/var/log/syslog** (Debian) ή **/var/log/messages** (RedHat): Καταγράφουν μηνύματα και δραστηριότητες σε όλο το σύστημα.
- **/var/log/auth.log** (Debian) ή **/var/log/secure** (RedHat): Καταγράφουν προσπάθειες ελέγχου ταυτότητας, επιτυχείς και αποτυχημένες συνδέσεις.
  - Χρησιμοποιήστε το `grep -iE "session opened for|accepted password|new session|not in sudoers" /var/log/auth.log` για να φιλτράρετε σχετικά συμβάντα ελέγχου ταυτότητας.
- **/var/log/boot.log**: Περιέχει μηνύματα εκκίνησης του συστήματος.
- **/var/log/maillog** ή **/var/log/mail.log**: Καταγράφουν δραστηριότητες διακομιστών email και είναι χρήσιμα για την παρακολούθηση υπηρεσιών που σχετίζονται με το email.
- **/var/log/kern.log**: Αποθηκεύει μηνύματα του πυρήνα, συμπεριλαμβανομένων σφαλμάτων και προειδοποιήσεων.
- **/var/log/dmesg**: Περιέχει μηνύματα προγραμμάτων οδήγησης συσκευών.
- **/var/log/faillog**: Καταγράφει αποτυχημένες προσπάθειες σύνδεσης, συμβάλλοντας στη διερεύνηση παραβιάσεων ασφαλείας.
- **/var/log/cron**: Καταγράφει τις εκτελέσεις εργασιών cron.
- **/var/log/daemon.log**: Παρακολουθεί τις δραστηριότητες υπηρεσιών παρασκηνίου.
- **/var/log/btmp**: Καταγράφει αποτυχημένες προσπάθειες σύνδεσης.
- **/var/log/httpd/**: Περιέχει αρχεία καταγραφής σφαλμάτων και πρόσβασης του Apache HTTPD.
- **/var/log/mysqld.log** ή **/var/log/mysql.log**: Καταγράφουν δραστηριότητες βάσεων δεδομένων MySQL.
- **/var/log/xferlog**: Καταγράφει μεταφορές αρχείων FTP.
- **/var/log/**: Ελέγχετε πάντα για μη αναμενόμενα αρχεία καταγραφής εδώ.

> [!TIP]
> Τα αρχεία καταγραφής συστήματος Linux και τα υποσυστήματα ελέγχου μπορεί να απενεργοποιηθούν ή να διαγραφούν σε περίπτωση εισβολής ή περιστατικού κακόβουλου λογισμικού. Επειδή τα αρχεία καταγραφής στα συστήματα Linux περιέχουν συνήθως μερικές από τις πιο χρήσιμες πληροφορίες σχετικά με κακόβουλες δραστηριότητες, οι εισβολείς τα διαγράφουν συστηματικά. Επομένως, κατά την εξέταση των διαθέσιμων αρχείων καταγραφής, είναι σημαντικό να αναζητάτε κενά ή καταχωρίσεις εκτός χρονικής σειράς, που μπορεί να υποδεικνύουν διαγραφή ή αλλοίωση.

## <span class="translation-source-anchor" id="systemd-journal-triage-journalctl"></span>Διαλογή ημερολογίου systemd (`journalctl`)

Στους σύγχρονους υπολογιστές Linux, το **ημερολόγιο systemd** είναι συνήθως η σημαντικότερη πηγή για **εκτέλεση υπηρεσιών**, **συμβάντα ελέγχου ταυτότητας**, **λειτουργίες πακέτων** και **μηνύματα πυρήνα και χώρου χρήστη**. Κατά την απόκριση σε πραγματικό χρόνο, προσπαθήστε να διατηρήσετε τόσο το **μόνιμο** ημερολόγιο (`/var/log/journal/`) όσο και το **προσωρινό** ημερολόγιο (`/run/log/journal/`), επειδή η δραστηριότητα ενός εισβολέα μικρής διάρκειας μπορεί να υπάρχει μόνο στο δεύτερο.<sup>[[2]](#references)</sup>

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

Χρήσιμα πεδία του ημερολογίου για την αρχική διερεύνηση περιλαμβάνουν τα `_SYSTEMD_UNIT`, `_EXE`, `_COMM`, `_CMDLINE`, `_UID`, `_GID`, `_PID`, `_BOOT_ID` και `MESSAGE`. Αν το journald έχει ρυθμιστεί χωρίς μόνιμη αποθήκευση, αναμένετε να υπάρχουν μόνο πρόσφατα δεδομένα στο `/run/log/journal/`.

### <span class="translation-source-anchor" id="filtering-json-export-and-journal-size"></span>Φιλτράρισμα, εξαγωγή JSON και μέγεθος ημερολογίου

Το `journalctl` διαβάζει δομημένες εγγραφές από το `systemd-journald` και υποστηρίζει φιλτράρισμα ανά εκκίνηση, προτεραιότητα, μονάδα, UID και σχετικό χρόνο. Συνδυάστε αυτά τα φίλτρα με έξοδο JSON όταν χρειάζεται να διατηρήσετε ή να συγκρίνετε στοιχεία· το φιλτράρισμα από μόνο του δεν αποδεικνύει ότι τα αρχεία καταγραφής δεν έχουν παραποιηθεί.<sup>[[4]](#references)[[5]](#references)</sup>

```bash
journalctl --list-boots                                #Enumerate boot IDs with timestamps
journalctl -b -1 -p err -o short-iso                   #Previous boot only, severity >= err
journalctl -u nginx.service --since="2025-06-01 01:00" --until="2025-06-01 02:00"
journalctl -u ssh.service -f | grep "Failed password"  #Live brute-force monitoring
journalctl _UID=0 --output=json-pretty --since "1 hour ago"
journalctl --disk-usage                               #Quickly show journal size
sudo journalctl --vacuum-size=1G --vacuum-time=7days   #Trim only after taking evidence
journalctl --no-pager --since="2025-06-01" --until="2025-06-10" > system_logs_2025-06-01_to_06-10.log
```

Προσθέστε το `--grep 'Invalid user' --case-sensitive` ή το `-k` (μόνο μηνύματα πυρήνα) όταν χρειάζεστε αυστηρότερα φίλτρα και θυμηθείτε ότι οι επιλογείς `_PID`, `_SYSTEMD_UNIT`, `_HOSTNAME` και `_TRANSPORT` μπορούν να συνδυαστούν για στοχευμένες αναζητήσεις.<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="audit-framework-triage-auditd"></span>Αρχική διερεύνηση με το πλαίσιο ελέγχου (`auditd`)

Αν είναι ενεργοποιημένο το `auditd`, προτιμήστε το όποτε χρειάζεστε **απόδοση ενεργειών σε διεργασίες** για αλλαγές αρχείων, εκτέλεση εντολών, δραστηριότητα σύνδεσης ή εγκατάσταση πακέτων.<sup>[[3]](#references)</sup>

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

Αν οι κανόνες αναπτύχθηκαν με κλειδιά, ξεκινήστε από αυτά αντί να αναζητάτε κείμενο στα ακατέργαστα αρχεία καταγραφής:

```bash
ausearch --start this-week -k <rule_key> --raw | aureport --file --summary -i
ausearch --start this-week -k <rule_key> --raw | aureport --user --summary -i
```

## <span class="translation-source-anchor" id="user-and-application-history"></span>Ιστορικό χρηστών και εφαρμογών

**Το Linux διατηρεί ιστορικό εντολών για κάθε χρήστη**, το οποίο αποθηκεύεται στα εξής:

- \~/.bash_history
- \~/.zsh_history
- \~/.zsh_sessions/\*
- \~/.python_history
- \~/.\*\_ιστορικό

Επιπλέον, η εντολή `last -Faiwx` παρέχει μια λίστα συνδέσεων χρηστών. Ελέγξτε για άγνωστες ή απροσδόκητες συνδέσεις.

Ελέγξτε αρχεία που μπορούν να εκχωρήσουν πρόσθετα προνόμια:

- Ελέγξτε το `/etc/sudoers` για μη αναμενόμενα προνόμια χρηστών που ενδέχεται να έχουν εκχωρηθεί.
- Ελέγξτε το `/etc/sudoers.d/` για μη αναμενόμενα προνόμια χρηστών που ενδέχεται να έχουν εκχωρηθεί.
- Εξετάστε το `/etc/groups` για να εντοπίσετε ασυνήθιστες συμμετοχές σε ομάδες ή δικαιώματα.
- Εξετάστε το `/etc/passwd` για να εντοπίσετε ασυνήθιστες συμμετοχές σε ομάδες ή δικαιώματα.

Ορισμένες εφαρμογές δημιουργούν επίσης τα δικά τους αρχεία καταγραφής:

- **SSH**: Εξετάστε τα _\~/.ssh/authorized_keys_ και _\~/.ssh/known_hosts_ για μη εξουσιοδοτημένες απομακρυσμένες συνδέσεις.
- **Επιφάνεια εργασίας Gnome**: Ελέγξτε το _\~/.recently-used.xbel_ για αρχεία στα οποία έγινε πρόσφατη πρόσβαση μέσω εφαρμογών Gnome.
- **Firefox/Chrome**: Ελέγξτε το ιστορικό περιήγησης και τις λήψεις στο _\~/.mozilla/firefox_ ή στο _\~/.config/google-chrome_ για ύποπτη δραστηριότητα.
- **VIM**: Εξετάστε το _\~/.viminfo_ για λεπτομέρειες χρήσης, όπως τις διαδρομές αρχείων στα οποία έγινε πρόσβαση και το ιστορικό αναζητήσεων.
- **Open Office**: Ελέγξτε για πρόσφατη πρόσβαση σε έγγραφα που μπορεί να υποδηλώνει ότι τα αρχεία έχουν παραβιαστεί.
- **FTP/SFTP**: Εξετάστε τα αρχεία καταγραφής στο _\~/.ftp_history_ ή στο _\~/.sftp_history_ για μεταφορές αρχείων που ενδέχεται να μην ήταν εξουσιοδοτημένες.
- **MySQL**: Εξετάστε το _\~/.mysql_history_ για ερωτήματα MySQL που εκτελέστηκαν, τα οποία ενδέχεται να αποκαλύψουν μη εξουσιοδοτημένες δραστηριότητες στη βάση δεδομένων.
- **Less**: Αναλύστε το _\~/.lesshst_ για το ιστορικό χρήσης, συμπεριλαμβανομένων των αρχείων που προβλήθηκαν και των εντολών που εκτελέστηκαν.
- **Git**: Εξετάστε το _\~/.gitconfig_ και τα αρχεία _.git/logs_ των έργων για αλλαγές στα αποθετήρια.

## <span class="translation-source-anchor" id="usb-event-history-usbrip"></span>Ιστορικό συμβάντων USB (`usbrip`)

Το [**usbrip**](https://github.com/snovvcrash/usbrip) είναι ένα μικρό πρόγραμμα γραμμένο αποκλειστικά σε Python 3, το οποίο αναλύει τα αρχεία καταγραφής Linux (`/var/log/syslog*` ή `/var/log/messages*`, ανάλογα με τη διανομή) για να δημιουργεί πίνακες ιστορικού συμβάντων USB.

Είναι χρήσιμο να **γνωρίζετε όλες τις συσκευές USB που έχουν χρησιμοποιηθεί** και ακόμη πιο χρήσιμο είναι να έχετε μια λίστα με τις εξουσιοδοτημένες συσκευές USB, ώστε να εντοπίζετε «συμβάντα παραβίασης» (τη χρήση συσκευών USB που δεν περιλαμβάνονται στη λίστα).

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

Περισσότερα παραδείγματα και πληροφορίες στο GitHub: [https://github.com/snovvcrash/usbrip](https://github.com/snovvcrash/usbrip)

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Επεξήγηση των αρχείων καταγραφής Linux](https://www.plesk.com/blog/featured/linux-logs-explained/)
- [2] [Εγκληματολογική ανάλυση των ημερολογίων Linux](https://stuxnet999.github.io/dfir/linux-journal-forensics/)
- [3] [Red Hat Enterprise Linux 9 - Έλεγχος του συστήματος](https://docs.redhat.com/en/documentation/red_hat_enterprise_linux/9/html/security_hardening/auditing-the-system_security-hardening)
- [4] [Πώς να χρησιμοποιήσετε την εντολή journalctl για την προβολή αρχείων καταγραφής Linux](https://www.hostinger.com/tutorials/journalctl-command)
- [5] [journalctl(1) — Σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man1/journalctl.1.html)

{{#include ../../banners/hacktricks-training.md}}
