# <span class="translation-source-anchor" id="linux-hardening"></span>Θωράκιση Linux

{{#include ../banners/hacktricks-training.md}}

Χρησιμοποιήστε αυτήν την ενότητα για να διερευνήσετε κεντρικούς υπολογιστές Linux, να κατανοήσετε τα όρια δικαιωμάτων και να εξετάσετε τους μηχανισμούς ελέγχου που περιορίζουν την τοπική πρόσβαση. Ξεκινήστε με τα [βασικά στοιχεία του Linux](linux-basics/README.md) και τη [λίστα ελέγχου κλιμάκωσης δικαιωμάτων](main-system-information/linux-privilege-escalation-checklist.md) για μια γενική αξιολόγηση και, στη συνέχεια, ακολουθήστε το σχετικό θέμα παρακάτω.

- [Βασικά στοιχεία του Linux](linux-basics/README.md): μεθοδολογία κλιμάκωσης δικαιωμάτων, χρήσιμες εντολές, μεταβλητές περιβάλλοντος και παρακάμψεις περιορισμών.
- [Κύριες πληροφορίες συστήματος](main-system-information/README.md): πυρήνας, λειτουργικές μονάδες, sudo, συμπεριφορά συστήματος αρχείων, περιβάλλοντα jail και λίστα ελέγχου κλιμάκωσης δικαιωμάτων.
- [Πληροφορίες χρηστών](user-information/README.md): ταυτότητες Linux, ομάδες, προώθηση SSH agent και ενσωμάτωση με το Active Directory.
- [Ενδιαφέροντα αρχεία και δικαιώματα](interesting-files-permissions/README.md): διαδρομές με δυνατότητα εγγραφής, δυνατότητες, συμπεριφορά SUID, NFS, επέκταση χαρακτήρων μπαλαντέρ και SELinux.
- [Πληροφορίες δικτύου](network-information/README.md): τοπικές υπηρεσίες, υποδοχές και παραδείγματα εκμετάλλευσης σχετικής με το δίκτυο.
- [Πληροφορίες λογισμικού](software-information/README.md): λειτουργικές μονάδες ελέγχου ταυτότητας και επιφάνειες επίθεσης ειδικές για εφαρμογές.
- [Διεργασίες, crontab, systemd και D-Bus](processes-crontab-systemd-dbus/README.md): προγραμματισμένη εκτέλεση και επικοινωνία μεταξύ διεργασιών.
- [Κοντέινερ και χώροι ονομάτων](containers-namespaces/README.md): περιβάλλοντα εκτέλεσης, όρια απομόνωσης και θωράκιση κοντέινερ.
- [Κατάχρηση αρχείων ελέγχου πολιτικής AppArmor](containers-namespaces/container-security/protections/apparmor.md#policy-control-files-as-a-privileged-write-primitive): αξιολογήστε αν ένα προνομιούχο βοηθητικό πρόγραμμα μπορεί να γράψει σε ένα αρχείο ελέγχου AppArmor που έχει ανοιχτεί από τοπικό χρήστη.
- [Μετά την εκμετάλλευση](post-exploitation/README.md): εντοπισμός διαπιστευτηρίων, διατήρηση πρόσβασης και τεχνικές περαιτέρω διερεύνησης σε επίπεδο κεντρικού υπολογιστή.

Σε ευάλωτους πυρήνες, το άνοιγμα ενός αρχείου ελέγχου πολιτικής του securityfs του AppArmor από μη προνομιούχο χρήστη μπορεί να επιτύχει, παρόλο που η απευθείας εγγραφή απορρίπτεται. Αν ένα προνομιούχο βοηθητικό πρόγραμμα κληρονομήσει αυτό το αρχείο ως stdout, η εγγραφή του μπορεί να αλλάξει τη φορτωμένη πολιτική· πρόκειται για ξεχωριστή τοπική οδό επίθεσης, διαφορετική από την απλή εύρεση ενός αδύναμου προφίλ κοντέινερ. Ελέγξτε τις διορθώσεις του πυρήνα από τον προμηθευτή και του βοηθητικού προγράμματος πριν από τη δοκιμή.<sup>[[1]](#references)[[2]](#references)</sup>



## <span class="translation-source-anchor" id="incident-response"></span>Αντιμετώπιση περιστατικών

Για συλλογή δεδομένων από ενεργό κεντρικό υπολογιστή, τεκμήρια συστήματος αρχείων και διαλογή ιχνών κλήσεων συστήματος, χρησιμοποιήστε το [Linux Forensics](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#choose-by-evidence-or-task). Η ενότητα [τηλεμετρίας eBPF και αναζήτησης rootkit](../generic-methodologies-and-resources/basic-forensic-methodology/linux-forensics.md#ebpf-telemetry-and-rootkit-hunting) καλύπτει προγράμματα και χάρτες BPF. Για syslog, ημερολόγια, auditd, ιστορικά εντολών και ιστορικό συμβάντων USB, χρησιμοποιήστε την [ανάλυση αρχείων καταγραφής Linux](../generic-methodologies-and-resources/basic-forensic-methodology/linux-log-analysis.md#system-and-authentication-log-files).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Τεχνική γνωμοδότηση της Qualys για το CrackArmor](https://cdn2.qualys.com/advisory/2026/03/10/crack-armor.txt)
- [2] [Γνωσιακή βάση ευπάθειας CrackArmor του Ubuntu](https://ubuntu.com/security/vulnerabilities/crackarmor)
{{#include ../banners/hacktricks-training.md}}
