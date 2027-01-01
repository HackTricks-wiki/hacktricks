# <span class="translation-source-anchor" id="basic-forensic-methodology"></span>Βασική Μεθοδολογία Ψηφιακής Εγκληματολογικής Ανάλυσης

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-type"></span>Επιλογή με βάση τον τύπο των αποδεικτικών στοιχείων

Χρησιμοποιήστε την ενότητα **Ψηφιακή εγκληματολογία** στην πλοήγηση του βιβλίου ή επιλέξτε ένα σημείο εκκίνησης ανάλογα με τα αποδεικτικά στοιχεία που έχετε ήδη. Οι παρακάτω ενότητες περιλαμβάνουν επίσης συνδέσμους προς τεχνουργήματα για συγκεκριμένες πλατφόρμες και ανάλυση κακόβουλου λογισμικού.

| Αποδεικτικό στοιχείο ή εργασία | Ξεκινήστε εδώ |
| --- | --- |
| Συσκευή ή είδωλο δίσκου προς απόκτηση | [Απόκτηση και επαλήθευση ειδώλου](image-acquisition-and-mount.md#acquisition) |
| Είδωλο προς προσάρτηση για εξέταση | [Προσάρτηση ειδώλων και χειρισμός εχθρικών συστημάτων αρχείων](image-acquisition-and-mount.md#mount) |
| Απόκτηση μνήμης από ζωντανό σύστημα | [Σημεία εισόδου απόκτησης μνήμης ανά πλατφόρμα](memory-dump-analysis/README.md#choose-by-evidence-or-task) |
| Είδωλο μνήμης | [Ανάλυση αποτυπώματος μνήμης και Volatility](memory-dump-analysis/README.md#volatility) |
| Μικρό αποτύπωμα σφάλματος | [Εξέταση αναφοράς σφάλματος Minidump](memory-dump-analysis/README.md#mini-dump-crash-report) |
| Καταγραφή δικτυακής κίνησης | [Εξέταση PCAP και εξαγωγή πληροφοριών](pcap-inspection/README.md#extract-information) |
| Αρχεία καταγραφής Zeek | [Ανάλυση αρχείων καταγραφής συνδέσεων και DNS του Zeek](network-log-analysis.md#connection-durations-counts-and-beacons) |
| Στοιχεία από το σύστημα αρχείων, τις εφαρμογές ή το μητρώο των Windows | [Κατάλογος τεκμηρίων των Windows](windows-forensics/README.md#choose-by-evidence-type) |
| Αρχεία καταγραφής συμβάντων των Windows (EVTX) | [Θέσεις αρχείων καταγραφής, προγράμματα προβολής και ανάλυση συμβάντων](windows-forensics/windows-event-logs.md#log-locations-and-viewers) |
| Αρχεία καταγραφής συστήματος/ελέγχου ταυτότητας και ιστορικά Linux | [Αρχεία καταγραφής Linux και τεχνουργήματα ιστορικού](linux-log-analysis.md#system-and-authentication-log-files) |
| Ημερολόγια systemd ή αρχεία ελέγχου του Linux | [Διατήρηση ημερολογίου, επιθεώρηση εκτός σύνδεσης και φιλτράρισμα](linux-log-analysis.md#systemd-journal-triage-journalctl)· [απόδοση συμβάντων στο auditd και αναζητήσεις με κλειδιά](linux-log-analysis.md#audit-framework-triage-auditd) |
| Αλλαγές αρχείων ή απόκλιση από τη γραμμή βάσης | [Παρακολούθηση ακεραιότητας αρχείων (FIM) και σύγκριση με τη γραμμή βάσης](file-integrity-monitoring.md#baseline) |
| Ανακτημένο τεχνούργημα εφαρμογής ή μορφότυπου αρχείου | [Εξέταση ειδική για λογισμικό και τύπο αρχείου](specific-software-file-type-tricks/README.md) |

## <span class="translation-source-anchor" id="creating-and-mounting-an-image"></span>Δημιουργία και Προσάρτηση Εικόνας


{{#ref}}
../../generic-methodologies-and-resources/basic-forensic-methodology/image-acquisition-and-mount.md
{{#endref}}

## <span class="translation-source-anchor" id="malware-analysis"></span>Ανάλυση κακόβουλου λογισμικού

Αυτό **δεν είναι απαραίτητο να γίνει ως πρώτο βήμα μόλις αποκτήσετε την εικόνα**. Ωστόσο, μπορείτε να χρησιμοποιήσετε αυτές τις τεχνικές ανάλυσης κακόβουλου λογισμικού ανεξάρτητα, αν έχετε ένα αρχείο, μια εικόνα συστήματος αρχείων, μια εικόνα μνήμης, ένα pcap... επομένως είναι καλό να **έχετε αυτές τις ενέργειες υπόψη**:


{{#ref}}
malware-analysis.md
{{#endref}}

## <span class="translation-source-anchor" id="inspecting-an-image"></span>Εξέταση μιας εικόνας

αν σας δοθεί μια **εικόνα ψηφιακής εγκληματολογικής ανάλυσης** μιας συσκευής, μπορείτε να ξεκινήσετε **αναλύοντας τα διαμερίσματα και το σύστημα αρχείων** που χρησιμοποιούνται και να **ανακτήσετε** ενδεχομένως **ενδιαφέροντα αρχεία** (ακόμα και διαγραμμένα). Μάθετε πώς εδώ:


{{#ref}}
partitions-file-systems-carving/
{{#endref}}

Ανάλογα με τα λειτουργικά συστήματα και ακόμη και την πλατφόρμα, θα πρέπει να αναζητήσετε διαφορετικά ενδιαφέροντα τεχνουργήματα:


{{#ref}}
windows-forensics/
{{#endref}}


{{#ref}}
linux-forensics.md
{{#endref}}


{{#ref}}
docker-forensics.md
{{#endref}}


{{#ref}}
ios-backup-forensics.md
{{#endref}}

Για κλειδωμένη συσκευή Android, τρόπους απόκτησης δεδομένων και απεικόνιση μνήμης, δείτε το [forensics Android](android-forensics.md).

## <span class="translation-source-anchor" id="deep-inspection-of-specific-file-types-and-software"></span>Σε βάθος εξέταση συγκεκριμένων τύπων αρχείων και λογισμικού

Αν έχετε ένα πολύ **ύποπτο** **αρχείο**, τότε **ανάλογα με τον τύπο αρχείου και το λογισμικό** που το δημιούργησε, μπορεί να φανούν χρήσιμα διάφορα **κόλπα** .\
Διαβάστε την παρακάτω σελίδα για να μάθετε μερικά ενδιαφέροντα κόλπα:


{{#ref}}
specific-software-file-type-tricks/
{{#endref}}

Για μια εικόνα, ένα αρχείο ήχου, ένα έγγραφο ή άλλο ανακτημένο αρχείο που ενδέχεται να κρύβει δεδομένα, χρησιμοποιήστε τη [ροή εργασιών διαλογής στεγανογραφίας](../../stego/workflow/README.md#quick-triage-checklist) πριν από την εξαγωγή μεθόδων ειδικών για τη μορφή.

Θα ήθελα να κάνω ειδική αναφορά στη σελίδα:


{{#ref}}
specific-software-file-type-tricks/browser-artifacts.md
{{#endref}}

## <span class="translation-source-anchor" id="memory-dump-inspection"></span>Εξέταση αποτυπώματος μνήμης


{{#ref}}
memory-dump-analysis/
{{#endref}}

## <span class="translation-source-anchor" id="pcap-inspection"></span>Εξέταση Pcap


{{#ref}}
pcap-inspection/
{{#endref}}

## <span class="translation-source-anchor" id="anti-forensic-techniques"></span>**Τεχνικές αποφυγής ψηφιακών ιχνών**

Έχετε υπόψη τη πιθανή χρήση τεχνικών αποφυγής ψηφιακών ιχνών:


{{#ref}}
anti-forensic-techniques.md
{{#endref}}

## <span class="translation-source-anchor" id="file-integrity-monitoring-and-baselines"></span>Παρακολούθηση ακεραιότητας αρχείων και γραμμές βάσης


{{#ref}}
file-integrity-monitoring.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>Πηγές

{{#include ../../banners/hacktricks-training.md}}
