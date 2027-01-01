# <span class="translation-source-anchor" id="memory-dump-analysis"></span>Ανάλυση αποτυπώματος μνήμης

{{#include ../../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="choose-by-evidence-or-task"></span>Επιλέξτε με βάση τα στοιχεία ή την εργασία

Επιλέξτε μια διαδρομή ανάλυσης για τα στοιχεία που έχετε ήδη ή ακολουθήστε τους συνδέσμους απόκτησης για τη συγκεκριμένη πλατφόρμα. Οι προϋποθέσεις και οι περιορισμοί συλλογής αναφέρονται σε κάθε ροή εργασίας.

| Αποδεικτικό στοιχείο ή εργασία | Ξεκινήστε εδώ |
| --- | --- |
| Εικόνα μνήμης συστήματος που έχει αποκτηθεί | [Επισκόπηση του Volatility](#volatility) και [Σύμβολα και προφίλ λειτουργικών συστημάτων](volatility-cheatsheet.md#os-profiles) |
| Μικρό αποτύπωμα σφάλματος | [Εξέταση αναφοράς σφάλματος Minidump](#mini-dump-crash-report) |
| Απόκτηση μνήμης από σύστημα Linux σε λειτουργία | [Απόκτηση με το LiME, αντίστοιχες κεφαλίδες πυρήνα και μορφές εξόδου](../linux-forensics.md#memory-dump) |
| Απόκτηση φυσικής μνήμης Android | [Απόκτηση με το LiME και προϋποθέσεις συσκευής/πυρήνα](../android-forensics.md#memory) |
| Απόκτηση φυσικής μνήμης από υποστηριζόμενο παλαιότερο Intel Mac | [Ροή εργασίας osxpmem και περιορισμοί σύγχρονου macOS](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#dumping-memory-with-osxpmem) |
| Καταγραφή του core μιας διεργασίας macOS | [Αποτύπωση διεργασίας με LLDB και προϋποθέσεις προσάρτησης](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#live-process-dumping-with-lldb) |
| Καταγραφή ή επιθεώρηση στιγμιότυπου heap/VM σε macOS | [Καταγραφή `.memgraph`, επιθεώρηση εκτός σύνδεσης και διαφορική διαλογή](../../../macos-hardening/macos-security-and-privilege-escalation/macos-files-folders-and-binaries/macos-memory-dumping.md#heap--vm-snapshots-with-memgraph) |

## [Volatility](volatility-cheatsheet.md)

**Το Volatility είναι ένα πλαίσιο ανοικτού κώδικα για την ανάλυση αποτυπωμάτων μνήμης**. Αυτό το εργαλείο Python αναλύει αποτυπώματα από εξωτερικές πηγές ή εικονικές μηχανές VMware, εντοπίζοντας δεδομένα όπως διεργασίες και κωδικούς πρόσβασης με βάση το προφίλ λειτουργικού συστήματος του αποτυπώματος. Επεκτείνεται με πρόσθετα, γεγονός που το καθιστά εξαιρετικά ευέλικτο για εγκληματολογικές έρευνες.<sup>[[1]](#references)[[2]](#references)</sup>

[**Βρείτε εδώ ένα συνοπτικό βοήθημα**](volatility-cheatsheet.md)

## <span class="translation-source-anchor" id="mini-dump-crash-report"></span>Αναφορά κατάρρευσης mini dump

Όταν το dump είναι μικρό (μόνο μερικά KB, ίσως λίγα MB), μπορεί να είναι αναφορά κατάρρευσης mini dump και όχι πλήρες dump μνήμης.<sup>[[3]](#references)</sup>

![Volatility - Αναφορά κατάρρευσης mini dump: Ένα μικρό αρχείο dump που αναγνωρίζεται ως αναφορά κατάρρευσης Mini DuMP](<../../../images/image (532).png>)

Αν έχετε εγκατεστημένο το Visual Studio, μπορείτε να ανοίξετε αυτό το αρχείο για να δείτε βασικές πληροφορίες, όπως το όνομα της διεργασίας, την αρχιτεκτονική, τις λεπτομέρειες της εξαίρεσης και τις φορτωμένες μονάδες:<sup>[[4]](#references)</sup>

![Volatility - Αναφορά κατάρρευσης mini dump: Αν έχετε εγκατεστημένο το Visual Studio, μπορείτε να ανοίξετε αυτό το αρχείο και να λάβετε βασικές πληροφορίες, όπως το όνομα της διεργασίας, την αρχιτεκτονική, πληροφορίες για την εξαίρεση και...](<../../../images/image (263).png>)

Μπορείτε επίσης να εξετάσετε την εξαίρεση και να δείτε την αποσυναρμολόγηση της μονάδας.<sup>[[4]](#references)</sup>

![Πίνακας ενεργειών του Visual Studio για minidump, με επιλογές για εγγενή εντοπισμό σφαλμάτων και ορισμό διαδρομών συμβόλων](<../../../images/image (142).png>)

![Αποσυναρμολόγηση εντολών στο Visual Studio από την εξαίρεση του minidump](<../../../images/image (610).png>)

Πάντως, το Visual Studio δεν είναι το καλύτερο εργαλείο για ανάλυση σε βάθος του dump.

Θα πρέπει να το **ανοίξετε** με το **IDA** ή το **Radare** για να το εξετάσετε σε **βάθος**.

## <span class="translation-source-anchor" id="related-pcap-evidence"></span>Σχετικά στοιχεία PCAP

Ξεκινήστε να **αναζητάτε** **κακόβουλο λογισμικό** μέσα στο pcap. Χρησιμοποιήστε τα **εργαλεία** που αναφέρονται στην ενότητα [**Ανάλυση κακόβουλου λογισμικού**](../malware-analysis.md).

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Πλαίσιο Volatility](https://github.com/volatilityfoundation/volatility)
- [2] [Χρήση του Volatility](https://github.com/volatilityfoundation/volatility/wiki/volatility-usage)
- [3] [Αρχεία Minidump](https://learn.microsoft.com/en-us/windows/win32/debug/minidump-files)
- [4] [Χρήση αρχείων dump στο πρόγραμμα εντοπισμού σφαλμάτων του Visual Studio](https://learn.microsoft.com/en-us/visualstudio/debugger/using-dump-files?view=visualstudio)

{{#include ../../../banners/hacktricks-training.md}}
