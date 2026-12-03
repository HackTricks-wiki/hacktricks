# <span class="translation-source-anchor" id="mediatek-bl2_ext-secure-boot-bypass-el3-code-execution"></span>Παράκαμψη του Secure Boot του MediaTek bl2_ext (εκτέλεση κώδικα EL3)

{{#include ../../banners/hacktricks-training.md}}

Αυτή η σελίδα τεκμηριώνει μια πρακτική παραβίαση του secure boot σε πολλές πλατφόρμες MediaTek, μέσω εκμετάλλευσης ενός κενού στην επαλήθευση όταν η διαμόρφωση του bootloader της συσκευής (seccfg) είναι «unlocked». Το ελάττωμα επιτρέπει την εκτέλεση ενός τροποποιημένου bl2_ext στο ARM EL3, ώστε να απενεργοποιηθεί η επαλήθευση υπογραφών στα επόμενα στάδια, καταρρίπτοντας την αλυσίδα εμπιστοσύνης και επιτρέποντας τη φόρτωση αυθαίρετων, μη υπογεγραμμένων εικόνων TEE/GZ/LK/Kernel.<sup>[[1]](#references)</sup>

> Προσοχή: Η τροποποίηση στα πρώτα στάδια εκκίνησης μπορεί να αχρηστεύσει μόνιμα τις συσκευές αν οι μετατοπίσεις είναι λανθασμένες. Διατηρείτε πάντα πλήρη αντίγραφα και αξιόπιστη δυνατότητα ανάκτησης.

## <span class="translation-source-anchor" id="affected-boot-flow-mediatek"></span>Επηρεαζόμενη ροή εκκίνησης (MediaTek)

- Κανονική διαδρομή: BootROM → Preloader → bl2_ext (EL3, επαληθευμένο) → TEE → GenieZone (GZ) → LK/AEE → πυρήνας Linux (EL1)
- Ευάλωτη διαδρομή: Όταν το seccfg έχει οριστεί ως unlocked, το Preloader ενδέχεται να παραλείψει την επαλήθευση του bl2_ext. Το Preloader εξακολουθεί να μεταβιβάζει τον έλεγχο στο bl2_ext στο EL3, επομένως ένα ειδικά διαμορφωμένο bl2_ext μπορεί στη συνέχεια να φορτώσει μη επαληθευμένα στοιχεία.

Κρίσιμο όριο εμπιστοσύνης:
- Το bl2_ext εκτελείται στο EL3 και είναι υπεύθυνο για την επαλήθευση των TEE, GenieZone, LK/AEE και του πυρήνα. Αν το ίδιο το bl2_ext δεν είναι πιστοποιημένο, η παράκαμψη του υπόλοιπου κύκλου είναι απλή υπόθεση.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="root-cause"></span>Βασική αιτία

Στις επηρεαζόμενες συσκευές, το Preloader δεν επιβάλλει την πιστοποίηση του διαμερίσματος bl2_ext όταν το seccfg υποδεικνύει κατάσταση «unlocked». Έτσι, μπορεί να εγκατασταθεί ένα bl2_ext που ελέγχεται από εισβολέα και εκτελείται στο EL3.

Μέσα στο bl2_ext, η συνάρτηση πολιτικής επαλήθευσης μπορεί να τροποποιηθεί ώστε να δηλώνει πάντα ότι η επαλήθευση δεν απαιτείται (ή ότι επιτυγχάνει πάντοτε), αναγκάζοντας την αλυσίδα εκκίνησης να αποδέχεται μη υπογεγραμμένες εικόνες TEE/GZ/LK/Kernel. Καθώς αυτή η τροποποίηση εκτελείται στο EL3, είναι αποτελεσματική ακόμη κι αν τα επόμενα στοιχεία εφαρμόζουν δικούς τους ελέγχους.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-exploit-chain"></span>Πρακτική αλυσίδα εκμετάλλευσης

1. Αποκτήστε τα διαμερίσματα του bootloader (Preloader, bl2_ext, LK/AEE κ.λπ.) μέσω πακέτων OTA/firmware, ανάγνωσης μέσω EDL/DA ή εξαγωγής με υλικό.
2. Εντοπίστε τη ρουτίνα επαλήθευσης του bl2_ext και τροποποιήστε την ώστε να παραλείπει ή να αποδέχεται πάντα την επαλήθευση.
3. Εγκαταστήστε το τροποποιημένο bl2_ext μέσω fastboot, DA ή παρόμοιων καναλιών συντήρησης που εξακολουθούν να επιτρέπονται σε ξεκλείδωτες συσκευές.
4. Κάντε επανεκκίνηση· το Preloader μεταβιβάζει τον έλεγχο στο τροποποιημένο bl2_ext στο EL3, το οποίο στη συνέχεια φορτώνει μη υπογεγραμμένες εικόνες στα επόμενα στάδια (τροποποιημένα TEE/GZ/LK/Kernel) και απενεργοποιεί την επιβολή υπογραφών.<sup>[[1]](#references)</sup>

Αν η συσκευή είναι ρυθμισμένη ως κλειδωμένη (seccfg locked), αναμένεται ότι το Preloader θα επαληθεύσει το bl2_ext. Σε αυτήν τη διαμόρφωση, η επίθεση θα αποτύχει, εκτός αν κάποια άλλη ευπάθεια επιτρέπει τη φόρτωση ενός μη υπογεγραμμένου bl2_ext.

## <span class="translation-source-anchor" id="triage-expdb-boot-logs"></span>Διαλογή (αρχεία καταγραφής εκκίνησης expdb)

- Εξαγάγετε τα αρχεία καταγραφής boot/expdb γύρω από τη φόρτωση του bl2_ext. Αν το `img_auth_required = 0` και ο χρόνος επαλήθευσης πιστοποιητικού είναι περίπου 0 ms, πιθανότατα η επαλήθευση παραλείπεται.<sup>[[1]](#references)</sup>

Απόσπασμα ενδεικτικού αρχείου καταγραφής:

```
[PART] img_auth_required = 0
[PART] Image with header, name: bl2_ext, addr: FFFFFFFFh, mode: FFFFFFFFh, size:654944, magic:58881688h
[PART] part: lk_a img: bl2_ext cert vfy(0 ms)
```

- Ορισμένες συσκευές παραλείπουν την επαλήθευση του bl2_ext ακόμη κι όταν είναι κλειδωμένες· έχει παρατηρηθεί το ίδιο κενό και στις διαδρομές του δευτερεύοντος bootloader lk2. Αν το Preloader μετά από OTA καταγράφει `img_auth_required = 1` για το bl2_ext ενώ η συσκευή είναι ξεκλείδωτη, πιθανότατα έχει αποκατασταθεί η επιβολή της επαλήθευσης.<sup>[[1]](#references)[[2]](#references)</sup>

## <span class="translation-source-anchor" id="verification-logic-locations"></span>Θέσεις λογικής επαλήθευσης

- Ο σχετικός έλεγχος βρίσκεται συνήθως μέσα στην εικόνα bl2_ext, σε συναρτήσεις με ονόματα όπως `verify_img` ή `sec_img_auth`.
- Η τροποποιημένη έκδοση αναγκάζει τη συνάρτηση να επιστρέψει επιτυχία ή παρακάμπτει εντελώς την κλήση επαλήθευσης.<sup>[[1]](#references)</sup>

Παράδειγμα προσέγγισης τροποποίησης (εννοιολογικό):
- Εντοπίστε τη συνάρτηση που καλεί τη `sec_img_auth` για τις εικόνες TEE, GZ, LK και kernel.
- Αντικαταστήστε το σώμα της με ένα stub που επιστρέφει αμέσως επιτυχία ή παρακάμψτε την υπό συνθήκη διακλάδωση που χειρίζεται την αποτυχία επαλήθευσης.

Βεβαιωθείτε ότι η τροποποίηση διατηρεί τη ρύθμιση της στοίβας/frame και επιστρέφει στους καλούντες τους αναμενόμενους κωδικούς κατάστασης.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="fenrir-poc-workflow-nothingcmf"></span>Ροή εργασίας PoC του Fenrir (Nothing/CMF)

Το Fenrir είναι ένα κιτ εργαλείων αναφοράς για την τροποποίηση κώδικα σχετικά με αυτό το ζήτημα (πλήρης υποστήριξη για Nothing Phone (2a)· μερική για CMF Phone 1).<sup>[[1]](#references)</sup> Σε γενικές γραμμές:
- Τοποθετήστε την εικόνα του bootloader της συσκευής ως `bin/<device>.bin`.
- Δημιουργήστε μια τροποποιημένη εικόνα που απενεργοποιεί την πολιτική επαλήθευσης bl2_ext.
- Κάντε flash το τελικό payload (παρέχεται βοηθητικό εργαλείο fastboot).

```bash
./build.sh pacman                    # build from bin/pacman.bin
./build.sh pacman /path/to/boot.bin  # build from a custom bootloader path
./flash.sh                           # flash via fastboot
```

Χρησιμοποιήστε άλλο κανάλι flash αν το fastboot δεν είναι διαθέσιμο.

## <span class="translation-source-anchor" id="el3-patching-notes"></span>Σημειώσεις για τροποποίηση EL3

- Το bl2_ext εκτελείται στο ARM EL3. Οι καταρρεύσεις σε αυτό το σημείο μπορούν να αχρηστεύσουν τη συσκευή μέχρι να γίνει επαναflash μέσω EDL/DA ή σημείων δοκιμής.
- Χρησιμοποιήστε καταγραφή/UART ειδικά για την πλακέτα, για να επαληθεύσετε τη διαδρομή εκτέλεσης και να διαγνώσετε καταρρεύσεις.
- Κρατήστε αντίγραφα ασφαλείας όλων των τροποποιούμενων διαμερισμάτων και δοκιμάστε πρώτα σε συσκευή που μπορείτε να διαθέσετε.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="implications"></span>Επιπτώσεις

- Εκτέλεση κώδικα EL3 μετά το Preloader και πλήρης κατάρρευση της αλυσίδας εμπιστοσύνης για το υπόλοιπο της διαδικασίας εκκίνησης.
- Δυνατότητα εκκίνησης μη υπογεγραμμένων TEE/GZ/LK/Kernel, παρακάμπτοντας τις απαιτήσεις ασφαλούς/επαληθευμένης εκκίνησης και επιτρέποντας επίμονη παραβίαση.<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="device-notes"></span>Σημειώσεις συσκευών

- Επιβεβαιωμένη υποστήριξη: Nothing Phone (2a) (Pacman)
- Γνωστή λειτουργία (ελλιπής υποστήριξη): CMF Phone 1 (Tetris)
- Παρατηρήθηκε: σύμφωνα με αναφορές, το Vivo X80 Pro δεν επαλήθευε το bl2_ext ακόμη και όταν ήταν κλειδωμένο<sup>[[1]](#references)</sup>
- Το NothingOS 4 stable (BP2A.250605.031.A3, Νοέμβριος 2025) ενεργοποίησε ξανά την επαλήθευση bl2_ext· το fenrir `pacman-v2.0` επαναφέρει την παράκαμψη συνδυάζοντας το beta Preloader με ένα τροποποιημένο LK<sup>[[3]](#references)</sup>
- Η κάλυψη του κλάδου αναδεικνύει επιπλέον προμηθευτές που βασίζονται στο lk2 και διανέμουν το ίδιο λογικό σφάλμα, επομένως αναμένεται περαιτέρω επικάλυψη στις κυκλοφορίες MTK του 2024–2025.<sup>[[2]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="mtk-da-readback-and-seccfg-manipulation-with-penumbra"></span>Ανάγνωση δεδομένων DA και χειρισμός του seccfg με το Penumbra

Το Penumbra είναι ένα crate/CLI/TUI σε Rust που αυτοματοποιεί την αλληλεπίδραση μέσω USB με το MTK preloader/bootrom για λειτουργίες DA. Με φυσική πρόσβαση σε ευάλωτη συσκευή (εφόσον επιτρέπονται οι επεκτάσεις DA), μπορεί να εντοπίσει τη θύρα USB MTK, να φορτώσει ένα blob Download Agent (DA) και να εκδώσει προνομιακές εντολές, όπως την αλλαγή κατάστασης κλειδώματος του seccfg και την ανάγνωση διαμερίσματος.<sup>[[5]](#references)</sup>

- **Ρύθμιση περιβάλλοντος/οδηγού**: Σε Linux, εγκαταστήστε το `libudev`, προσθέστε τον χρήστη στην ομάδα `dialout` και δημιουργήστε κανόνες udev ή εκτελέστε με `sudo` αν δεν είναι προσβάσιμος ο κόμβος συσκευής. Η υποστήριξη Windows είναι αναξιόπιστη· μερικές φορές λειτουργεί μόνο αφού αντικατασταθεί ο οδηγός MTK με WinUSB μέσω του Zadig (σύμφωνα με τις οδηγίες του έργου).
- **Ροή εργασίας**: Διαβάστε ένα ωφέλιμο φορτίο DA (π.χ. `std::fs::read("../DA_penangf.bin")`), αναζητήστε τη θύρα MTK με polling μέσω του `find_mtk_port()` και δημιουργήστε μια συνεδρία χρησιμοποιώντας το `DeviceBuilder::with_mtk_port(...).with_da_data(...)`. Αφού το `init()` ολοκληρώσει τη χειραψία και συγκεντρώσει πληροφορίες για τη συσκευή, ελέγξτε τις προστασίες μέσω των bitfields του `dev_info.target_config()` (αν έχει οριστεί το bit 0 → ενεργό SBC). Μπείτε στη λειτουργία DA και δοκιμάστε το `set_seccfg_lock_state(LockFlag::Unlock)`—αυτό επιτυγχάνει μόνο αν η συσκευή αποδέχεται επεκτάσεις. Τα διαμερίσματα μπορούν να αποθηκευτούν με το `read_partition("lk_a", &mut progress_cb, &mut writer)` για ανάλυση ή τροποποίηση εκτός σύνδεσης.
- **Επιπτώσεις στην ασφάλεια**: Το επιτυχές ξεκλείδωμα του seccfg επαναφέρει τις δυνατότητες εγκατάστασης μη υπογεγραμμένων εικόνων εκκίνησης, επιτρέποντας επίμονους συμβιβασμούς, όπως η τροποποίηση EL3 μέσω bl2_ext που περιγράφηκε παραπάνω. Η ανάγνωση διαμερισμάτων παρέχει στοιχεία υλικολογισμικού για αντίστροφη μηχανική και τη δημιουργία τροποποιημένων εικόνων.

<details>
<summary>Συνεδρία DA σε Rust + ξεκλείδωμα seccfg + αποθήκευση διαμερίσματος (Penumbra)</summary>

```rust
use tokio::fs::File;
use anyhow::Result;
use penumbra::{DeviceBuilder, LockFlag, find_mtk_port};
use tokio::io::{AsyncWriteExt, BufWriter};

#[tokio::main]
async fn main() -> Result<()> {
    let da = std::fs::read("../DA_penangf.bin")?;
    let mtk_port = loop {
        if let Some(port) = find_mtk_port().await {
            break port;
        }
    };

    let mut dev = DeviceBuilder::default()
        .with_mtk_port(mtk_port)
        .with_da_data(da)
        .build()?;

    dev.init().await?;
    let cfg = dev.dev_info.target_config().await;
    println!("SBC: {}", (cfg & 0x1) != 0);

    dev.set_seccfg_lock_state(LockFlag::Unlock).await?;

    let mut progress = |_read: usize, _total: usize| {};
    let mut writer = BufWriter::new(File::create("lk_a.bin")?);
    dev.read_partition("lk_a", &mut progress, &mut writer).await?;
    writer.flush().await?;
    Ok(())
}
```
</details>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Fenrir – Παράκαμψη ασφαλούς εκκίνησης bl2_ext για MediaTek (PoC)](https://github.com/R0rt1z2/fenrir)
- [2] [Cyber Security News – Κυκλοφόρησε PoC exploit για ευπάθεια εκτέλεσης κώδικα στο Nothing Phone](https://cybersecuritynews.com/nothing-phone-code-execution-vulnerability/)
- [3] [Κυκλοφορία Fenrir pacman-v2.0 (πακέτο παράκαμψης για NothingOS 4)](https://github.com/R0rt1z2/fenrir/releases/tag/pacman-v2.0)
- [4] [The Cyber Express – Το PoC Fenrir παρακάμπτει την ασφαλή εκκίνηση στα Nothing Phone 2a/CMF1](https://thecyberexpress.com/fenrir-poc-for-nothing-phone-2a-cmf1/)
- [5] [Penumbra – Εργαλεία MTK DA για εγγραφή/ανάγνωση και seccfg](https://github.com/shomykohai/penumbra)

{{#include ../../banners/hacktricks-training.md}}
