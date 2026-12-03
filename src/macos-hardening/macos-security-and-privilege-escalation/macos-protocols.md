# <span class="translation-source-anchor" id="macos-network-services--protocols"></span>Υπηρεσίες δικτύου και πρωτόκολλα macOS

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="remote-access-services"></span>Υπηρεσίες απομακρυσμένης πρόσβασης

Αυτές είναι συνήθεις υπηρεσίες απομακρυσμένης πρόσβασης σε συστήματα macOS.<sup>[[11]](#references)</sup>\
Μπορείτε να ενεργοποιήσετε/απενεργοποιήσετε αυτές τις υπηρεσίες στις `System Settings` --> `Sharing`<sup>[[1]](#references)</sup>

- Το **VNC**, γνωστό ως «Κοινή χρήση οθόνης» (tcp:5900)
- Το **SSH**, με την ονομασία «Απομακρυσμένη σύνδεση» (tcp:22)
- Το **Apple Remote Desktop** (ARD), ή «Απομακρυσμένη διαχείριση» (tcp:3283, tcp:5900)
- Το **AppleEvent**, γνωστό ως «Απομακρυσμένο Apple Event» (tcp:3031)

Ελέγξτε αν κάποια είναι ενεργοποιημένη εκτελώντας:

```bash
rmMgmt=$(netstat -na | grep LISTEN | grep tcp46 | grep "*.3283" | wc -l);
scrShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.5900" | wc -l);
flShrng=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | egrep "\\*.88|\\*.445|\\*.548" | wc -l);
rLgn=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.22" | wc -l);
rAE=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.3031" | wc -l);
bmM=$(netstat -na | grep LISTEN | egrep 'tcp4|tcp6' | grep "*.4488" | wc -l);
printf "\nThe following services are OFF if '0', or ON otherwise:\nScreen Sharing: %s\nFile Sharing: %s\nRemote Login: %s\nRemote Mgmt: %s\nRemote Apple Events: %s\nBack to My Mac: %s\n\n" "$scrShrng" "$flShrng" "$rLgn" "$rmMgmt" "$rAE" "$bmM";
```

### <span class="translation-source-anchor" id="enumerating-sharing-configuration-locally"></span>Καταγραφή των ρυθμίσεων κοινής χρήσης τοπικά

Όταν έχετε ήδη δυνατότητα τοπικής εκτέλεσης κώδικα σε Mac, **ελέγξτε την ρυθμισμένη κατάσταση** και όχι μόνο τις θύρες που ακούν. Τα `systemsetup` και `launchctl` συνήθως δείχνουν αν η υπηρεσία είναι ενεργοποιημένη από τον διαχειριστή, ενώ τα `kickstart` και `system_profiler` βοηθούν στην επιβεβαίωση της πραγματικής ρύθμισης ARD/Κοινής χρήσης:

```bash
system_profiler SPSharingDataType
sudo /usr/sbin/systemsetup -getremotelogin
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -status
sudo launchctl print-disabled system | egrep 'com.apple.screensharing|com.apple.AEServer|ssh'
```

### <span class="translation-source-anchor" id="pentesting-ard"></span>Έλεγχος διείσδυσης στο ARD

Το Apple Remote Desktop (ARD) είναι μια βελτιωμένη έκδοση του [Virtual Network Computing (VNC)](https://en.wikipedia.org/wiki/Virtual_Network_Computing), προσαρμοσμένη στο macOS και με πρόσθετες δυνατότητες. Μια αξιοσημείωτη ευπάθεια του ARD είναι η μέθοδος ελέγχου ταυτότητας για τον κωδικό πρόσβασης της οθόνης ελέγχου, η οποία χρησιμοποιεί μόνο τους πρώτους 8 χαρακτήρες του κωδικού πρόσβασης, με αποτέλεσμα να είναι ευάλωτη σε [επιθέσεις ωμής βίας](https://thudinh.blogspot.com/2017/09/brute-forcing-passwords-with-thc-hydra.html) με εργαλεία όπως το Hydra ή το [GoRedShell](https://github.com/ahhh/GoRedShell/), καθώς δεν υπάρχουν προεπιλεγμένα όρια ρυθμού.<sup>[[2]](#references)</sup>

Οι ευάλωτες περιπτώσεις μπορούν να εντοπιστούν με το σενάριο `vnc-info` του **nmap**. Οι υπηρεσίες που υποστηρίζουν `VNC Authentication (2)` είναι ιδιαίτερα ευάλωτες σε επιθέσεις ωμής βίας λόγω της περικοπής των κωδικών πρόσβασης στους 8 χαρακτήρες.

Για να ενεργοποιήσετε το ARD για διάφορες εργασίες διαχείρισης, όπως κλιμάκωση προνομίων, πρόσβαση στο γραφικό περιβάλλον ή παρακολούθηση χρηστών, χρησιμοποιήστε την ακόλουθη εντολή:

```bash
sudo /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/Resources/kickstart -activate -configure -allowAccessFor -allUsers -privs -all -clientopts -setmenuextra -menuextra yes
```

Το ARD παρέχει ευέλικτα επίπεδα ελέγχου, όπως παρατήρηση, κοινόχρηστο έλεγχο και πλήρη έλεγχο, ενώ οι συνεδρίες παραμένουν ενεργές ακόμη και μετά την αλλαγή κωδικών πρόσβασης χρηστών. Επιτρέπει την απευθείας αποστολή εντολών Unix και την εκτέλεσή τους ως root για χρήστες με δικαιώματα διαχείρισης. Ο προγραμματισμός εργασιών και η απομακρυσμένη αναζήτηση Spotlight είναι αξιοσημείωτες δυνατότητες, καθώς διευκολύνουν τις απομακρυσμένες αναζητήσεις ευαίσθητων αρχείων σε πολλαπλά μηχανήματα με ελάχιστη επιβάρυνση.

Από την οπτική γωνία ενός χειριστή, η έκδοση **Monterey 12.1+ άλλαξε τις ροές εργασιών απομακρυσμένης ενεργοποίησης** σε διαχειριζόμενους στόλους. Αν έχετε ήδη τον έλεγχο του MDM του θύματος, η εντολή `EnableRemoteDesktop` της Apple είναι συχνά ο απλούστερος τρόπος ενεργοποίησης της λειτουργίας απομακρυσμένης επιφάνειας εργασίας σε νεότερα συστήματα. Αν έχετε ήδη αποκτήσει πρόσβαση στον κεντρικό υπολογιστή, το `kickstart` παραμένει χρήσιμο για την επιθεώρηση ή την αναδιαμόρφωση των προνομίων ARD από τη γραμμή εντολών.

#### <span class="translation-source-anchor" id="apple-screen-sharing-rfb-003889--security-type-36-pre-auth-file-copy-abuse"></span>Κατάχρηση αντιγραφής αρχείων πριν από τον έλεγχο ταυτότητας στο Apple Screen Sharing (RFB 003.889 / τύπος ασφαλείας 36)

Πρόσφατη έρευνα για το `screensharingd` έδειξε ότι το Apple Screen Sharing δεν χρησιμοποιεί πάντα μόνο τον κλασικό έλεγχο ταυτότητας VNC: οι νεότερες εκδόσεις χρησιμοποιούν το **RFB `003.889`** και ανακοινώνουν **τύπο ασφαλείας `36`**, όπου ο έλεγχος ταυτότητας **SRP** γίνεται πρώτα και το **ChaCha20-Poly1305** εγκαθίσταται μόνο αφού ολοκληρωθεί με επιτυχία το `ccsrp_server_verify_session`. Η δημόσια αναφορά αναφέρει ότι το σφάλμα διορθώθηκε στο **macOS Tahoe 26.6** (**27 Ιουλίου 2026**).<sup>[[8]](#references)</sup><sup>[[9]](#references)</sup>

Ένα χρήσιμο μοτίβο που αξίζει να θυμάστε είναι η **παράκαμψη του parser μέσω παρωχημένης κατάστασης**: μετά από επιτυχή ανάγνωση μήκους 4 byte, κάθε κλάδος υπέρβασης μεγέθους/σφάλματος πρέπει να επιστρέφει νέο σφάλμα. Σε επηρεαζόμενες εκδόσεις, ένα μήκος πλαισίου SRP σε big-endian μορφή **`>= 32768`** κάνει τη διαδρομή απόρριψης να επαναχρησιμοποιεί την προηγούμενη επιτυχία του `NetBufferRead` (`0`), με αποτέλεσμα ο καλών να ορίζει τη συνεδρία ως πιστοποιημένη, παρότι δεν εκτελέστηκε απόδειξη κωδικού πρόσβασης και δεν εγκαταστάθηκε κρυπτογράφηση μεταφοράς. Επειδή τα μη αναγνωσμένα byte παραμένουν στο κοινόχρηστο buffer υποδοχής, ένας εισβολέας μπορεί να **στείλει σε σωλήνωση κακοσχηματισμένα δεδομένα SRP και μηνύματα RFB μετά την πιστοποίηση στην ίδια ριπή TCP** , ώστε να αναλυθούν ως **μη κρυπτογραφημένη πιστοποιημένη κίνηση**.<sup>[[8]](#references)</sup>

Μετά την παράκαμψη, το ιδιόκτητο μήνυμα **αντιγραφής αρχείων** της Apple **`0x22`** μετατρέπεται σε **δυνατότητα ανάγνωσης/εγγραφής αρχείων ως root** , επειδή το `screensharingd` εκτελείται ως root:<sup>[[8]](#references)</sup>

```text
[u8 0x22][u8 sub][be32 L]
[be16 ver][be16 kind][be32 sid][be32 arg]
[L-12 bytes payload]
```

- `kind=1` / `StartFileSend`: ανάγνωση αυθαίρετου αρχείου
- `kind=2` / `StartFileReceive`: εγγραφή αυθαίρετου αρχείου
- Διαφορετικές τιμές `sid` επιτρέπουν την αποστολή πολλών συναλλαγών σε σωλήνωση μέσα σε μία σύνδεση
- Στο `kind=101` (`NewItem`), ορίστε το byte `14` / `arg[0]` σε `0x01` για κανονικό αρχείο, τη μετατόπιση φορτίου `+42` σε **μη μηδενικό** μέγεθος αρχείου σε big-endian μορφή και τη μετατόπιση φορτίου `+0x5a` στην επιθυμητή λειτουργία Unix (`0600` αν στοχεύετε αρχείο crontab)

Ενδιαφέρουσες δυνατότητες περαιτέρω αξιοποίησης μετά την εγγραφή σε διαδρομές με δυνατότητα εγγραφής περιλαμβάνουν τα **`/etc/sudoers.d/`**, **`/etc/zshenv`**, **`/Library/LaunchDaemons/`** και **`/var/root/.ssh/authorized_keys`**. **Το SIP δεν εμποδίζει την παράκαμψη πιστοποίησης ή την ανάγνωση αρχείων ως root**, αλλά πράγματι αποκλείει ορισμένους προορισμούς εγγραφής, όπως το **`/var/at`**, επομένως η εκτέλεση μέσω cron λειτουργεί μόνο όταν το SIP είναι απενεργοποιημένο. Σε συστήματα με τις προεπιλεγμένες ρυθμίσεις και ενεργοποιημένο το SIP, σκεφτείτε με όρους **«εγγραφής αρχείου ως root σε προνομιούχα αρχεία που καταναλώνονται αυτόματα»** , όχι άμεσης εκτέλεσης κώδικα.<sup>[[8]](#references)</sup>

Μια άλλη παγίδα του SRP από την ίδια έρευνα: οι διακομιστές πρέπει να επικυρώνουν ότι **`A mod N != 0`** (σύμφωνα με το RFC 5054), όχι απλώς το `A > 0`. Η αποδοχή του **`A = N`** μπορεί να εξαναγκάσει το κοινόχρηστο μυστικό να γίνει μηδέν και να υπονομεύσει την επαλήθευση του κωδικού πρόσβασης.<sup>[[8]](#references)</sup><sup>[[10]](#references)</sup>

**Ιδέες για εντοπισμό**

- Συνεδρίες τύπου ασφάλειας `36` όπου το μήκος του πρώτου πλαισίου SRP είναι **`>= 32768`**
- Συνεδρίες που αρχίζουν να επεξεργάζονται μη κρυπτογραφημένη κίνηση αντιγραφής αρχείων **`0x22`** πριν από οποιαδήποτε επιτυχή απόδειξη SRP / εγκατάσταση κρυπτογράφησης
- Επαναλαμβανόμενες σύντομες προσπάθειες επανασύνδεσης στο **TCP/5900** μαζί με πολλαπλές τιμές `sid` αντιγραφής αρχείων σε μία ριπή
- Απρόσμενη δημιουργία των **`/etc/zshenv`**, **`/etc/sudoers.d/*`**, **`/Library/LaunchDaemons/*.plist`**, ή του **`/var/root/.ssh/authorized_keys`** μετά από έκθεση στην Κοινή χρήση οθόνης

### <span class="translation-source-anchor" id="pentesting-remote-apple-events-rae--eppc"></span>Δοκιμές διείσδυσης σε απομακρυσμένα συμβάντα Apple (RAE / EPPC)

Η Apple ονομάζει αυτή τη δυνατότητα **Απομακρυσμένη δέσμη ενεργειών εφαρμογών** στις σύγχρονες Ρυθμίσεις συστήματος. Στο παρασκήνιο, εκθέτει απομακρυσμένα το **Apple Event Manager** μέσω **EPPC** στη θύρα **TCP/3031** , μέσω της υπηρεσίας `com.apple.AEServer`. Η Palo Alto Unit 42 το ανέδειξε ξανά ως πρακτική δυνατότητα **πλευρικής μετακίνησης σε macOS** , επειδή έγκυρα διαπιστευτήρια και μια ενεργοποιημένη υπηρεσία RAE επιτρέπουν σε έναν χειριστή να ελέγχει προγραμματίσιμες εφαρμογές σε απομακρυσμένο Mac.<sup>[[6]](#references)</sup>

Χρήσιμοι έλεγχοι:

```bash
sudo /usr/sbin/systemsetup -getremoteappleevents
sudo launchctl print-disabled system | grep AEServer
lsof -nP -iTCP:3031 -sTCP:LISTEN
```

Αν έχετε ήδη δικαιώματα διαχειριστή/root στον στόχο και θέλετε να το ενεργοποιήσετε:

```bash
sudo /usr/sbin/systemsetup -setremoteappleevents on
```

Βασικός έλεγχος συνδεσιμότητας από άλλο Mac:

```bash
osascript -e 'tell application "Finder" of machine "eppc://user:pass@192.0.2.10" to get name of startup disk'
```

Στην πράξη, η κατάχρηση δεν περιορίζεται στο Finder. Κάθε **εφαρμογή με δυνατότητα εκτέλεσης σεναρίων** που δέχεται τα απαιτούμενα συμβάντα Apple αποτελεί επιφάνεια απομακρυσμένης επίθεσης, γεγονός που καθιστά το RAE ιδιαίτερα ενδιαφέρον μετά την υποκλοπή διαπιστευτηρίων σε εσωτερικά δίκτυα macOS.

#### <span class="translation-source-anchor" id="recent-screen-sharing--ard-vulnerabilities-2023-2025"></span>Πρόσφατες ευπάθειες της Κοινής χρήσης οθόνης / ARD (2023-2025)

| Έτος | CVE | Στοιχείο | Επιπτώσεις | Διορθώθηκε στην |
|------|-----|-----------|--------|----------|
|2023|CVE-2023-42940|Κοινή χρήση οθόνης|Η εσφαλμένη απόδοση μιας συνεδρίας θα μπορούσε να προκαλέσει τη μετάδοση *λάθος* επιφάνειας εργασίας ή παραθύρου, με αποτέλεσμα τη διαρροή ευαίσθητων πληροφοριών|macOS Sonoma 14.2.1 (Δεκ. 2023) <sup>[[3]](#references)</sup>|
|2024|CVE-2024-44248|Διακομιστής Κοινής χρήσης οθόνης|Ένας χρήστης με πρόσβαση στην κοινή χρήση οθόνης ενδέχεται να μπορεί να δει την **οθόνη άλλου χρήστη** λόγω προβλήματος στη διαχείριση κατάστασης|macOS Ventura 13.7.2 / Sonoma 14.7.2 / Sequoia 15.1 (Οκτ.-Δεκ. 2024) <sup>[[7]](#references)</sup>|

**Συμβουλές ενίσχυσης της ασφάλειας**

* Απενεργοποιείτε την *Κοινή χρήση οθόνης*/*Απομακρυσμένη διαχείριση* όταν δεν είναι απολύτως απαραίτητη.
* Διατηρείτε το macOS πλήρως ενημερωμένο (η Apple συνήθως διαθέτει διορθώσεις ασφαλείας για τις τρεις τελευταίες κύριες εκδόσεις).
* Χρησιμοποιείτε **ισχυρό συνθηματικό** *και* απενεργοποιείτε, όταν είναι δυνατό, την επιλογή *«Οι προβολείς VNC μπορούν να ελέγχουν την οθόνη με συνθηματικό»* **απενεργοποιημένη** .
* Τοποθετήστε την υπηρεσία πίσω από VPN αντί να εκθέτετε τις θύρες TCP 5900/3283 στο Internet.
* Προσθέστε έναν κανόνα στο τείχος προστασίας εφαρμογών, ώστε να περιορίσετε το `ARDAgent` στο τοπικό υποδίκτυο:

  ```bash
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --add /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent
  sudo /usr/libexec/ApplicationFirewall/socketfilterfw --setblockapp /System/Library/CoreServices/RemoteManagement/ARDAgent.app/Contents/MacOS/ARDAgent on
  ```

---

## <span class="translation-source-anchor" id="bonjour-protocol"></span>Πρωτόκολλο Bonjour

Το Bonjour, μια τεχνολογία σχεδιασμένη από την Apple, επιτρέπει σε **συσκευές στο ίδιο δίκτυο να εντοπίζουν τις υπηρεσίες που προσφέρουν μεταξύ τους**. Γνωστό επίσης ως Rendezvous, **Zero Configuration** ή Zeroconf, επιτρέπει σε μια συσκευή να συνδεθεί σε ένα δίκτυο TCP/IP, να **επιλέξει αυτόματα μια διεύθυνση IP** και να κοινοποιήσει τις υπηρεσίες της σε άλλες συσκευές του δικτύου.

Η δικτύωση μηδενικών ρυθμίσεων που παρέχεται από το Bonjour διασφαλίζει ότι οι συσκευές μπορούν να:

- **Λαμβάνουν αυτόματα μια διεύθυνση IP** , ακόμη και όταν δεν υπάρχει διακομιστής DHCP.
- Εκτελούν **αντιστοίχιση ονόματος σε διεύθυνση** χωρίς να απαιτείται διακομιστής DNS.
- **Εντοπίζουν υπηρεσίες** που είναι διαθέσιμες στο δίκτυο.

Οι συσκευές που χρησιμοποιούν το Bonjour εκχωρούν στον εαυτό τους μια **διεύθυνση IP από το εύρος 169.254/16** και επαληθεύουν ότι είναι μοναδική στο δίκτυο. Οι Mac διατηρούν μια εγγραφή στον πίνακα δρομολόγησης για αυτό το υποδίκτυο, κάτι που μπορεί να επαληθευτεί με την εντολή `netstat -rn | grep 169`.

Για το DNS, το Bonjour χρησιμοποιεί το **πρωτόκολλο Multicast DNS (mDNS)**. Το mDNS λειτουργεί μέσω της **θύρας 5353/UDP**, χρησιμοποιώντας **τυπικά ερωτήματα DNS** , αλλά απευθύνοντάς τα στη **διεύθυνση multicast 224.0.0.251**. Με αυτόν τον τρόπο, όλες οι συσκευές που ακούν στο δίκτυο μπορούν να λαμβάνουν τα ερωτήματα και να απαντούν σε αυτά, διευκολύνοντας την ενημέρωση των εγγραφών τους.

Κατά τη σύνδεσή της στο δίκτυο, κάθε συσκευή επιλέγει μόνη της ένα όνομα, το οποίο συνήθως τελειώνει σε **.local** και μπορεί να προέρχεται από το όνομα κεντρικού υπολογιστή ή να δημιουργείται τυχαία.

Ο εντοπισμός υπηρεσιών στο δίκτυο διευκολύνεται από το **DNS Service Discovery (DNS-SD)**. Αξιοποιώντας τη μορφή των εγγραφών DNS SRV, το DNS-SD χρησιμοποιεί **εγγραφές DNS PTR** για να επιτρέπει την καταχώριση πολλών υπηρεσιών. Ένας πελάτης που αναζητά μια συγκεκριμένη υπηρεσία ζητά μια εγγραφή PTR για το `<Service>.<Domain>`, λαμβάνοντας ως απάντηση μια λίστα εγγραφών PTR με μορφή `<Instance>.<Service>.<Domain>`, αν η υπηρεσία είναι διαθέσιμη από πολλούς κεντρικούς υπολογιστές.

Το βοηθητικό πρόγραμμα `dns-sd` μπορεί να χρησιμοποιηθεί για τον **εντοπισμό και τη διαφήμιση υπηρεσιών δικτύου**. Ακολουθούν ορισμένα παραδείγματα χρήσης:

### <span class="translation-source-anchor" id="searching-for-ssh-services"></span>Αναζήτηση υπηρεσιών SSH

Για την αναζήτηση υπηρεσιών SSH στο δίκτυο, χρησιμοποιείται η ακόλουθη εντολή:

```bash
dns-sd -B _ssh._tcp
```

Αυτή η εντολή ξεκινά την αναζήτηση υπηρεσιών \_ssh.\_tcp και εμφανίζει λεπτομέρειες, όπως χρονική σήμανση, σημαίες, διεπαφή, τομέα, τύπο υπηρεσίας και όνομα στιγμιοτύπου.

### <span class="translation-source-anchor" id="advertising-an-http-service"></span>Διαφήμιση υπηρεσίας HTTP

Για να διαφημίσετε μια υπηρεσία HTTP, μπορείτε να χρησιμοποιήσετε:

```bash
dns-sd -R "Index" _http._tcp . 80 path=/index.html
```

Αυτή η εντολή καταχωρίζει μια υπηρεσία HTTP με όνομα "Index" στη θύρα 80 και διαδρομή `/index.html`.

Για να αναζητήσετε στη συνέχεια υπηρεσίες HTTP στο δίκτυο:

```bash
dns-sd -B _http._tcp
```

Όταν ξεκινά μια υπηρεσία, ανακοινώνει τη διαθεσιμότητά της σε όλες τις συσκευές του υποδικτύου μεταδίδοντας την παρουσία της μέσω multicast. Οι συσκευές που ενδιαφέρονται για αυτές τις υπηρεσίες δεν χρειάζεται να στείλουν αιτήματα, αλλά απλώς να ακούν αυτές τις ανακοινώσεις.

Για μια πιο εύχρηστη διεπαφή, η εφαρμογή **Discovery - DNS-SD Browser** , διαθέσιμη στο Apple App Store, μπορεί να απεικονίσει τις υπηρεσίες που προσφέρονται στο τοπικό σας δίκτυο.

Εναλλακτικά, μπορούν να γραφτούν προσαρμοσμένα σκριπτ για την περιήγηση και τον εντοπισμό υπηρεσιών με τη βιβλιοθήκη `python-zeroconf`. Το σκριπτ [**python-zeroconf**](https://github.com/jstasiak/python-zeroconf) δείχνει πώς δημιουργείται ένα πρόγραμμα περιήγησης υπηρεσιών για υπηρεσίες `_http._tcp.local.` και πώς εκτυπώνει τις υπηρεσίες που προστίθενται ή καταργούνται:

```python
from zeroconf import ServiceBrowser, Zeroconf

class MyListener:

    def remove_service(self, zeroconf, type, name):
        print("Service %s removed" % (name,))

    def add_service(self, zeroconf, type, name):
        info = zeroconf.get_service_info(type, name)
        print("Service %s added, service info: %s" % (name, info))

zeroconf = Zeroconf()
listener = MyListener()
browser = ServiceBrowser(zeroconf, "_http._tcp.local.", listener)
try:
    input("Press enter to exit...\n\n")
finally:
    zeroconf.close()
```

### <span class="translation-source-anchor" id="macos-specific-bonjour-hunting"></span>Αναζήτηση Bonjour ειδικά για macOS

Στα δίκτυα macOS, το Bonjour είναι συχνά ο ευκολότερος τρόπος για να εντοπίσετε **επιφάνειες απομακρυσμένης διαχείρισης** χωρίς να αγγίξετε απευθείας τον στόχο. Το ίδιο το Apple Remote Desktop μπορεί να εντοπίζει πελάτες μέσω Bonjour, επομένως τα ίδια δεδομένα εντοπισμού είναι χρήσιμα και για έναν εισβολέα.

```bash
# Enumerate every advertised service type first
dns-sd -B _services._dns-sd._udp local

# Then look for common macOS admin surfaces
dns-sd -B _rfb._tcp local      # Screen Sharing / VNC
dns-sd -B _ssh._tcp local      # Remote Login
dns-sd -B _eppc._tcp local     # Remote Apple Events / EPPC

# Resolve a specific instance to hostname, port and TXT data
dns-sd -L "<Instance>" _rfb._tcp local
dns-sd -L "<Instance>" _eppc._tcp local
```

Για πιο εκτεταμένες τεχνικές **πλαστογράφησης mDNS, προσποίησης ταυτότητας και εντοπισμού μεταξύ υποδικτύων** , δείτε την ειδική σελίδα:

{{#ref}}
../../network-services-pentesting/5353-udp-multicast-dns-mdns.md
{{#endref}}

### <span class="translation-source-anchor" id="enumerating-bonjour-over-the-network"></span>Απαρίθμηση Bonjour μέσω δικτύου

* **Nmap NSE** – εντοπισμός υπηρεσιών που διαφημίζονται από έναν μεμονωμένο κεντρικό υπολογιστή:

  ```bash
  nmap -sU -p 5353 --script=dns-service-discovery <target>
  ```

  Το σκριπτ `dns-service-discovery` στέλνει ένα ερώτημα `_services._dns-sd._udp.local` και, στη συνέχεια, απαριθμεί κάθε διαφημιζόμενο τύπο υπηρεσίας. 

* **mdns_recon** – εργαλείο Python που σαρώνει ολόκληρες περιοχές αναζητώντας *εσφαλμένα διαμορφωμένους* αποκρινόμενους mDNS που απαντούν σε ερωτήματα unicast (χρήσιμο για τον εντοπισμό συσκευών με πρόσβαση από άλλα υποδίκτυα/WAN):

  ```bash
  git clone https://github.com/chadillac/mdns_recon && cd mdns_recon
  python3 mdns_recon.py -r 192.0.2.0/24 -s _ssh._tcp.local
  ```

  Αυτό θα επιστρέψει κεντρικούς υπολογιστές που εκθέτουν SSH μέσω Bonjour εκτός του τοπικού συνδέσμου. 

### <span class="translation-source-anchor" id="security-considerations--recent-vulnerabilities-2024-2025"></span>Θέματα ασφάλειας και πρόσφατες ευπάθειες (2024-2025)

| Έτος | CVE | Σοβαρότητα | Ζήτημα | Διορθώθηκε στην έκδοση |
|------|-----|----------|-------|------------|
|2024|CVE-2024-44183|Μεσαία|Ένα λογικό σφάλμα στο *mDNSResponder* επέτρεπε σε ένα ειδικά διαμορφωμένο πακέτο να προκαλέσει **άρνηση υπηρεσίας**|macOS Ventura 13.7 / Sonoma 14.7 / Sequoia 15.0 (Σεπ. 2024) <sup>[[4]](#references)</sup>|
|2025|CVE-2025-31222|Υψηλή|Ένα ζήτημα ορθότητας στο *mDNSResponder* μπορούσε να αξιοποιηθεί για **τοπική κλιμάκωση προνομίων**|macOS Ventura 13.7.6 / Sonoma 14.7.6 / Sequoia 15.5 (Μάιος 2025) <sup>[[5]](#references)</sup>|

**Οδηγίες μετριασμού κινδύνων**

1. Περιορίστε το UDP 5353 στο εύρος *τοπικού συνδέσμου* – αποκλείστε το ή περιορίστε τον ρυθμό μετάδοσής του σε ασύρματους ελεγκτές, δρομολογητές και τείχη προστασίας συστημάτων.
2. Απενεργοποιήστε πλήρως το Bonjour σε συστήματα που δεν χρειάζονται ανακάλυψη υπηρεσιών:

   ```bash
   sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
   ```
3. Σε περιβάλλοντα όπου απαιτείται το Bonjour εσωτερικά, αλλά δεν πρέπει ποτέ να περνά τα όρια του δικτύου, χρησιμοποιήστε περιορισμούς προφίλ *Δέκτη AirPlay* (MDM) ή διακομιστή μεσολάβησης mDNS.
4. Ενεργοποιήστε την **Προστασία ακεραιότητας συστήματος (SIP)** και διατηρείτε το macOS ενημερωμένο – και τα δύο παραπάνω ευπαθή σημεία διορθώθηκαν γρήγορα, αλλά για πλήρη προστασία απαιτούσαν να είναι ενεργοποιημένο το SIP.

### <span class="translation-source-anchor" id="disabling-bonjour"></span>Απενεργοποίηση του Bonjour

Αν υπάρχουν ανησυχίες για την ασφάλεια ή άλλοι λόγοι για να απενεργοποιήσετε το Bonjour, μπορείτε να το απενεργοποιήσετε με την ακόλουθη εντολή:

```bash
sudo launchctl unload -w /System/Library/LaunchDaemons/com.apple.mDNSResponder.plist
```

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Το εγχειρίδιο του χάκερ Mac](https://www.amazon.com/-/es/Charlie-Miller-ebook-dp-B004U7MUMU/dp/B004U7MUMU/ref=mt_other?_encoding=UTF8&me=&qid=)
- [2] [LockBoxx - Επιχειρήσεις Red Team στο macOS 206: ARD (Πρωτόκολλο απομακρυσμένης επιφάνειας εργασίας της Apple)](https://lockboxx.blogspot.com/2019/07/macos-red-teaming-206-ard-apple-remote.html)
- [3] [NVD – CVE-2023-42940](https://nvd.nist.gov/vuln/detail/CVE-2023-42940)
- [4] [NVD – CVE-2024-44183](https://nvd.nist.gov/vuln/detail/CVE-2024-44183)
- [5] [NVD – CVE-2025-31222](https://nvd.nist.gov/vuln/detail/CVE-2025-31222)
- [6] [Palo Alto Unit 42 - Πλευρική μετακίνηση στο macOS: Μοναδικές και δημοφιλείς τεχνικές και παραδείγματα από πραγματικές επιθέσεις](https://unit42.paloaltonetworks.com/unique-popular-techniques-lateral-movement-macos/)
- [7] [Υποστήριξη Apple - Πληροφορίες για το περιεχόμενο ασφαλείας του macOS Sonoma 14.7.2](https://support.apple.com/en-us/121840)
- [8] [Εκτέλεση απομακρυσμένου κώδικα πριν από τον έλεγχο ταυτότητας στην Κοινή χρήση οθόνης της Apple](https://warez.sl0p.foo/apple-screensharing-rce/)
- [9] [Υποστήριξη Apple - Πληροφορίες για το περιεχόμενο ασφαλείας του macOS Tahoe 26.6](https://support.apple.com/en-us/128067)
- [10] [RFC 5054 - Χρήση του πρωτοκόλλου Secure Remote Password (SRP) για έλεγχο ταυτότητας TLS](https://www.rfc-editor.org/rfc/rfc5054)
- [11] [Η τέχνη του κακόβουλου λογισμικού για Mac, Τόμος I: Ανάλυση - Patrick Wardle](https://taomm.org/)

{{#include ../../banners/hacktricks-training.md}}
