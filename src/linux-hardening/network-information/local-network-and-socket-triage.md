# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>Διαλογή τοπικού δικτύου και υποδοχών

{{#include ../../banners/hacktricks-training.md}}

Αφού αποκτήσετε πρόσβαση σε ένα κέλυφος σε έναν κεντρικό υπολογιστή Linux, οι πιο χρήσιμοι στόχοι δικτύου συχνά δεν είναι εκτεθειμένοι εξωτερικά. Υπηρεσίες αποκλειστικά στη loopback, δίκτυα veth, υποδοχές Unix, προσωρινές θύρες ακρόασης, καταγραφές πακέτων και τοπικοί κανόνες τείχους προστασίας μπορούν να αποκαλύψουν διαπιστευτήρια ή επιφάνειες επίθεσης προσβάσιμες μόνο τοπικά.

Αυτή η σελίδα εστιάζει σε πρακτικές τεχνικές τοπικής μετα-εκμετάλλευσης και όχι σε γενικές δοκιμές διείσδυσης απομακρυσμένων δικτύων. Δείτε την ενότητα [Πληροφορίες δικτύου](./) για τις σχετικές διαδικασίες.

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>Καταγραφή loopback και τοπικών υπηρεσιών

Ξεκινήστε εντοπίζοντας τις υπηρεσίες που ακούν, τις διευθύνσεις στις οποίες είναι δεσμευμένες και τη διεργασία που τις κατέχει, εφόσον το επιτρέπουν τα δικαιώματα.<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

Σημαντικά μοτίβα:

- `127.0.0.1:<port>` ή `[::1]:<port>`: εξ ορισμού, είναι προσβάσιμες μόνο από τον κεντρικό υπολογιστή.<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`: προσβάσιμη σε όλες τις διεπαφές IPv4, εκτός αν φιλτράρεται.<sup>[[3]](#references)</sup>
- `10.0.0.0/8`, `172.16.0.0/12` ή `192.168.0.0/16` σε `veth*`, `docker*`, `br-*`, `cni*`: πιθανότατα δίκτυα κοντέινερ ή τοπικού εργαστηρίου.<sup>[[23]](#references)[[24]](#references)</sup>
- Υποδοχές Unix στους καταλόγους `/run`, `/var/run`, `/tmp` ή σε καταλόγους εφαρμογών: τοπικές επιφάνειες IPC.<sup>[[5]](#references)</sup>

Για το ιστορικό [πρόβλημα ανάλυσης υποδοχής του snapd, CVE-2019-7304](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing), ελέγξτε την εκτελούμενη υπηρεσία δαίμονα, την τοπική υποδοχή API της και την εγκατεστημένη αναθεώρηση πακέτου ή snap σε σχέση με την επιδιόρθωση για τη συγκεκριμένη διανομή. Το σφάλμα αφορούσε την επικύρωση από το snapd της διεύθυνσης υποδοχής ενός ομότιμου συστήματος, όχι το `snap-confine`· ένα αρχείο `snap-confine` με set-user-ID ή μια συμβολοσειρά έκδοσης upstream από μόνη της δεν αρκεί για να αποδείξει ότι υπάρχει έκθεση. Το Ubuntu διέθεσε διορθώσεις σε εκδόσεις πακέτων ειδικές για κάθε έκδοση, ενώ το snapd ενδέχεται να είχε ανανεωθεί από snap ανεξάρτητα από το πακέτο της διανομής. Επιβεβαιώστε την πραγματική έκδοση που εκτελείται και την προσβασιμότητα της τοπικής υποδοχής πριν αξιολογήσετε το όριο του προνομιούχου API. Η παθητική απαρίθμηση δεν πρέπει να στέλνει ειδικά διαμορφωμένο αίτημα υποδοχής ούτε να εγκαθιστά snap.

Ένας ακροατής loopback που εκκινείται μέσω του [`socat` με `EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html) μπορεί να προωθήσει την είσοδο τοπικού πελάτη σε ξεχωριστό πρόγραμμα. Συσχετίστε την εντολή του ακροατή, τη διαδρομή του εκτελέσιμου αρχείου, την αποτελεσματική ταυτότητα της θυγατρικής διεργασίας, την τοπική προσβασιμότητα και τον έλεγχο ταυτότητας προτού θεωρήσετε μια προσαρμοσμένη υπηρεσία που ανήκει στον root πιθανό στοιχείο κλιμάκωσης προνομίων. Ένα σφάλμα ασφάλειας μνήμης ή μια μη ασφαλής διαδρομή από είσοδο σε εντολή απαιτεί στοιχεία από το συγκεκριμένο δυαδικό αρχείο και την έκδοσή του· ο αριθμός θύρας, η διεργασία `socat` ή το ότι ανήκει στον root δεν αρκούν από μόνα τους για να το αποδείξουν. Η παθητική απαρίθμηση πρέπει να περιορίζεται στα μεταδεδομένα διεργασιών, υποδοχών και αρχείων, χωρίς να στέλνει είσοδο στην υπηρεσία.

Ένας τοπικός Salt master μπορεί να ακούει στις θύρες TCP 4505 και 4506, ακόμη και στη loopback ή σε θύρα του κεντρικού υπολογιστή που δημοσιεύεται από κοντέινερ. Οι [σημειώσεις έκδοσης 3000.2 του Salt](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html) περιγράφουν ένα ελάττωμα πρόσβασης σε μεθόδους χωρίς έλεγχο ταυτότητας, το CVE-2020-11651, το οποίο διορθώθηκε στις upstream εκδόσεις 2019.2.4 και 3000.2. Συσχετίστε τον ακροατή με την πραγματική διεργασία `salt-master`, τη διεπαφή στην οποία είναι προσβάσιμη, το εγκατεστημένο πακέτο και τις διορθώσεις του προμηθευτή, καθώς και την αποτελεσματική ταυτότητα του κοντέινερ ή του κεντρικού υπολογιστή, προτού θεωρήσετε ότι αποτελεί στοιχείο κλιμάκωσης προνομίων· μια θύρα ή μια upstream έκδοση από μόνη της δεν αποτελεί απόδειξη. Αν ο master εκτελείται μέσα σε κοντέινερ, η επίδραση στα δικαιώματα root του κεντρικού υπολογιστή αφορά ξεχωριστό όριο: επιβεβαιώστε ότι έχει προσαρτηθεί στο κοντέινερ και είναι προσβάσιμη από αυτό μια χρησιμοποιήσιμη υποδοχή API του περιβάλλοντος εκτέλεσης του κεντρικού υπολογιστή. Η παθητική απαρίθμηση δεν πρέπει να υποβάλλει ερώτημα στον διακομιστή αιτημάτων Salt ούτε να δημιουργεί κοντέινερ για να καθορίσει αν υπάρχει έκθεση. Δείτε την [τεκμηρίωση θυρών του Salt](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html) και τη [διαλογή ζητημάτων του API χρόνου εκτέλεσης](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md).

Αντιστοιχίστε τις τοπικές θύρες με ελαφριές διερευνητικές δοκιμές.<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

Χρησιμοποιήστε το `nmap` τοπικά, όταν είναι διαθέσιμο.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>Υπηρεσίες που ενεργοποιούνται μέσω υποδοχών και κληρονομημένη πρόσβαση δικτύου

Ένας ακροατής που ανήκει στο systemd μπορεί να εκκινήσει μια ανενεργή υπηρεσία με την πρώτη σύνδεση. Μην απορρίπτετε ένα τελικό σημείο μόνο και μόνο επειδή ο δαίμονάς του απουσιάζει από το `ps`.<sup>[[29]](#references)</sup>

Αντιστοιχίστε τις διευθύνσεις υποδοχών στις μονάδες που ενεργοποιούν. Το `--all` περιλαμβάνει ανενεργές μονάδες υποδοχών, επομένως συσχετίστε την καταχώριση με το `ActiveState` και τους ενεργούς ακροατές. Η εντολή του διαχειριστή χρήστη καλύπτει τον διαχειριστή του τρέχοντος χρήστη, όχι τις υποδοχές όλων των χρηστών.<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

Αντικαταστήστε το `app.socket` με μια μονάδα που εντοπίσατε και ακολουθήστε τον στόχο `ACTIVATES`/`Triggers` της. Με `Accept=yes`, εξετάστε το αντίστοιχο πρότυπο `app@.service` και τυχόν ενεργό στιγμιότυπο, αντί να υποθέσετε ότι πρόκειται για `app.service`.<sup>[[29]](#references)</sup> Διαβάστε και τα δύο αρχεία μονάδων και τα αρχεία συμπληρωματικών ρυθμίσεων με `cat`, έπειτα συγκρίνετε τις φορτωμένες ιδιότητες με το `show`: τα αρχεία που τροποποιήθηκαν χωρίς επαναφόρτωση του διαχειριστή μπορεί να διαφέρουν από τη φορτωμένη διαμόρφωση.<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

Αναζητήστε ελέγχους που εφαρμόζονται σε λάθος επίπεδο:

- **Η ρύθμιση `PrivateNetwork=yes` στην υπηρεσία:** οι υποδοχές ενεργοποίησης προέρχονται συνήθως από τον χώρο ονομάτων δικτύου του κεντρικού συστήματος και παραμένουν χρησιμοποιήσιμες από την απομονωμένη υπηρεσία. Δοκιμάστε από τον χώρο ονομάτων της υποδοχής, όχι από τον ιδιωτικό βρόχο επαναφοράς της υπηρεσίας· ελέγξτε αν η ίδια η μονάδα υποδοχής επιλέγει διαφορετικό χώρο ονομάτων.<sup>[[29]](#references)[[31]](#references)</sup>
- **Η ρύθμιση `RestrictAddressFamilies=AF_UNIX` στην υπηρεσία:** δεν απαγορεύει τη χρήση μιας κληρονομημένης υποδοχής TCP. Περιορίζει τη δημιουργία υποδοχών, όχι τη χρήση περιγραφέων που παρέχονται μέσω ενεργοποίησης υποδοχής.<sup>[[31]](#references)[[34]](#references)</sup>
- **Η ρύθμιση `IPAddressDeny=any` μόνο στην υπηρεσία:** η λίστα ελέγχου πρόσβασης IP δεν φιλτράρει περιγραφείς που λαμβάνονται μέσω ενεργοποίησης υποδοχής. Εξετάστε τις δικές της λίστες επιτρεπόμενων και αποκλεισμένων διευθύνσεων της μονάδας υποδοχής, καθώς και τις γονικές φέτες της, πριν καταλήξετε ότι το τελικό σημείο είναι αποκλεισμένο. Αυτά τα φίλτρα IP δεν καλύπτουν τις υποδοχές Unix.<sup>[[32]](#references)</sup>

Αφού εντοπίσετε έναν ακροατή HTTP, δοκιμάστε την προσβασιμότητά του ως ο λογαριασμός πρόσβασης, χωρίς να αλλάξετε μονάδες ή κανόνες τείχους προστασίας. Το αίτημα μπορεί να ενεργοποιήσει την υπηρεσία.<sup>[[29]](#references)</sup> Απενεργοποιήστε τη χρήση διακομιστή μεσολάβησης για αυτήν την άμεση δοκιμή και θέστε χρονικό όριο.<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

Μια απόκριση αποδεικνύει την προσβασιμότητα, όχι την άδεια εκτέλεσης προνομιούχων λειτουργιών API. Συνεχίστε με [αλληλεπίδραση μέσω υποδοχής Unix](#unix-socket-interaction-and-command-injection) ή [έγχυση εντολών μέσω υποδοχής](socket-command-injection.md), ανάλογα με την περίπτωση. Οι [εγγράψιμες μονάδες υπηρεσίας/υποδοχής](../interesting-files-permissions/write-to-root.md#service--socket-files) αποτελούν ξεχωριστή οδό κλιμάκωσης δικαιωμάτων.

Το Ubuntu 24.04 LTS είναι ένα πρακτικό παράδειγμα παραγόμενης διαμόρφωσης ακροατή: η γεννήτρια υποδοχής SSH αντλεί τις ρυθμίσεις θύρας/διεύθυνσης από τη διαμόρφωση του δαίμονα SSH. Εξετάστε τα αρχεία συμπληρωματικών ρυθμίσεων των υποδοχών και τους φορτωμένους ακροατές, αντί να βασίζεστε μόνο στο αρχείο διαμόρφωσης του δαίμονα.<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>Κρυφά veth και υποδίκτυα κοντέινερ

Τα περιβάλλοντα κοντέινερ ή εργαστηρίου συχνά εκθέτουν υπηρεσίες μόνο σε ένα υποδίκτυο γέφυρας ή veth. Καταγράψτε τις διεπαφές και τις διαδρομές πριν υποθέσετε ότι μια υπηρεσία δεν είναι προσβάσιμη.<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

Εντοπίστε πιθανά τοπικά υποδίκτυα.<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

Διερευνήστε προσεκτικά ένα υποδίκτυο που εντοπίσατε.<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

Η τεχνική είναι χρήσιμη όταν ένα διαδικτυακό πλαίσιο, ένα τελικό σημείο αποσφαλμάτωσης ή μια βοηθητική υπηρεσία είναι κρυμμένα από εξωτερικές σαρώσεις, αλλά είναι προσβάσιμα από τον παραβιασμένο κεντρικό υπολογιστή ή το δίκτυο του κοντέινερ.

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>Διακριτικά υπηρεσίας Notebook μεταξύ ορίων χρηστών

Μια υπηρεσία notebook που ακούει στη διεύθυνση loopback μπορεί να κάνει έλεγχο ταυτότητας με ένα διακριτικό εκκίνησης που εμφανίζεται στην έξοδο της διεργασίας της. Αν αυτή η έξοδος ανακατευθύνεται σε ένα αρχείο καταγραφής αναγνώσιμο από άλλον τοπικό λογαριασμό, το διακριτικό μπορεί να περάσει τα όρια χρηστών και να επιτρέψει την εκτέλεση κώδικα στον λογαριασμό της υπηρεσίας notebook. Συσχετίστε τον κάτοχο της διεργασίας που ακούει, τον προορισμό και τα δικαιώματα του αρχείου καταγραφής, την τρέχουσα διαμόρφωση διακριτικών και τους ελέγχους πρόσβασης του notebook προτού θεωρήσετε μια διαδρομή αρχείου καταγραφής ένδειξη κλιμάκωσης προνομίων. Καταγράψτε τα μεταδεδομένα του αρχείου καταγραφής κατά την παθητική απαρίθμηση· μην εμφανίζετε διακριτικά και μην συνδέεστε στην υπηρεσία απλώς για να ταξινομήσετε τον κεντρικό υπολογιστή.

Μια υπηρεσία Jupyter Lab μπορεί επίσης να αποκαλύπτει το διακριτικό της σε ένα αναγνώσιμο `ExecStart` του systemd ή στη γραμμή εντολών της εκτελούμενης διεργασίας (`ps auxww`), και όχι μόνο στα αρχεία καταγραφής εκκίνησης. Στο αναφερόμενο παράδειγμα, τα `User=analyst` και `--ServerApp.token` προσδιόριζαν τόσο το διαπιστευτήριο όσο και τον λογαριασμό πίσω από μια υπηρεσία που άκουγε στο `127.0.0.1:8888`. Με πρόσβαση στον κεντρικό υπολογιστή, το διακριτικό και το `ssh -L 8888:127.0.0.1:8888 user@host` επέτρεψαν πρόσβαση στο Terminal του Jupyter Lab ως αυτός ο χρήστης της υπηρεσίας. Ελέγξτε μαζί τον πραγματικό χρήστη της μονάδας, τα ορίσματα της διεργασίας, τη διεπαφή ακρόασης και την εγκυρότητα του διακριτικού· η σύνδεση μόνο στη διεύθυνση loopback δεν αποτελεί όριο εξουσιοδότησης.<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>Τοπική προώθηση με socat ή SSH

Αν μια υπηρεσία είναι συνδεδεμένη στη διεύθυνση loopback, εκθέστε την μέσω ενός επιτρεπόμενου καναλιού αντί να αλλάξετε την ίδια την υπηρεσία.

Προωθήστε μια τοπική υπηρεσία HTTP μέσω SSH.<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

Γεφυρώστε μια τοπική θύρα με `socat` όταν έχετε ήδη πρόσβαση κελύφους.<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

Προωθήστε μια υποδοχή Unix σε TCP για τοπικές δοκιμές.<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

Αυτό δεν εκμεταλλεύεται από μόνο του κάποια ευπάθεια. Καθιστά μια επιφάνεια που είναι διαθέσιμη μόνο τοπικά προσβάσιμη από τα εργαλεία σας, ώστε να μπορείτε να αλληλεπιδράσετε μαζί της όπως με μια συνηθισμένη υπηρεσία.

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>Αναγνώριση banner και απλά πρωτόκολλα

Δεν είναι κάθε υπηρεσία HTTP. Πολλές τοπικές υπηρεσίες διαρρέουν αρκετές πληροφορίες μέσω ενός banner ή ενός πρωτοκόλλου μίας γραμμής.

Βασικές δοκιμές.<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

Έλεγχος HTTP χωρίς πρόγραμμα περιήγησης.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

Για TLS.<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

Στόχος είναι να προσδιορίσετε το πρωτόκολλο, τον μηχανισμό ελέγχου ταυτότητας, την έκδοση και αν η υπηρεσία εμπιστεύεται τους τοπικούς πελάτες.

Για μια υπηρεσία aiohttp, εξετάστε τη διαμόρφωση των στατικών διαδρομών της, καθώς και την έκδοσή της. Το CVE-2024-23334 επηρεάζει το aiohttp πριν από την έκδοση 3.9.2 όταν μια στατική διαδρομή ενεργοποιεί το `follow_symlinks=True`: τα αιτήματα προς αυτήν τη διαδρομή μπορούν να διαβάσουν αρχεία εκτός του στατικού ριζικού καταλόγου. Αν η υπηρεσία εκτελείται ως root, μπορεί να εκθέσει αρχεία αναγνώσιμα από τον root, εφόσον η διαδρομή είναι προσβάσιμη. Ένα banner έκδοσης ή μια σύνδεση loopback από μόνα τους δεν αποδεικνύουν την ευάλωτη διαμόρφωση ή την πρόσβαση σε αρχεία.<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>Καταγραφή κίνησης Loopback

Η τοπική κίνηση μπορεί να αποκαλύψει κεφαλίδες, διακριτικά bearer, διαπιστευτήρια Basic Auth ή μυστικά ειδικά για την εφαρμογή.<sup>[[17]](#references)[[25]](#references)</sup> Καταγράψτε κίνηση μόνο σε εξουσιοδοτημένα περιβάλλοντα.

Καταγράψτε κίνηση HTTP loopback.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

Καταγράψτε μια συγκεκριμένη τοπική υπηρεσία.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

Αποκωδικοποιήστε το Basic Auth από μια καταγεγραμμένη κεφαλίδα ή από αρχεία καταγραφής.<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

Χρήσιμες συμβολοσειρές που μπορείτε να αναζητήσετε σε καταγραφές κειμένου:

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>Καταγραφή κλειδιών TLS

Αν μπορείτε να ελέγξετε το περιβάλλον της διεργασίας-πελάτη σε ένα εργαστηριακό περιβάλλον, το `SSLKEYLOGFILE` μπορεί να επιτρέψει την αποκρυπτογράφηση των περιόδων σύνδεσης TLS στο Wireshark ή σε συμβατά εργαλεία.<sup>[[19]](#references)[[20]](#references)</sup> Αυτό είναι χρήσιμο για την κατανόηση της τοπικής κίνησης HTTPS χωρίς επίθεση στο ίδιο το TLS.

Εκτελέστε έναν πελάτη με ενεργοποιημένη την καταγραφή κλειδιών.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

Καταγράψτε ταυτόχρονα την κίνηση.<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

Στη συνέχεια, φορτώστε τα `/tmp/tls.pcap` και `/tmp/sslkeys.log` στο Wireshark. Αυτό λειτουργεί μόνο όταν η βιβλιοθήκη του πελάτη υποστηρίζει καταγραφή κλειδιών τύπου NSS και μπορείτε να ορίσετε το περιβάλλον πριν από τη δημιουργία της σύνδεσης.<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Αλληλεπίδραση με υποδοχές Unix και έγχυση εντολών

Οι υποδοχές Unix είναι τοπικά τελικά σημεία IPC.<sup>[[5]](#references)</sup> Μπορεί να εκθέτουν API HTTP, προσαρμοσμένα πρωτόκολλα ή μη ασφαλείς χειριστές εντολών.<sup>[[12]](#references)[[14]](#references)</sup>

Μια υποδοχή που ανήκει στον root και έχει δικαίωμα εγγραφής για την ομάδα αποτελεί όριο εξουσιοδότησης, όχι από μόνη της ευπάθεια. Συγκρίνετε την ομάδα και τη λειτουργία της με τον τρέχοντα λογαριασμό, προσδιορίστε τη διεργασία που ακούει και εξετάστε τι δέχεται από τους πελάτες προτού αξιολογήσετε τον κίνδυνο. Ειδικότερα, μια προνομιούχα υπηρεσία που εκτελεί υποβληθέντα PHP μπορεί να περάσει ένα δεύτερο όριο, αν εμπιστεύεται επίσης μια διαδρομή `php.ini` που επιλέγει ο καλών ή επιτρέπει στον καλούντα να αλλάξει τα `disable_functions` ή `open_basedir`· εξετάστε την ενεργή διαμόρφωση και τη διαδικασία επικύρωσης της υπηρεσίας. Ο [οδηγός διαμόρφωσης της PHP](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md) εξηγεί αυτές τις οδηγίες. Τα μεταδεδομένα της υποδοχής από μόνα τους δεν αποδεικνύουν την εκτέλεση κώδικα.

Εντοπίστε υποδοχές.<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Αλληλεπιδράστε με HTTP μέσω υποδοχής Unix.<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

Αλληλεπιδράστε με ακατέργαστη υποδοχή.<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

Αν η είσοδος υποδοχής που ελέγχεται από τον χρήστη μεταβιβάζεται σε κέλυφος ή προνομιούχο βοηθητικό πρόγραμμα, μπορεί να προκύψει έγχυση εντολών.<sup>[[26]](#references)</sup> Για ένα συγκεκριμένο παράδειγμα, δείτε την [Έγχυση εντολών μέσω υποδοχής](socket-command-injection.md).

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>Εξέταση nftables και εξουσιοδοτημένες αλλαγές κανόνων

Οι τοπικοί κανόνες του τείχους προστασίας ενδέχεται να εξηγούν γιατί μια υπηρεσία είναι ορατή τοπικά αλλά αποκλείεται από απομακρυσμένη πρόσβαση ή γιατί μια υψηλή θύρα φαίνεται απρόσιτη από μια διεπαφή.<sup>[[22]](#references)</sup>

Ελέγξτε τους κανόνες.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

Αναζητήστε κανόνες απόρριψης που επηρεάζουν μια θύρα προορισμού.<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

Σε ένα εξουσιοδοτημένο εργαστήριο, αφαιρέστε έναν συγκεκριμένο κανόνα αποκλεισμού βάσει του αναγνωριστικού του.<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

Προτιμήστε να διαγράψετε το ακριβές αναγνωριστικό αντί να αδειάσετε ολόκληρους πίνακες. Η τεχνική συνίσταται στον εντοπισμό του συγκεκριμένου φίλτρου που προκαλεί τη συμπεριφορά και στην αλλαγή μόνο αυτού του κανόνα.<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>Γρήγορη ροή εργασίας

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

Δώστε προτεραιότητα σε υπηρεσίες που είναι διαθέσιμες μόνο τοπικά, εκτελούνται με χρήστη υψηλότερων δικαιωμάτων, εκθέτουν λειτουργίες διαχείρισης/αποσφαλμάτωσης ή εμπιστεύονται πελάτες loopback/δικτύου κοντέινερ.



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [ss(8) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: Αρχιτεκτονική διευθυνσιοδότησης IP έκδοσης 6](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [Ανακατευθύνσεις (Εγχειρίδιο αναφοράς Bash)](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [Κλήση του timeout (GNU Coreutils)](https://www.gnu.org/s/coreutils/timeout)
- [8] [Τεχνικές σάρωσης θυρών (Οδηγός αναφοράς Nmap)](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [Εντοπισμός κεντρικού υπολογιστή (Οδηγός αναφοράς Nmap)](https://nmap.org/book/man-host-discovery.html)
- [10] [Προδιαγραφή θυρών και σειρά σάρωσης (Οδηγός αναφοράς Nmap)](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Εγχειρίδιο Linux](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — Εγχειρίδιο OpenBSD](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — Τεκμηρίωση OpenSSL](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Εγχειρίδιο Linux](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: Το σχήμα ελέγχου ταυτότητας HTTP «Basic»](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [Κλήση του base64 (GNU Coreutils)](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — Τεκμηρίωση OpenSSL](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wiki του Wireshark](https://wiki.wireshark.org/tls)
- [21] [Οδηγός χρήσης του Wireshark](https://www.wireshark.org/docs/wsug_html/)
- [22] [Εγχειρίδιο nftables](https://netfilter.org/projects/nftables/manpage.html)
- [23] [Εκχώρηση διευθύνσεων για ιδιωτικά δίκτυα (RFC 1918)](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Σελίδα εγχειριδίου Linux](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [Το πλαίσιο εξουσιοδότησης OAuth 2.0: Χρήση διακριτικού Bearer (RFC 6750)](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78: Ακατάλληλη εξουδετέρωση ειδικών στοιχείων που χρησιμοποιούνται σε εντολή λειτουργικού συστήματος](https://cwe.mitre.org/data/definitions/78.html)
- [27] [Συμβουλευτική ανακοίνωση συντηρητή aiohttp: διέλευση διαδρομής στατικών αρχείων με follow_symlinks](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — Έκθεση διακριτικού Jupyter μέσω του systemd και ορισμάτων διεργασίας](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — Διαμόρφωση μονάδας υποδοχής](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — Επιθεώρηση μονάδων, υποδοχών και φορτωμένων ιδιοτήτων](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — Χώροι ονομάτων δικτύου και περιορισμοί οικογένειας διευθύνσεων](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — Λίστες πρόσβασης IP για υποδοχές και υπηρεσίες](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu: Το SSHd χρησιμοποιεί πλέον ενεργοποίηση βάσει υποδοχής](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit: Ρύθμιση RestrictAddressFamilies](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
