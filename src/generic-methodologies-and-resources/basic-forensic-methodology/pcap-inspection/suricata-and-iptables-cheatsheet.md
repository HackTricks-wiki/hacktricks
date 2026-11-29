# <span class="translation-source-anchor" id="suricata--iptables-cheatsheet"></span>Suricata & Iptables チートシート

{{#include ../../../banners/hacktricks-training.md}}

## Iptables

### <span class="translation-source-anchor" id="chains"></span>チェーン

iptables では、各チェーンはパケットに一致するルールを順に並べたリストです。デフォルトの `filter` テーブルには、組み込みの `INPUT`、`FORWARD`、`OUTPUT` チェーンがあります。`nat` などの他のテーブルは、カーネルの設定やロードされているモジュールによって利用できる場合があります。<sup>[[1]](#references)</sup>

- **Input Chain**: 着信接続の動作を管理するために使用されます。
- **Forward Chain**: ローカルシステム宛てではない着信接続を処理するために使用されます。これは、受信したデータを別の宛先に転送するルーターなどの機器で一般的です。このチェーンは、主にシステムがルーティング、NAT などの処理に関与している場合に関係します。
- **Output Chain**: 発信接続を制御するためのチェーンです。

これらのチェーンにより、ネットワークトラフィックが順序立てて処理され、システムへのデータの流入、システム内の通過、システムからの流出を制御する詳細なルールを指定できます。

文字列一致の例では、標準の `string` マッチを使用しています。一致判定では `--icase` を指定しない限り大文字と小文字が区別され、`--algo` は BM または KMP の検索方式を選択します。<sup>[[2]](#references)</sup>

```bash
# Delete all rules
iptables -F

# List all rules
iptables -L
iptables -S

# Block IP addresses & ports
iptables -I INPUT -s ip1,ip2,ip3 -j DROP
iptables -I INPUT -p tcp --dport 443 -j DROP
iptables -I INPUT -s ip1,ip2 -p tcp --dport 443 -j DROP

# String based drop
## Strings are case sensitive (pretty easy to bypass if you want to check an SQLi for example)
iptables -I INPUT -p tcp --dport <port_listening> -m string --algo bm --string '<payload>' -j DROP
iptables -I OUTPUT -p tcp --sport <port_listening> -m string --algo bm --string 'CTF{' -j DROP
## You can also check for the hex, base64 and double base64 of the expected CTF flag chars

# Drop every input port except some
iptables -P INPUT DROP # Default to drop
iptables -I INPUT -p tcp --dport 8000 -j ACCEPT
iptables -I INPUT -p tcp --dport 443 -j ACCEPT


# Persist Iptables
## Debian/Ubuntu:
apt-get install iptables-persistent
iptables-save > /etc/iptables/rules.v4
ip6tables-save > /etc/iptables/rules.v6
iptables-restore < /etc/iptables/rules.v4
##RHEL/CentOS:
iptables-save > /etc/sysconfig/iptables
ip6tables-save > /etc/sysconfig/ip6tables
iptables-restore < /etc/sysconfig/iptables
```

## Suricata

### <span class="translation-source-anchor" id="install--config"></span>インストールと設定

以下のパッケージコマンドはディストリビューションおよびリリースによって異なります。公式インストールガイドには、Ubuntu PPA、Debian backports、RPMパッケージ、systemdサービスの管理方法が記載されています。<sup>[[3]](#references)</sup>

```bash
# Package installation details vary by distribution and release; see References.
# Ubuntu
add-apt-repository ppa:oisf/suricata-stable
apt-get update
apt-get install suricata

# Debian
echo "deb http://http.debian.net/debian buster-backports main" > \
    /etc/apt/sources.list.d/backports.list
apt-get update
apt-get install suricata -t buster-backports

# CentOS
yum install epel-release
yum install suricata

# Get rules
suricata-update update-sources
suricata-update list-sources #List sources of the rules
suricata-update enable-source et/open #Add et/open rulesets
suricata-update
## To use the dowloaded rules update the following line in /etc/suricata/suricata.yaml
default-rule-path: /var/lib/suricata/rules
rule-files:
  - suricata.rules

# Run
## Add rules in /etc/suricata/rules/suricata.rules
systemctl start suricata
suricata -c /etc/suricata/suricata.yaml -i eth0


# Reload rules
suricatasc -c ruleset-reload-nonblocking

# Validate suricata config
suricata -T -c /etc/suricata/suricata.yaml -v

# Configure Suricata as an IPS
## Config drop to generate alerts
## Search for the following lines in /etc/suricata/suricata.yaml and remove comments:
- drop:
    alerts: yes
    flows: all

## Forward all packages to the queue where suricata can act as IPS
iptables -I INPUT -j NFQUEUE
iptables -I OUTPUT -j NFQUEUE

## Start suricata in IPS mode
suricata -c /etc/suricata/suricata.yaml  -q 0
### or modify the service config file as:
systemctl edit suricata.service

[Service]
ExecStart=
ExecStart=/usr/bin/suricata -c /etc/suricata/suricata.yaml --pidfile /run/suricata.pid -q 0 -vvv
Type=simple

systemctl daemon-reload
```

`suricata-update` の一連の処理は、ルールソースの取得、一覧表示、有効化、読み込みに関する Suricata の文書化されたワークフローに従います。<sup>[[4]](#references)</sup> 上記の `suricatasc` コマンドは、文書化されたノンブロッキングの Unix ソケットによるルール再読み込み方法です。<sup>[[8]](#references)</sup> NFQUEUE ルールはローカルの入力／出力トラフィックを Suricata に送信し、`-q 0` はインライン処理にキュー 0 を選択します。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="rules-definitions"></span>ルールの定義

Suricata のルール／シグネチャは 3 つの部分で構成されます。<sup>[[5]](#references)</sup>

- **アクション**は、シグネチャが一致した場合に何が起きるかを指定します。
- **ヘッダー**は、プロトコル、IP アドレス、ポート、方向を選択します。
- **ルールオプション**は、一致条件固有の詳細を定義します。

```bash
alert http $HOME_NET any -> $EXTERNAL_NET any (msg:"HTTP GET Request Containing Rule in URI"; flow:established,to_server; http.method; content:"GET"; http.uri; content:"rule"; fast_pattern; classtype:bad-unknown; sid:123; rev:1;)
```

#### <span class="translation-source-anchor" id="valid-actions-are"></span>**有効なアクション**

- alert - アラートを生成する
- pass - パケットの以降の検査を停止する
- **drop** - パケットを破棄し、アラートを生成する
- **reject** - 一致したパケットの送信元にRST/ICMP到達不能エラーを送信する。
- rejectsrc - _reject_ と同じ
- rejectdst - 一致したパケットの受信先にRST/ICMPエラーパケットを送信する。
- rejectboth - 通信の両側にRST/ICMPエラーパケットを送信する。

#### <span class="translation-source-anchor" id="protocols"></span>**プロトコル**

- tcp（tcpトラフィック用）
- udp
- icmp
- ip（ipは「すべて」または「任意」を表す）
- _layer7プロトコル_: http、ftp、tls、smb、dns、ssh、その他。<sup>[[5]](#references)</sup>

#### <span class="translation-source-anchor" id="source-and-destination-addresses"></span>送信元および宛先アドレス

Suricataは、IP範囲、否定、およびグループ化されたアドレスリストをサポートします。<sup>[[5]](#references)</sup>

| 例                            | 意味                                       |
| ----------------------------- | ------------------------------------------ |
| ! 1.1.1.1                     | 1.1.1.1以外のすべてのIPアドレス             |
| !\[1.1.1.1, 1.1.1.2]          | 1.1.1.1と1.1.1.2以外のすべてのIPアドレス     |
| $HOME_NET                     | yamlでのHOME_NETの設定値                   |
| \[$EXTERNAL\_NET, !$HOME_NET] | EXTERNAL_NETであり、HOME_NETではないもの    |
| \[10.0.0.0/24, !10.0.0.5]     | 10.0.0.5を除く10.0.0.0/24                  |

#### <span class="translation-source-anchor" id="source-and-destination-ports"></span>送信元および宛先ポート

Suricataは、ポート範囲、否定、およびポートのリストをサポートします。<sup>[[5]](#references)</sup>

| 例              | 意味                                     |
| --------------- | ---------------------------------------- |
| any             | 任意のアドレス                           |
| \[80, 81, 82]   | ポート80、81、および82                   |
| \[80: 82]       | 80から82までの範囲                       |
| \[1024: ]       | 1024からポート番号の最大値まで           |
| !80             | 80以外のすべてのポート                   |
| \[80:100,!99]   | 99を除く80から100までの範囲              |
| \[1:80,!\[2,4]] | ポート2と4を除く1から80までの範囲         |

#### <span class="translation-source-anchor" id="direction"></span>方向

Suricataのルールでは、評価対象となる通信の方向を指定できます。<sup>[[5]](#references)</sup>

```
source -> destination
source <> destination  (both directions)
```

#### <span class="translation-source-anchor" id="keywords"></span>キーワード

以下の例では、メタデータ、IP、ICMP、ペイロード、アプリケーション層のオプションなど、Suricataのルールキーワードを使用しています。公式のルールドキュメントには、これらの分類と構文が記載されています。<sup>[[6]](#references)[[9]](#references)</sup>

```bash
# Meta Keywords
msg: "description"; #Set a description to the rule
sid:123 #Set a unique ID to the rule
rev:1 #Rule revision number
config classification: not-suspicious,Not Suspicious Traffic,3 #Classify
reference: url, www.info.com #Reference
priority:1; #Set a priority
metadata: key value, key value; #Extra metadata

# Filter by geolocation
geoip: src,RU;

# ICMP type & Code
itype:<10;
icode:0

# Filter by string
content: "something"
content: |61 61 61| #Hex: AAA
content: "http|3A|//" #Mix string and hex
content: "abc"; nocase; #Case insensitive
reject tcp any any -> any any (msg: "php-rce"; content: "eval"; nocase; metadata: tag php-rce; sid:101; rev: 1;)

# Replaces string
## Content and replace string must have the same length
## The replace modifier is IPS-only and operates on individual packets
content:"abc"; replace: "def"
alert tcp any any -> any any (msg: "flag replace"; content: "CTF{a6st"; replace: "CTF{u798"; nocase; sid:100; rev: 1;)
## The replace works in both input and output packets
## But it only modifies the first match

# Filter by regex
pcre:"/<regex>/opts"
pcre:"/NICK .*USA.*[0-9]{3,}/i"
drop tcp any any -> any any (msg:"regex"; pcre:"/CTF\{[\w]{3}/i"; sid:10001;)

# Other examples
## Drop by port
drop tcp any any -> any 8000 (msg:"8000 port"; sid:1000;)
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [iptables(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/iptables.8.html)
- [2] [iptables-extensions(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/iptables-extensions.8.html)
- [3] [3. インストール — Suricata 7.0.14 ドキュメント](https://docs.suricata.io/en/suricata-7.0.14/install.html)
- [4] [9.1. Suricata-Update によるルール管理 — Suricata 8.0.1 ドキュメント](https://docs.suricata.io/en/suricata-8.0.1/rule-management/suricata-update.html)
- [5] [8.1. ルールの形式 — Suricata 8.0.3 ドキュメント](https://docs.suricata.io/en/suricata-8.0.3/rules/intro.html)
- [6] [8.7. ペイロードキーワード — Suricata 8.0.3 ドキュメント](https://docs.suricata.io/en/suricata-8.0.3/rules/payload-keywords.html)
- [7] [15. Linux での IPS/インラインのセットアップ — Suricata 7.0.15 ドキュメント](https://docs.suricata.io/en/suricata-7.0.15/setting-up-ipsinline-for-linux.html)
- [8] [9.3. ルールの再読み込み — Suricata 7.0.14 ドキュメント](https://docs.suricata.io/en/suricata-7.0.14/rule-management/rule-reload.html)
- [9] [8. Suricata ルール — Suricata 8.0.3 ドキュメント](https://docs.suricata.io/en/suricata-8.0.3/rules/index.html)

{{#include ../../../banners/hacktricks-training.md}}
