# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcapの検査

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP**と**PCAPNG**は異なるキャプチャ形式です。**PCAPNGは柔軟で拡張性の高いPCAPの後継形式**ですが、ツールによって対応状況は異なります。ツールがPCAPNGを読み込めない場合は、Wiresharkまたは別の互換ツールを使ってPCAPに変換してください。<sup>[[1]](#references)[[18]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>pcap用オンラインツール

- pcapのヘッダーが**破損している**場合は、次のツールを使って**修復**してみてください: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)。<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com)で**情報**を抽出し、pcap内の**マルウェア**を検索できます。<sup>[[19]](#references)</sup>
- **悪意のある活動**を[**www.virustotal.com**](https://www.virustotal.com)で検索し、さらに [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)。<sup>[[3]](#references)[[4]](#references)</sup>
- **ブラウザーからpcapを完全に解析するには** [**https://apackets.com/**](https://apackets.com/)を利用します。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="extract-information"></span>情報の抽出

以下のツールは、統計情報やファイルなどの抽出に役立ちます。

### Wireshark

> [!TIP]
> **PCAPを解析するなら、基本的にWiresharkの使い方を知っておく必要があります**

Wiresharkの便利な使い方は、こちらをご覧ください:


{{#ref}}
wireshark-tricks.md
{{#endref}}

### [**https://apackets.com/**](https://apackets.com/)

ブラウザーからのpcap解析。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="xplico-framework"></span>Xplicoフレームワーク

[**Xplico**](https://github.com/xplico/xplico)はUnix系のネットワークフォレンジックツールです。PCAPファイルをデコードし、POP/IMAP/SMTP経由のメール、HTTPコンテンツ、SIPのVoIP通話、FTPデータ、TFTPデータを抽出できます。<sup>[[6]](#references)</sup>

**インストール**

```bash
sudo bash -c 'echo "deb http://repo.xplico.org/ $(lsb_release -s -c) main" /etc/apt/sources.list'
sudo apt-key adv --keyserver keyserver.ubuntu.com --recv-keys 791C25CE
sudo apt-get update
sudo apt-get install xplico
```

**実行**

```
/etc/init.d/apache2 restart
/etc/init.d/xplico start
```

認証情報 _**127.0.0.1:9876**_ を使ってアクセスします: _**xplico:xplico**_

次に**新しいケース**を作成し、そのケース内に**新しいセッション**を作成して、**pcapファイルをアップロード**します。

### NetworkMiner

Xplicoと同様に、[**NetworkMiner**](https://www.netresec.com/?page=NetworkMiner)はPCAPトラフィックを解析してファイル、画像、メール、パスワードなどのアーティファクトを抽出し、ホスト情報を集約します。無料版は主にWindows向けです。<sup>[[7]](#references)</sup>

### NetWitness Investigator

[**NetWitness Investigatorはこちらからダウンロードできます**](https://www.rsa.com/en-us/contact-us/netwitness-investigator-freeware) **（Windowsで動作します）**。\
ベンダーは、このフリーウェアを悪意ある活動のトリアージに使う対話型ネットワークセッション分析ツールとして紹介しており、現在は問い合わせフォームから入手できます。<sup>[[8]](#references)</sup>

### [BruteShark](https://github.com/odedshimon/BruteShark)

BruteSharkの各モジュールは、HTTP、FTP、Telnet、IMAP、SMTPから認証情報を解析し、Hashcat用にKerberos、NTLM、CRAM-MD5、HTTP-Digestの認証ハッシュをエクスポートできます。また、ネットワークノードとユーザーの対応付け、DNSクエリの抽出、TCP/UDPセッションの再構築、ファイルのカービングにも対応しています。<sup>[[9]](#references)</sup>

### Capinfos

Wiresharkの`capinfos`は、デフォルトでキャプチャファイルの詳細なレポートを出力します。<sup>[[10]](#references)</sup>

```
capinfos capture.pcap
```

### Ngrep

`ngrep`は正規表現を使ってパケットペイロードを検索し、BPFフィルターを受け付けます。`-I`はpcap互換のキャプチャファイルを読み込みます。<sup>[[11]](#references)</sup>この例では、これらの機能を組み合わせ、選択したトラフィックからHTTPリクエストを検索します。

```bash
ngrep -I packets.pcap "^GET" "port 80 and tcp and host 192.168 and dst host 192.168 and src host 192.168"
```

### <span class="translation-source-anchor" id="carving"></span>カービング

一般的なカービング手法を使うと、pcapからファイルや情報を抽出できます。


{{#ref}}
../partitions-file-systems-carving/file-data-carving-recovery-tools.md
{{#endref}}

### <span class="translation-source-anchor" id="capturing-credentials"></span>認証情報のキャプチャ

[PCredz](https://github.com/lgandx/PCredz)を使って、保存済みのPCAPファイルまたはライブインターフェースから認証情報を解析できます。<sup>[[12]](#references)</sup>

## <span class="translation-source-anchor" id="check-exploitsmalware"></span>エクスプロイト／マルウェアを確認する

### Suricata

**インストールとセットアップ**

```
apt-get install suricata
apt-get install oinkmaster
echo "url = http://rules.emergingthreats.net/open/suricata/emerging.rules.tar.gz" >> /etc/oinkmaster.conf
oinkmaster -C /etc/oinkmaster.conf -o /etc/suricata/rules
```

**pcapを確認**

Suricataの`-r`オプションは、オフラインモードでPCAPを再生します。この例では、`-k none`でチェックサム検査を無効にし、`-v`でログ出力を増やし、`-l`でログディレクトリを指定します。<sup>[[13]](#references)</sup>

```
suricata -r packets.pcap -c /etc/suricata/suricata.yaml -k none -v -l log
```

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap)はPCAPファイル内のHTTPストリームを処理し、オプションでgzipストリームを解凍して、抽出したファイルをYARAでスキャンします。また、`report.txt`を書き出し、一致したファイルをディレクトリに保存することもできます。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>マルウェア解析

既知のマルウェアのフィンガープリントが見つかるか確認してください。


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

> [Zeek](https://docs.zeek.org/en/master/about.html)は、ネットワークセキュリティモニター（NSM）として、またパフォーマンス測定やトラブルシューティングを含む幅広いトラフィック分析に使われる、パッシブ型のオープンソースネットワークトラフィックアナライザーです。<sup>[[15]](#references)</sup>

ZeekはPCAPファイルではなく構造化ログを生成するため、`zeek-cut`などのログ分析ツールを使ってログを調べてください。<sup>[[15]](#references)[[16]](#references)</sup>

### <span class="translation-source-anchor" id="connections-info"></span>接続情報

以下の例では、`zeek-cut`を使ってTSVログから名前付きフィールドを選択し、その後、標準的なUnixツールで接続をランキングして件数を数えます。RITAではZeekログを取り込んで、長時間接続、ビーコン通信、DNSトンネリングの分析もできます。<sup>[[16]](#references)[[17]](#references)</sup>

```bash
#Get info about longest connections (add "grep udp" to see only udp traffic)
#The longest connection might be of malware (constant reverse shell?)
cat conn.log | zeek-cut id.orig_h id.orig_p id.resp_h id.resp_p proto service duration | sort -nrk 7 | head -n 10

10.55.100.100   49778   65.52.108.225   443     tcp     -       86222.365445
10.55.100.107   56099   111.221.29.113  443     tcp     -       86220.126151
10.55.100.110   60168   40.77.229.82    443     tcp     -       86160.119664


#Improve the metrics by summing up the total duration time for connections that have the same destination IP and Port.
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += $5 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10

10.55.100.100   65.52.108.225   443     tcp     86222.4
10.55.100.107   111.221.29.113  443     tcp     86220.1
10.55.100.110   40.77.229.82    443     tcp     86160.1

#Get the number of connections summed up per each line
cat conn.log | zeek-cut id.orig_h id.resp_h duration | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2] += $3; count[$1 FS $2] += 1 } END{ for (key in arr) printf "%s%s%s%s%s\n", key, FS, count[key], FS, arr[key] }' | sort -nrk 4 | head -n 10

10.55.100.100   65.52.108.225   1       86222.4
10.55.100.107   111.221.29.113  1       86220.1
10.55.100.110   40.77.229.82    134       86160.1

#Check if any IP is connecting to 1.1.1.1
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto service | grep '1.1.1.1' | sort | uniq -c

#Get number of connections per source IP, dest IP and dest Port
cat conn.log | zeek-cut id.orig_h id.resp_h id.resp_p proto | awk 'BEGIN{ FS="\t" } { arr[$1 FS $2 FS $3 FS $4] += 1 } END{ for (key in arr) printf "%s%s%s\n", key, FS, arr[key] }' | sort -nrk 5 | head -n 10


# RITA
#Something similar can be done with the tool rita
rita show-long-connections -H --limit 10 zeek_logs

+---------------+----------------+--------------------------+----------------+
|   SOURCE IP   | DESTINATION IP | DSTPORT:PROTOCOL:SERVICE |    DURATION    |
+---------------+----------------+--------------------------+----------------+
| 10.55.100.100 | 65.52.108.225  | 443:tcp:-                | 23h57m2.3655s  |
| 10.55.100.107 | 111.221.29.113 | 443:tcp:-                | 23h57m0.1262s  |
| 10.55.100.110 | 40.77.229.82   | 443:tcp:-                | 23h56m0.1197s  |

#Get connections info from rita
rita show-beacons zeek_logs | head -n 10
Score,Source IP,Destination IP,Connections,Avg Bytes,Intvl Range,Size Range,Top Intvl,Top Size,Top Intvl Count,Top Size Count,Intvl Skew,Size Skew,Intvl Dispersion,Size Dispersion
1,192.168.88.2,165.227.88.15,108858,197,860,182,1,89,53341,108319,0,0,0,0
1,10.55.100.111,165.227.216.194,20054,92,29,52,1,52,7774,20053,0,0,0,0
0.838,10.55.200.10,205.251.194.64,210,69,29398,4,300,70,109,205,0,0,0,0
```

### <span class="translation-source-anchor" id="dns-info"></span>DNS情報

```bash
#Get info about each DNS request performed
cat dns.log | zeek-cut -c id.orig_h query qtype_name answers

#Get the number of times each domain was requested and get the top 10
cat dns.log | zeek-cut query | sort | uniq | rev | cut -d '.' -f 1-2 | rev | sort | uniq -c | sort -nr | head -n 10

#Get all the IPs
cat dns.log | zeek-cut id.orig_h query | grep 'example\.com' | cut -f 1 | sort | uniq -c

#Sort the most common DNS record request (should be A)
cat dns.log | zeek-cut qtype_name | sort | uniq -c | sort -nr

#See top DNS domain requested with rita
rita show-exploded-dns -H --limit 10 zeek_logs
```

## <span class="translation-source-anchor" id="other-pcap-analysis-tricks"></span>その他のpcap解析テクニック

**暗号化されていないDNSCatによるデータ流出**を含むキャプチャについては、[DNSCatクエリのデコードとストリームの復元](dnscat-exfiltration.md)を参照してください。DNSCatトンネルのセットアップは別の作業です。

{{#ref}}
wifi-pcap-analysis.md
{{#endref}}


{{#ref}}
usb-keystrokes.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Wiresharkユーザーガイド：キャプチャファイルを開く](https://www.wireshark.org/docs/wsug_html_chunked/ChIOOpenSection.html)
- [2] [pcapfix - オンラインpcap / pcapng修復サービス](https://f00l.de/hacking/pcapfix.php)
- [3] [VirusTotal API v3の概要](https://docs.virustotal.com/reference/overview)
- [4] [Hybrid Analysis](https://www.hybrid-analysis.com/)
- [5] [A-Packets PCAPアナライザー](https://apackets.com/)
- [6] [Xplico - 概要](https://www.xplico.org/about)
- [7] [NetworkMiner](https://www.netresec.com/?page=NetworkMiner)
- [8] [NetWitness Investigator フリーウェア](https://www.netwitness.com/contact-us/netwitness-investigator-freeware/)
- [9] [BruteSharkリポジトリ](https://github.com/odedshimon/BruteShark)
- [10] [Wireshark `capinfos`マニュアル](https://www.wireshark.org/docs/man-pages/capinfos.html)
- [11] [ngrepドキュメント](https://ngrep.sourceforge.net/usage.html)
- [12] [PCredzリポジトリ](https://github.com/lgandx/PCredz)
- [13] [Suricataコマンドラインオプション](https://docs.suricata.io/en/latest/command-line-options.html)
- [14] [YaraPcapリポジトリ](https://github.com/kevthehermit/YaraPcap)
- [15] [Zeekとは？](https://docs.zeek.org/en/master/about/what.html)
- [16] [Zeekログのチュートリアル](https://docs.zeek.org/en/master/tutorial/logs.html)
- [17] [RITAリポジトリ](https://github.com/activecm/rita)
- [18] [Wireshark `editcap`のドキュメント](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [19] [PacketTotal Upload APIの発表](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
