# <span class="translation-source-anchor" id="pcap-inspection"></span>Pcapの検査

{{#include ../../../banners/hacktricks-training.md}}

> [!TIP]
> **PCAP**と**PCAPNG**は異なるキャプチャ形式です。**PCAPNGは柔軟で拡張性の高いPCAPの後継形式**ですが、ツールによって対応状況は異なります。ツールがPCAPNGを読み取れない場合は、Wiresharkまたは互換性のある別のツールを使ってPCAPに変換してください。<sup>[[1]](#references)[[15]](#references)</sup>

## <span class="translation-source-anchor" id="online-tools-for-pcaps"></span>pcap用オンラインツール

- pcapのヘッダーが**破損している**場合は、次のツールを使って**修復**してみてください: [http://f00l.de/hacking/**pcapfix.php**](http://f00l.de/hacking/pcapfix.php)。<sup>[[2]](#references)</sup>
- [**PacketTotal**](https://packettotal.com)で、pcap内の**情報**を抽出し、**マルウェア**を検索します。<sup>[[16]](#references)</sup>
- **悪意のある活動**を[**www.virustotal.com**](https://www.virustotal.com)で検索し、さらに [**www.hybrid-analysis.com**](https://www.hybrid-analysis.com)。<sup>[[3]](#references)[[4]](#references)</sup>
- **ブラウザーからpcapを完全に解析するには** [**https://apackets.com/**](https://apackets.com/)を利用します。<sup>[[5]](#references)</sup>
- **ブラウザー上でのローカル解析による完全な pcap/PCAPNG 分析**（[**https://pcapdecoder.com/**](https://pcapdecoder.com/online-pcap-analyzer/)）。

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

ライブインターフェースの設定、インラインIPSの設定、シグネチャ構文については、[Suricataのインストールとルール](../../../linux-hardening/network-information/iptables-and-suricata.md#suricata)を参照してください。上記のオフラインPCAPワークフローはここに引き続き記載されています。

### YaraPcap

[**YaraPCAP**](https://github.com/kevthehermit/YaraPcap)はPCAPファイル内のHTTPストリームを処理し、オプションでgzipストリームを解凍して、抽出したファイルをYARAでスキャンします。また、`report.txt`を書き出し、一致したファイルをディレクトリに保存することもできます。<sup>[[14]](#references)</sup>

### <span class="translation-source-anchor" id="malware-analysis"></span>マルウェア解析

既知のマルウェアのフィンガープリントが見つかるか確認してください。


{{#ref}}
../malware-analysis.md
{{#endref}}

## Zeek

PCAPではなく構造化ログを使用する場合は、[ZeekとRITAによる接続分析](../network-log-analysis.md#connection-durations-counts-and-beacons)および[DNSログ分析](../network-log-analysis.md#dns-queries-record-types-and-domains)を使用してください。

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
- [15] [Wireshark `editcap` ドキュメント](https://www.wireshark.org/docs/wsug_html_chunked/AppToolseditcap.html)
- [16] [PacketTotal アップロード API のお知らせ](https://medium.com/packettotal/the-packettotal-upload-api-26f48e53f0ee)

{{#include ../../../banners/hacktricks-training.md}}
