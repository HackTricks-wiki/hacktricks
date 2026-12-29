# <span class="translation-source-anchor" id="traffic-capture-firewall-and-egress-triage"></span>トラフィックキャプチャ、ファイアウォール、外向き通信のトリアージ

{{#include ../../banners/hacktricks-training.md}}

[ローカルリスナーとUnixソケット](local-network-and-socket-triage.md)を特定したら、どのインターフェースがそれらのトラフィックを通し、どのファイアウォールまたはプロキシのルールが到達性に影響するかを調べます。ループバックのみのサービスでも、別のホストから到達できない場合に、機密性の高いHTTPヘッダーを扱っていることがあります。

## <span class="translation-source-anchor" id="check-capture-permissions-and-choose-an-interface"></span>キャプチャ権限を確認してインターフェースを選ぶ

```bash
ip -br addr
ip route
getcap "$(command -v dumpcap)" 2>/dev/null
tcpdump -D 2>/dev/null
```

現在のユーザーにsudo権限がなくても、`dumpcap`にパケットキャプチャ機能が付与されている場合があります。実行ファイルの実際の機能とグループ権限を確認してください。必要最小限のインターフェース、時間、フィルターを指定してキャプチャします。キャプチャには認証情報や個人データが含まれる可能性があります。

```bash
sudo tcpdump -i lo -s 0 -w /tmp/loopback.pcap 'tcp port 8080'
tshark -r /tmp/loopback.pcap -Y 'http.request' -T fields -e ip.src -e http.host -e http.request.uri
tcpflow -r /tmp/loopback.pcap 2>/dev/null
```

`tcpflow`は平文のTCPストリームを再構成し、`tshark`はキャプチャをフィルタリングしてフィールドを抽出できます。TLSトラフィックを復号するには、接続前にエンドポイントの鍵を用意するか、`SSLKEYLOGFILE`を設定した対応クライアントを使用する必要があります。その手順については[ローカルネットワークのトリアージページ](local-network-and-socket-triage.md#tls-key-logging)を参照してください。暗号化されたキャプチャを、読み取り可能な平文として扱わないでください。

保存済みのインシデント成果物によって、この評価が変わることがあります。[Linuxのコアダンプはプロセスメモリのイメージ](https://man7.org/linux/man-pages/man5/core.5.html)であり、セッションキーが残っている場合があります。読み取り可能なダンプとパケットキャプチャが同じプロセスおよびセッションから得られた場合、アナリストがそのトラフィックを復号できる可能性があります。まず成果物のパスと権限を一覧化し、その後、プロセスの識別情報、キャプチャ時刻、プロトコル、鍵の形式をそれぞれ確認してください。復号されたトラフィックや復元されたアーカイブは、情報漏えいの手掛かりであって、別のアカウントへのアクセスを証明するものではありません。部分的なSSH鍵の素材は、復元したうえで対応する公開鍵と照合し、そのアカウントのSSHポリシーに受け入れられる必要があります。広範な列挙結果にコアダンプの内容やキャプチャのペイロードを出力しないでください。

## <span class="translation-source-anchor" id="identify-firewall-layers"></span>ファイアウォールの層を特定する

```bash
sudo nft list ruleset 2>/dev/null
sudo iptables-save 2>/dev/null
sudo ufw status verbose 2>/dev/null
sudo firewall-cmd --list-all 2>/dev/null
```

`nftables`や`iptables`は、UFWやfirewalldなどのディストリビューション向けラッパーを介して利用できる場合があります。有効なルールとラッパーの永続化設定を確認してください。ある形式で表示されるルールが、別のツールによって生成されている場合があります。特定のルールがサービスをブロックしていると判断する前に、インターフェース、方向、送信元、宛先、プロトコル、ポート、接続状態を確認してください。具体例については[nftablesのルール確認](local-network-and-socket-triage.md#nftables-review-and-authorized-rule-changes)を参照してください。

ルールのリファレンスについては[iptablesのチェーン、フィルタリング、永続化](iptables-and-suricata.md#iptables)を参照してください。IDS/IPSのインストール、インライン設定、シグネチャについては[Suricataのセットアップとルール](iptables-and-suricata.md#suricata)を参照してください。

## <span class="translation-source-anchor" id="test-egress-and-proxy-behavior"></span>外向き通信とプロキシの動作をテストする

```bash
ip route get 1.1.1.1
getent hosts example.com
curl -I --connect-timeout 3 https://example.com/
printenv http_proxy https_proxy all_proxy no_proxy 2>/dev/null
```

DNSの障害を、TCP、TLS、またはプロキシの障害と切り分けてください。評価に関係する特定の宛先とプロトコルをテストします。ICMPで到達できても、TCPまたはUDPが許可されているとは限りません。プロキシが設定されている場合は、意図したプロキシ経由のリクエストと、適用される`no_proxy`ルールに従って同じ宛先へ直接送るリクエストを比較してください。ローカルポートフォワーディングによって、ループバックサービスが別の場所から利用可能になることもあります。ファイアウォールの状況と観測された公開範囲が食い違う場合は、有効なリスナーとSSHトンネルも確認してください。
{{#include ../../banners/hacktricks-training.md}}
