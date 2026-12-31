# <span class="translation-source-anchor" id="local-network-and-socket-triage"></span>ローカルネットワークとソケットのトリアージ

{{#include ../../banners/hacktricks-training.md}}

Linuxホストでシェルを取得した後、特に有用なネットワーク上の調査対象は、外部に公開されていないことがよくあります。ループバック限定のサービス、vethネットワーク、Unixソケット、一時的なリスナー、パケットキャプチャ、ローカルファイアウォールのルールから、認証情報やローカル限定の攻撃対象領域が見つかる場合があります。

このページでは、一般的なリモートネットワークのペンテストではなく、実践的なローカルでの侵害後の手法に焦点を当てます。関連する手順については[ネットワーク情報](./)を参照してください。

## <span class="translation-source-anchor" id="loopback-and-local-service-enumeration"></span>ループバックとローカルサービスの列挙

まず、リスニング中のサービスとバインドアドレスを特定し、権限があれば所有プロセスも確認します。<sup>[[1]](#references)[[2]](#references)</sup>

```bash
ss -lntup
ss -lnx
ip addr
ip route
```

重要なパターン：

- `127.0.0.1:<port>`または`[::1]:<port>`：デフォルトではホストからのみ到達可能です。<sup>[[3]](#references)[[4]](#references)</sup>
- `0.0.0.0:<port>`：フィルタリングされていなければ、すべてのIPv4インターフェースから到達可能です。<sup>[[3]](#references)</sup>
- `10.0.0.0/8`、`172.16.0.0/12`、または`192.168.0.0/16`が`veth*`、`docker*`、`br-*`、`cni*`上にある場合：コンテナネットワークまたはローカルラボネットワークの可能性が高いです。<sup>[[23]](#references)[[24]](#references)</sup>
- `/run`、`/var/run`、`/tmp`、またはアプリケーションのディレクトリ内にあるUnixソケット：ローカルIPCの攻撃対象領域です。<sup>[[5]](#references)</sup>

歴史的な[snapdソケットの解析に関する問題（CVE-2019-7304）](https://ubuntu.com/security/vulnerabilities/snap-socket-parsing)については、稼働中のデーモン、そのローカルAPIソケット、インストール済みパッケージまたはsnapのリビジョンを調べ、該当ディストリビューション向けの修正と照合してください。このバグはピアのソケットアドレスに対するsnapdの検証にあり、`snap-confine`にあったものではありません。set-user-IDの`snap-confine`ファイルがあることや、上流のバージョン文字列だけでは、影響を受けるかどうかは判断できません。Ubuntuではリリースごとに異なるパッケージバージョンで修正が提供されており、snapdがディストリビューションのパッケージとは別にsnapから更新されている場合もあります。特権APIの境界を評価する前に、実際に稼働しているビルドとローカルソケットへの到達可能性を確認してください。受動的な列挙では、細工したソケット要求を送信したり、snapをインストールしたりしないでください。

[`socat`の`EXEC`](https://man7.org/linux/man-pages/man1/socat.1.html)を使って起動したループバックリスナーは、ローカルクライアントからの入力を別のプログラムに渡すことができます。root所有のカスタムサービスを権限昇格の手掛かりとみなす前に、リスナーのコマンド、実行ファイルのパス、子プロセスの実効ユーザー、ローカルからの到達可能性、認証の有無を照合してください。メモリ安全性の欠陥や、入力が安全でない形でコマンドに渡される経路があると判断するには、対象のバイナリとビルドに関する証拠が必要です。ポート番号、`socat`プロセス、またはroot所有であることだけでは、その存在を裏付けることはできません。受動的な列挙は、サービスに入力を送信せず、プロセス、ソケット、ファイルのメタデータ確認にとどめてください。

ローカルのSalt masterはTCP 4505および4506でリッスンすることがあります。ループバック上や、コンテナから公開されたホストポートでリッスンする場合もあります。[Saltの3000.2リリースノート](https://docs.saltproject.io/en/latest/topics/releases/3000.2.html)では、未認証でメソッドにアクセスできる脆弱性が説明されています。この脆弱性（CVE-2020-11651）は、上流版の2019.2.4および3000.2で修正されています。これを権限昇格の手掛かりとみなす前に、リスナーと実際の`salt-master`プロセス、到達可能なインターフェース、インストール済みパッケージとベンダー提供のパッチ、実効的なコンテナまたはホスト上の実行権限を照合してください。ポート番号や上流のバージョンだけでは、脆弱性の証拠になりません。masterがコンテナ内で稼働している場合、ホストのroot権限への影響は別の境界の問題です。そのコンテナに利用可能なホストランタイムAPIソケットがマウントされ、アクセス可能であることを確認してください。影響の有無を判断するために、受動的な列挙でSaltのリクエストサーバーに問い合わせたり、コンテナを作成したりしないでください。[Saltのポートに関するドキュメント](https://docs.saltproject.io/salt/install-guide/en/latest/topics/before-you-start/check-network-ports.html)と[ランタイムAPIのトリアージ](../containers-namespaces/container-security/runtime-api-and-daemon-exposure.md)を参照してください。

軽量なプローブでローカルポートをマッピングします。<sup>[[6]](#references)[[7]](#references)</sup>

```bash
for p in 80 443 8000 8080 8081 9000 5000; do
  timeout 1 bash -c "echo >/dev/tcp/127.0.0.1/$p" 2>/dev/null && echo "open: $p"
done
```

利用できる場合は、ローカルで`nmap`を使用します。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn -p- 127.0.0.1
nmap -sT -Pn --open 127.0.0.1
```

## <span class="translation-source-anchor" id="socket-activated-services-and-inherited-network-access"></span>ソケット起動型サービスと継承されるネットワークアクセス

systemdが所有するリスナーは、最初の接続時に現在停止中のサービスを起動できます。デーモンが`ps`に表示されないという理由だけで、エンドポイントを除外しないでください。<sup>[[29]](#references)</sup>

ソケットアドレスを、それらが起動するユニットに対応付けます。`--all`には停止中のソケットユニットも含まれるため、一覧を`ActiveState`および実際のリスナーと照合してください。ユーザーマネージャーのコマンドで対象となるのは現在のユーザーのマネージャーであり、すべてのユーザーのソケットではありません。<sup>[[30]](#references)[[1]](#references)</sup>

```bash
ss -lntup
ss -lnxp
systemctl list-sockets --all --no-pager
systemctl --user list-sockets --all --no-pager
systemctl show app.socket -p ActiveState -p Listen -p Accept -p Triggers
systemctl cat app.socket
```

`app.socket`を検出したユニットに置き換え、その`ACTIVATES`/`Triggers`の対象を確認します。`Accept=yes`の場合は、`app.service`と決めつけず、対応する`app@.service`テンプレートと、アクティブなインスタンスがあればそれを確認します。<sup>[[29]](#references)</sup>両方のユニットファイルとドロップインを`cat`で読み、次に、読み込まれたプロパティを`show`と比較します。マネージャーを再読み込みせずに編集したファイルは、読み込み済みの設定と異なる場合があります。<sup>[[30]](#references)</sup>

```bash
systemctl cat app.service
systemctl show app.service -p User -p Group -p ExecStart -p MainPID
systemctl show app.service -p PrivateNetwork -p NetworkNamespacePath -p RestrictAddressFamilies
systemctl show app.service app.socket -p Id -p IPAddressAllow -p IPAddressDeny -p Slice
```

誤った境界に適用されている制御を確認します。

- **サービスに対する`PrivateNetwork=yes`：** 起動ソケットは通常、ホストのネットワーク名前空間から接続を受け付け、隔離されたサービスでも引き続き利用できます。サービス専用のループバックではなく、ソケットの名前空間からテストしてください。また、ソケットユニット自体が別の名前空間を選択していないか確認します。<sup>[[29]](#references)[[31]](#references)</sup>
- **サービスに対する`RestrictAddressFamilies=AF_UNIX`：** これは継承されたTCPソケットを禁止しません。ソケットの作成を制限するものであり、ソケット起動のファイルディスクリプターの使用を制限するものではありません。<sup>[[31]](#references)[[34]](#references)</sup>
- **サービスのみに設定された`IPAddressDeny=any`：** このIPアクセスリストは、ソケット起動を通じて渡されたファイルディスクリプターをフィルタリングしません。エンドポイントがブロックされていると判断する前に、ソケットユニット自身の許可／拒否リストと親スライスを確認してください。これらのIPフィルターはUnixソケットには適用されません。<sup>[[32]](#references)</sup>

HTTPリスナーを特定したら、ユニットやファイアウォールのルールを変更せずに、足掛かりとなったアカウントとして到達性をテストします。このリクエストによってサービスが起動する場合があります。<sup>[[29]](#references)</sup>この直接テストではプロキシを無効にし、実行時間に上限を設けてください。<sup>[[14]](#references)</sup>

```bash
curl --noproxy '*' --max-time 3 -i http://127.0.0.1:8080/
```

応答があれば到達可能であることは確認できますが、特権API操作を実行する権限があるとは限りません。状況に応じて[Unixソケットとのやり取り](#unix-socket-interaction-and-command-injection)または[ソケット経由のコマンドインジェクション](socket-command-injection.md)に進んでください。[書き込み可能なサービス／ソケットユニット](../interesting-files-permissions/write-to-root.md#service--socket-files)は、別の権限昇格経路です。

Ubuntu 24.04 LTSは、生成されるリスナー設定の実例です。SSHソケットジェネレーターは、SSHデーモンの設定からポート／アドレスの設定を導き出します。デーモンの設定ファイルだけに頼らず、ソケットのドロップインと読み込み済みのリスナーを確認してください。<sup>[[33]](#references)</sup>

## <span class="translation-source-anchor" id="hidden-veth-and-container-subnets"></span>隠れたvethとコンテナサブネット

コンテナ環境やラボ環境では、ブリッジまたはvethサブネット上でのみサービスが公開されていることがよくあります。サービスに到達できないと決めつける前に、インターフェースとルートを列挙してください。<sup>[[2]](#references)</sup>

```bash
ip -br addr
ip route
ip neigh
```

ローカルで使用されている可能性の高いサブネットを特定します。<sup>[[2]](#references)</sup>

```bash
ip -o -4 addr show | awk '{print $2, $4}'
```

特定したサブネットを慎重にプローブします。<sup>[[8]](#references)[[9]](#references)[[10]](#references)</sup>

```bash
nmap -sT -Pn --open 172.17.0.0/24
nmap -sT -Pn -p 80,443,8000,8080,9000 172.17.0.0/24
```

この手法は、Webパネル、デバッグ用エンドポイント、または補助サービスが外部スキャンでは見つからないものの、侵害されたホストやコンテナネットワークからは到達可能な場合に役立ちます。

## <span class="translation-source-anchor" id="notebook-service-tokens-across-user-boundaries"></span>ユーザー境界をまたぐNotebookサービスのトークン

ループバックのNotebookサービスは、起動時にプロセス出力へ表示されるトークンで認証する場合があります。その出力が別のローカルアカウントから読み取り可能なログにリダイレクトされていると、トークンがユーザー境界を越えて漏えいし、Notebookサーバーのアカウントでコードを実行できる可能性があります。ログパスを権限昇格の手掛かりと見なす前に、待ち受けプロセスの所有者、ログの保存先とアクセス許可、現在のトークン設定、Notebookのアクセス制御を照合してください。受動的な列挙ではログのメタデータを確認します。ホストを分類するためだけにトークンを表示したり、サービスへ接続したりしないでください。

Jupyter Labサービスでは、起動ログだけでなく、読み取り可能なsystemdの`ExecStart`や実行中のコマンドライン（`ps auxww`）にトークンが含まれている場合もあります。報告された例では、`User=analyst`と`--ServerApp.token`によって、認証情報と`127.0.0.1:8888`で待ち受けるプロセスの実行アカウントの両方が特定されました。ホストへのアクセスがあれば、トークンと`ssh -L 8888:127.0.0.1:8888 user@host`を使って、そのサービスユーザーとしてJupyter Labのターミナルにアクセスできました。ユニットの実効ユーザー、プロセス引数、待ち受けポート、トークンの有効性をまとめて確認してください。ループバックへのバインドだけでは認可境界になりません。<sup>[[28]](#references)</sup>

## <span class="translation-source-anchor" id="local-pivot-with-socat-or-ssh"></span>socatまたはSSHを使ったローカル経由のピボット

サービスがループバックにバインドされている場合は、サービス自体を変更するのではなく、許可されたチャネルを通じて公開します。

ローカル限定のHTTPサービスをSSHで転送します。<sup>[[11]](#references)</sup>

```bash
ssh -L 8080:127.0.0.1:8080 user@target
```

すでにシェルアクセスがある場合は、`socat`でローカルポートを中継します。<sup>[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18080,fork,reuseaddr TCP:127.0.0.1:8080
```

UnixソケットをTCPに転送して、ローカルテストを行います。<sup>[[5]](#references)[[12]](#references)</sup>

```bash
socat TCP-LISTEN:18081,fork,reuseaddr UNIX-CONNECT:/run/app/app.sock
```

これは単独では何も悪用しません。ローカル限定のインターフェースを使用ツールから到達可能にし、通常のサービスと同じように操作できるようにします。

## <span class="translation-source-anchor" id="banner-grabbing-and-simple-protocols"></span>バナー取得とシンプルなプロトコル

すべてのサービスがHTTPを使うわけではありません。多くのローカルサービスは、バナーや1行のプロトコル応答から十分な情報を漏らします。

基本的なプローブ。<sup>[[13]](#references)</sup>

```bash
nc -nv 127.0.0.1 9000
printf 'help\n' | nc -nv 127.0.0.1 9000
printf 'version\n' | nc -nv 127.0.0.1 9000
```

ブラウザーを使わないHTTPチェック。<sup>[[13]](#references)[[14]](#references)</sup>

```bash
printf 'GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n' | nc -nv 127.0.0.1 8080
curl -i http://127.0.0.1:8080/
```

TLSの場合。<sup>[[14]](#references)[[15]](#references)</sup>

```bash
openssl s_client -connect 127.0.0.1:8443 -servername localhost
curl -k -i https://127.0.0.1:8443/
```

目的は、プロトコル、認証方式、バージョン、およびサービスがローカルクライアントを信頼するかどうかを特定することです。

aiohttpの待ち受けプロセスについては、バージョンだけでなく静的ルートの設定も確認してください。CVE-2024-23334は、静的ルートで`follow_symlinks=True`が有効になっている場合、aiohttp 3.9.2より前のバージョンに影響します。このルートへのリクエストによって、静的ルートのルートディレクトリ外にあるファイルを読み取れる可能性があります。サービスがrootとして実行されていて、ルートに到達可能であれば、rootが読み取り可能なファイルが公開される可能性があります。バージョン表示やループバックへのバインドだけでは、脆弱な設定やファイルへのアクセスがあるとは判断できません。<sup>[[27]](#references)</sup>

## <span class="translation-source-anchor" id="capturing-loopback-traffic"></span>ループバック通信のキャプチャ

ローカル通信から、ヘッダー、ベアラートークン、Basic認証の認証情報、またはアプリケーション固有のシークレットが漏れる可能性があります。<sup>[[17]](#references)[[25]](#references)</sup> 許可された環境でのみキャプチャしてください。

ループバックのHTTP通信をキャプチャします。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -A -s0 'tcp port 80 or tcp port 8080'
```

特定のローカルサービスをキャプチャします。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/loopback.pcap 'tcp port 8080'
```

キャプチャまたは記録されたヘッダーからBasic認証をデコードします。<sup>[[17]](#references)[[18]](#references)</sup>

```bash
printf '%s' 'dXNlcjpwYXNz' | base64 -d
```

テキスト形式のキャプチャで探すとよい文字列：

```bash
grep -Ei 'Authorization:|Cookie:|Bearer|Basic|token|api[_-]?key|password' /tmp/capture.txt
```

## <span class="translation-source-anchor" id="tls-key-logging"></span>TLSキーのログ記録

ラボ環境でクライアントプロセスの環境を制御できる場合、`SSLKEYLOGFILE`を使うと、Wiresharkや互換ツールでTLSセッションを復号できるようになります。<sup>[[19]](#references)[[20]](#references)</sup> TLS自体を攻撃せずにローカルのHTTPS通信を理解するのに役立ちます。

キーのログ記録を有効にしてクライアントを実行します。<sup>[[19]](#references)[[20]](#references)</sup>

```bash
export SSLKEYLOGFILE=/tmp/sslkeys.log
curl -k https://127.0.0.1:8443/
ls -l /tmp/sslkeys.log
```

同時に通信をキャプチャします。<sup>[[16]](#references)</sup>

```bash
sudo tcpdump -i lo -w /tmp/tls.pcap 'tcp port 8443'
```

次に、`/tmp/tls.pcap`と`/tmp/sslkeys.log`をWiresharkに読み込みます。これは、クライアントライブラリがNSS形式のキーのログ記録に対応しており、接続前に環境を設定できる場合にのみ機能します。<sup>[[20]](#references)[[21]](#references)</sup>

## <span class="translation-source-anchor" id="unix-socket-interaction-and-command-injection"></span>Unixソケットの操作とコマンドインジェクション

UnixソケットはローカルIPCエンドポイントです。<sup>[[5]](#references)</sup> HTTP API、独自プロトコル、または安全でないコマンドハンドラーを公開している場合があります。<sup>[[12]](#references)[[14]](#references)</sup>

root所有のソケットにグループ書き込み権限がある場合、それは認可境界を示しますが、それだけで脆弱性とはいえません。リスクを判断する前に、そのグループとモードを現在のアカウントと比較し、待ち受けプロセスを特定して、そのプロセスがクライアントから何を受け付けるかを確認してください。特に、送信されたPHPを実行する特権サービスが、呼び出し元の指定した`php.ini`のパスも信頼していたり、呼び出し元が`disable_functions`や`open_basedir`を変更できたりする場合、もう一つの境界を越えるおそれがあります。実効設定とサービスの検証経路を確認してください。これらのディレクティブについては、[PHP設定ガイド](../../network-services-pentesting/pentesting-web/php-tricks-esp/php-useful-functions-disable_functions-open_basedir-bypass/README.md)で説明しています。ソケットのメタデータだけでは、コード実行が起きるとは判断できません。

ソケットを探します。<sup>[[1]](#references)[[5]](#references)</sup>

```bash
ss -lnx
find /run /var/run /tmp -type s -ls 2>/dev/null
```

Unixソケット経由でHTTP通信を行います。<sup>[[14]](#references)</sup>

```bash
curl --unix-socket /run/app/app.sock http://localhost/
curl --unix-socket /run/app/app.sock -i http://localhost/admin
```

生のソケットと通信します。<sup>[[12]](#references)[[13]](#references)</sup>

```bash
printf 'status\n' | socat - UNIX-CONNECT:/run/app/app.sock
printf 'help\n' | nc -U /run/app/app.sock
```

ユーザーが制御できるソケット入力がシェルや特権ヘルパーに渡されると、コマンドインジェクションにつながる可能性があります。<sup>[[26]](#references)</sup>具体例については、[ソケット経由のコマンドインジェクション](socket-command-injection.md)を参照してください。

## <span class="translation-source-anchor" id="nftables-review-and-authorized-rule-changes"></span>nftablesの確認と許可されたルール変更

ローカルのファイアウォールルールは、サービスがローカルでは見えるのにリモートからはブロックされる理由や、あるインターフェースから高番ポートに到達できない理由を説明できる場合があります。<sup>[[22]](#references)</sup>

ルールを確認します。<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset
sudo nft list tables
sudo nft list chains
```

対象ポートに影響する破棄ルールを探します。<sup>[[22]](#references)</sup>

```bash
sudo nft list ruleset | grep -Ei 'drop|reject|dport|tcp|udp'
```

許可されたラボ環境では、ハンドルを指定して特定のブロックルールを削除します。<sup>[[22]](#references)</sup>

```bash
sudo nft -a list chain inet filter input
sudo nft delete rule inet filter input handle <handle>
```

テーブル全体をフラッシュするより、該当するハンドルだけを削除してください。原因となっているフィルターを正確に特定し、そのルールだけを変更するのがポイントです。<sup>[[22]](#references)</sup>

## <span class="translation-source-anchor" id="quick-workflow"></span>簡単なワークフロー

```bash
ss -lntup
ss -lnx
ip -br addr
ip route
nmap -sT -Pn --open 127.0.0.1
find /run /var/run /tmp -type s -ls 2>/dev/null
sudo nft list ruleset 2>/dev/null | head -n 80
```

ローカルからのみ利用できるサービス、より高い権限のユーザーで実行されるサービス、管理機能やデバッグ機能を公開するサービス、ループバックやコンテナーネットワークのクライアントを信頼するサービスを優先します。



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [ss(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ss.8.html)
- [2] [ip(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ip.8.html)
- [3] [ip(7) — Linux マニュアルページ](https://man7.org/linux/man-pages/man7/ip.7.html)
- [4] [RFC 4291: IP バージョン 6 アドレス体系](https://www.rfc-editor.org/info/rfc4291/)
- [5] [unix(7) — Linux マニュアルページ](https://man7.org/linux/man-pages/man7/unix.7.html)
- [6] [リダイレクト（Bash リファレンスマニュアル）](https://www.gnu.org/s/bash/manual/html_node/Redirections.html)
- [7] [timeout の呼び出し（GNU Coreutils）](https://www.gnu.org/s/coreutils/timeout)
- [8] [ポートスキャンの手法（Nmap リファレンスガイド）](https://nmap.org/book/man-port-scanning-techniques.html)
- [9] [ホストの検出（Nmap リファレンスガイド）](https://nmap.org/book/man-host-discovery.html)
- [10] [ポートの指定とスキャン順序（Nmap リファレンスガイド）](https://nmap.org/book/man-port-specification.html)
- [11] [ssh(1) — Linux マニュアルページ](https://man7.org/linux/man-pages/man1/ssh.1.html)
- [12] [socat(1) — Linux マニュアルページ](https://www.man7.org/linux/man-pages/man1/socat.1.html)
- [13] [nc(1) — OpenBSD マニュアルページ](https://man.openbsd.org/nc.1)
- [14] [curl command line tool manual](https://curl.se/docs/manpage.html?category=23)
- [15] [openssl-s_client — OpenSSL ドキュメント](https://docs.openssl.org/3.0/man1/openssl-s_client/)
- [16] [tcpdump(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/tcpdump.8.html)
- [17] [RFC 7617: 「Basic」HTTP 認証スキーム](https://www.rfc-editor.org/rfc/rfc7617.html)
- [18] [base64 の呼び出し（GNU Coreutils）](https://www.gnu.org/software/coreutils/manual/html_node/base64-invocation.html)
- [19] [openssl-env — OpenSSL ドキュメント](https://docs.openssl.org/master/man7/openssl-env/)
- [20] [TLS — Wireshark Wiki](https://wiki.wireshark.org/tls)
- [21] [Wireshark ユーザーガイド](https://www.wireshark.org/docs/wsug_html/)
- [22] [nftables マニュアル](https://netfilter.org/projects/nftables/manpage.html)
- [23] [プライベートインターネット向けアドレス割り当て（RFC 1918）](https://www.rfc-editor.org/rfc/rfc1918.html)
- [24] [ip-link(8) — Linux マニュアルページ](https://man7.org/linux/man-pages/man8/ip-link.8.html)
- [25] [OAuth 2.0 認可フレームワーク：ベアラートークンの使用（RFC 6750）](https://www.rfc-editor.org/rfc/rfc6750.html)
- [26] [CWE-78：OS コマンドで使用される特殊要素の不適切な無害化](https://cwe.mitre.org/data/definitions/78.html)
- [27] [aiohttp メンテナーによる注意喚起：follow_symlinks を使った静的ルートのトラバーサル](https://github.com/aio-libs/aiohttp/security/advisories/GHSA-5h86-8mv2-jq9f)
- [28] [HTB: DevHub — systemd とプロセス引数を通じて Jupyter トークンが露出](https://0xdf.gitlab.io/2026/10/10/htb-devhub.html)
- [29] [systemd.socket — ソケットユニットの設定](https://www.freedesktop.org/software/systemd/man/latest/systemd.socket.html)
- [30] [systemctl — ユニット、ソケット、読み込み済みプロパティを調査する](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html)
- [31] [systemd.exec — ネットワーク名前空間とアドレスファミリーの制限](https://www.freedesktop.org/software/systemd/man/latest/systemd.exec.html)
- [32] [systemd.resource-control — ソケットおよびサービスの IP アクセスリスト](https://www.freedesktop.org/software/systemd/man/latest/systemd.resource-control.html)
- [33] [Ubuntu：SSHd がソケットベースのアクティベーションを使用するように](https://discourse.ubuntu.com/t/sshd-now-uses-socket-based-activation-ubuntu-22-10-and-later/30189)
- [34] [Linux Audit：RestrictAddressFamilies 設定](https://linux-audit.com/systemd/settings/units/restrictaddressfamilies/)
{{#include ../../banners/hacktricks-training.md}}
