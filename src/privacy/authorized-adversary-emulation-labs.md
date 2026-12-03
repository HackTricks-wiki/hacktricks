# <span class="translation-source-anchor" id="authorized-adversary-emulation-labs"></span>認可済みアドバーサリー・エミュレーションラボ

{{#include ../banners/hacktricks-training.md}}

これらの演習では、不正な侵害ではなく**観測可能なアーキテクチャ**を再現します。Dockerを備えた専用のLinuxラボホストで実行してください。機密性の高い認証情報は使わず、第三者のターゲットへの経路も設けないでください。明示的な後片付けができるよう、名前は固定されています。

{% hint style="danger" %}
以下の所有コンテナ、AP、ルーター、アカウント、合成トランザクションを、公開プロキシ、隣人のWi-Fi、自分が管理していない本番CDNテナント、または実際の不正資金に置き換えないでください。書面による許可は、すべてのシステムと無線環境を対象としていなければなりません。
{% endhint %}

## <span class="translation-source-anchor" id="lab-1-owned-orb-and-redirector-chain"></span>ラボ1：所有するORBとリダイレクタのチェーン

**目的：** 各リレーが隣接するホップだけを認識し、ターゲットには出口だけが記録されることを示します。これは侵害されたデバイスを使わずに、T1090.003/T1584の構造をエミュレートします。

**要件：** Docker Engineと、`ht-orb-`で始まる未使用のコンテナ名。

### <span class="translation-source-anchor" id="build"></span>ビルド

```bash
docker network create ht-orb-entry
docker network create ht-orb-transit
docker network create ht-orb-target

docker run -d --name ht-orb-target --network ht-orb-target nginx:alpine

docker run -d --name ht-orb-r2 --network ht-orb-transit \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-target:80
docker network connect ht-orb-target ht-orb-r2

docker run -d --name ht-orb-r1 --network ht-orb-entry \
  alpine/socat -d -d TCP-LISTEN:8080,fork,reuseaddr TCP:ht-orb-r2:8080
docker network connect ht-orb-transit ht-orb-r1

docker run --rm --network ht-orb-entry curlimages/curl:latest \
  -sS http://ht-orb-r1:8080/ >/dev/null
```

### <span class="translation-source-anchor" id="verify-the-visibility-boundaries"></span>可視性の境界を確認する

```bash
docker logs ht-orb-target
docker logs ht-orb-r1
docker logs ht-orb-r2
docker inspect -f '{{range .NetworkSettings.Networks}}{{.NetworkID}} {{.IPAddress}}{{println}}{{end}}' \
  ht-orb-r1 ht-orb-r2 ht-orb-target
```

期待される結果：Nginxには、ワンショットクライアントではなく、`ht-orb-target`上で`ht-orb-r2`のアドレスが記録されます。リレーのログに表示される接続元は、隣接するネットワークのみです。ただし、Dockerのコントロールプレーンを調べれば経路全体を再構成できます。これはプロバイダーやコントローラーの証拠に相当します。

### <span class="translation-source-anchor" id="detection-experiments"></span>検知実験

1. 60秒ごとにリクエストを繰り返し、到着間隔とバイト数をグラフ化します。
2. `ht-orb-r2`を新しい名前とアドレスのコンテナに置き換えます。ただし、同じ間隔とアプリケーションリクエストは維持します。IPのみを使うルールではチェーンを検知できなくなる一方、挙動からは関連付けられることを確認してください。
3. ラボホストで`tcpdump`を使い、3つのDockerブリッジ上でキャプチャしてタイムスタンプを比較します。
4. `ht-orb-r2`を停止し、エントリからターゲットへの直接的なフォールバックがないことを確認します。

### <span class="translation-source-anchor" id="teardown"></span>後片付け

```bash
docker rm -f ht-orb-r1 ht-orb-r2 ht-orb-target
docker network rm ht-orb-entry ht-orb-transit ht-orb-target
```

## <span class="translation-source-anchor" id="lab-2-snihost-mismatch-and-redirector-logging"></span>ラボ2：SNI/Hostの不一致とリダイレクタのログ記録

**目的：** ドメインフロンティングの基盤となるルーティング手法を、プライベートなローカルエッジ上で再現し、どこで可視化されるかを示します。公開CDNは使用しません。

### <span class="translation-source-anchor" id="build-a-local-tls-edge"></span>ローカルTLSエッジを構築する

```bash
ht_front_dir="$(mktemp -d)"
openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
  -subj '/CN=front.lab' \
  -keyout "$ht_front_dir/key.pem" -out "$ht_front_dir/cert.pem"

cat >"$ht_front_dir/default.conf" <<'EOF'
log_format routing '$remote_addr sni=$ssl_server_name host=$host request="$request"';
server {
    listen 443 ssl;
    server_name front.lab;
    ssl_certificate /etc/nginx/tls/cert.pem;
    ssl_certificate_key /etc/nginx/tls/key.pem;
    access_log /var/log/nginx/access.log routing;
    location / {
        if ($host != origin.lab) { return 404; }
        proxy_pass http://ht-front-target:80;
    }
}
EOF

docker network create ht-front-net
docker run -d --name ht-front-target --network ht-front-net nginx:alpine
docker run -d --name ht-front-edge --network ht-front-net -p 127.0.0.1:8443:443 \
  -v "$ht_front_dir/default.conf:/etc/nginx/conf.d/default.conf:ro" \
  -v "$ht_front_dir:/etc/nginx/tls:ro" nginx:alpine
```

### <span class="translation-source-anchor" id="send-and-observe-the-mismatch"></span>不一致を送信して観察する

```bash
curl -k --resolve front.lab:8443:127.0.0.1 \
  -H 'Host: origin.lab' https://front.lab:8443/
docker logs ht-front-edge
```

想定されるログフィールドには`sni=front.lab host=origin.lab`が含まれます。ECHを使用していない限り、クライアントからエッジまでのパケットキャプチャではSNIが見えます。このリンク上ではHTTP Hostは暗号化されています。TLSを終端するエッジでは両方が見えます。

次に通常のリクエストを送信し、ポリシーによって拒否されることを確認します。

```bash
curl -k --resolve front.lab:8443:127.0.0.1 https://front.lab:8443/
```

### <span class="translation-source-anchor" id="detection-assertion"></span>検知の確認事項

ポートと大文字・小文字を正規化し、既知のリバースプロキシの例外を確認したうえで、`sni != host`に対してアラートを出します。重大度を割り当てる前に、プロセスとテナント／オリジンのコンテキストを追加します。

### <span class="translation-source-anchor" id="teardown-1"></span>後片付け

```bash
docker rm -f ht-front-edge ht-front-target
docker network rm ht-front-net
rm -rf -- "$ht_front_dir"
```

## <span class="translation-source-anchor" id="lab-3-fast-flux-dns-telemetry"></span>ラボ 3：ファストフラックスDNSテレメトリ

**目的：** 安全な低TTL／複数ASN風のDNSデータセットを生成し、分析ルールを検証します。返されるRFC 5737の文書用アドレスは、この目的ではルーティングできません。

### <span class="translation-source-anchor" id="run-an-authoritative-server"></span>権威DNSサーバーを実行する

```bash
ht_dns_dir="$(mktemp -d)"
cat >"$ht_dns_dir/Corefile" <<'EOF'
.:53 {
    log
    errors
    file /zones/db.lab lab
}
EOF

mkdir -p "$ht_dns_dir/zones"
cat >"$ht_dns_dir/zones/db.lab" <<'EOF'
$ORIGIN lab.
@ 60 IN SOA ns.lab. hostmaster.lab. 1 60 60 60 5
@ 60 IN NS ns.lab.
ns 60 IN A 192.0.2.53
flux 5 IN A 192.0.2.10
flux 5 IN A 198.51.100.20
flux 5 IN A 203.0.113.30
EOF

docker run -d --name ht-flux-dns -p 127.0.0.1:1053:53/udp \
  -v "$ht_dns_dir/Corefile:/Corefile:ro" \
  -v "$ht_dns_dir/zones:/zones:ro" coredns/coredns:latest -conf /Corefile

for query_number in 1 2 3 4 5; do
  dig @127.0.0.1 -p 1053 flux.lab A +noall +answer
done
docker logs ht-flux-dns
```

期待される結果：各応答には文書用IPアドレスが3つ含まれ、TTLは5秒です。実際のファストフラックスでは、時間の経過とともにサブセットもローテーションします。ゾーンシリアル／アドレスを変更し、この使い捨てサーバーを再起動して、複数の期間のデータを作成してください。

### <span class="translation-source-anchor" id="analytic-validation"></span>分析ルールの検証

5分間のウィンドウについて、`median(TTL)`、異なる応答数、異なる合成ASN／地理ラベル、および応答の変動を算出します。疑わしい指標が少なくとも2つあり、さらにプロセスまたは後続イベントがあることを条件とします。同じ分析ルールを既知のCDNサンプルにも適用し、誤検知を測定してください。

### <span class="translation-source-anchor" id="teardown-2"></span>後片付け

```bash
docker rm -f ht-flux-dns
rm -rf -- "$ht_dns_dir"
```

## <span class="translation-source-anchor" id="lab-4-nearest-neighbor-wireless-pivot"></span>ラボ 4：近隣ネットワーク経由のワイヤレス・ピボット

**目的：** 自分が所有する2つの「組織」を使って、APT28の境界不一致を再現します。Wi-Fiハードウェア／ドライバーのコマンドはさまざまなため、すべての無線機器に1つの`hostapd`コマンドが適用できるかのように装うのではなく、検証可能な役割と証跡を定めます。

### <span class="translation-source-anchor" id="equipment"></span>機器

- 隔離されたラボ用チャネル／SSID`HT-NEIGHBOR`および`HT-TARGET`で使用する、自分が所有する2台のAP。
- `HT-TARGET`からのみアクセスできるターゲットサービス1つ。
- 両方のAPに接続できる、自分が所有するデュアル無線対応のLinuxピボット1台。
- `HT-NEIGHBOR`の背後にあるリモート操作用ワークステーション1台。
- RADIUS／NACまたはAP接続ログ、DHCPログ、およびピボットの監査／プロセスログ。

### <span class="translation-source-anchor" id="procedure"></span>手順

1. 許可されたエリアの外にどちらのSSIDも届かないよう、物理的に隔離するか電波を減衰させます。電波調査で確認してください。
2. `HT-TARGET`に演習用のIDを設定し、最初の実行ではデバイス証明書／ポスチャ検証を意図的に省略します。これをテスト対象の条件として記録してください。
3. ピボットの1つ目のインターフェースを`HT-NEIGHBOR`に、2つ目を`HT-TARGET`に接続します。一般的なブリッジは**有効にしないでください**。ホストファイアウォールで、ターゲットサービス／ポートのみを通過させます。
4. ワークステーションからピボットへの認証済みトンネルを開き、その経由でターゲットサービスにアクセスします。
5. ピボットのプロセス／インターフェースの作成、両方のAPへの接続、ターゲットのRADIUSイベント、DHCPリース、およびターゲットから見た送信元アドレスを記録します。
6. コントローラのマップを使わずに一連の動きを再構成するよう、検知チームに依頼します。
7. `HT-TARGET`でEAP-TLS／管理対象デバイスのポスチャ検証を有効にし、ピボットの承認済みターゲット証明書を削除して再試行します。アクセスは認証時に拒否されるはずです。
8. 初めて確認されるランダム化MACアドレスでも繰り返します。証明書／デバイスの判定が引き続き機能し、MACアドレスだけをIDとして扱うルールがないことを確認してください。

### <span class="translation-source-anchor" id="success-criteria"></span>成功基準

- 標的に最初に見えるのは、ワークステーションではなくローカルのWi-Fiクライアントです。
- 統合テレメトリから、近隣制御経路と標的無線経路を同時に持つピボットが1つ特定されます。
- 証明書／デバイスに基づくアクセス許可により、2回目の実行は阻止されます。
- 隔離されたラボの外部ネットワークには、パケットは一切到達しません。

## <span class="translation-source-anchor" id="lab-5-dead-drop-resolver-sequence"></span>ラボ5：デッドドロップ型リゾルバーのシーケンス

**目的：** 正規のものに見えるオブジェクトを読み取り、ポインターをデコードして、直ちに別のサービスへ接続するプロセスを検出する。

### <span class="translation-source-anchor" id="build-1"></span>ビルド

```bash
docker network create ht-ddr-net
docker run -d --name ht-ddr-c2 --network ht-ddr-net nginx:alpine

docker run -d --name ht-ddr-web --network ht-ddr-net python:3-alpine \
  sh -c 'mkdir -p /srv && printf aHR0cDovL2h0LWRkci1jMjo4MC8= > /srv/profile.txt && python -m http.server 8000 -d /srv'

docker run --rm --name ht-ddr-client --network ht-ddr-net python:3-alpine \
  python -c 'import base64,urllib.request; p=urllib.request.urlopen("http://ht-ddr-web:8000/profile.txt").read(); u=base64.b64decode(p).decode(); print(urllib.request.urlopen(u).status)'

docker logs ht-ddr-web
docker logs ht-ddr-c2
```

エンコードされたコンテンツは`http://ht-ddr-c2:80/`です。有効な検出では、同じ短命なプロセス／コンテナが`/profile.txt`を読み取り、コンテンツをデコードして、数秒以内に`ht-ddr-c2`へ接続することを関連付けます。オブジェクトの応答をハッシュ化して保全してください。

### <span class="translation-source-anchor" id="teardown-3"></span>後片付け

```bash
docker rm -f ht-ddr-web ht-ddr-c2
docker network rm ht-ddr-net
```

## <span class="translation-source-anchor" id="lab-6-synthetic-peel-chain-and-bridge-graph"></span>ラボ6：合成ピールチェーンとブリッジグラフ

**目的：** 実在の資産、アカウント、サービスを使わずに、値の追跡を練習する。

### <span class="translation-source-anchor" id="create-and-trace-the-dataset"></span>データセットの作成と追跡

```bash
ht_graph_dir="$(mktemp -d)"
cat >"$ht_graph_dir/edges.csv" <<'EOF'
time,chain,source,destination,amount,label
10:00,A,theft,a1,100,source
10:10,A,a1,shop1,3,payment
10:10,A,a1,a2,96.9,change
10:20,A,a2,shop2,4,payment
10:20,A,a2,a3,92.8,change
10:30,A,a3,bridge_in,90,bridge_deposit
10:36,X,bridge_in,bridge_out,89.5,bridge_link_inference
10:36,B,bridge_out,b1,89.5,bridge_withdrawal
10:50,B,b1,exchange,89,service_deposit
EOF

python3 - "$ht_graph_dir/edges.csv" <<'PY'
import csv, sys
edges = list(csv.DictReader(open(sys.argv[1], newline="")))
frontier, seen = {"theft"}, set()
while frontier:
    src = frontier.pop()
    for e in edges:
        if e["source"] == src and (src, e["destination"]) not in seen:
            seen.add((src, e["destination"]))
            print(f'{e["time"]} {e["chain"]}: {src} -> {e["destination"]} {e["amount"]} [{e["label"]}]')
            frontier.add(e["destination"])
PY
```

分析担当者は、ピール／変更のパターンを特定し、ブリッジリンクは別途裏付けが必要な推論として扱い、手数料と価値の差を計算し、取引所についてはオフチェーンの証拠取得依頼として記録してください。値または時刻を1つ変更し、確信度がどう変化するかを記録してください。

### <span class="translation-source-anchor" id="teardown-4"></span>後片付け

```bash
rm -rf -- "$ht_graph_dir"
```

## <span class="translation-source-anchor" id="lab-7-passive-traffic-signaling-sensor"></span>ラボ7：パッシブ・トラフィック・シグナリング・センサー

**目的：** シェル、永続化、リモートアクセスを作成せずに、マジック値で起動するパッシブ型インプラントのネットワーク上の特徴を模擬する。リスナーはループバックにのみバインドし、無害なイベントを記録します。

```bash
ht_signal_dir="$(mktemp -d)"
cat >"$ht_signal_dir/listener.py" <<'PY'
import hmac, socket

token = b"HT-LAB-ACTIVATE"
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 45679))
for _ in range(2):
    data, peer = sock.recvfrom(1024)
    if hmac.compare_digest(data, token):
        print(f"authorized lab activation from {peer[0]}", flush=True)
PY

python3 "$ht_signal_dir/listener.py" >"$ht_signal_dir/events.log" &
ht_signal_pid=$!
sleep 1

python3 - <<'PY'
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.sendto(b"ordinary-traffic", ("127.0.0.1", 45679))
s.sendto(b"HT-LAB-ACTIVATE", ("127.0.0.1", 45679))
PY

wait "$ht_signal_pid"
cat "$ht_signal_dir/events.log"
rm -rf -- "$ht_signal_dir"
```

期待される結果：通常のトラフィックではアプリケーションイベントは発生せず、指定されたトークンの場合にのみ発生します。実行中にループバックトラフィックをキャプチャし、ネットワークセンサーが両方のデータグラムを引き続き検出できることを確認してください。次に、予期しない長時間稼働のパケットリスナーまたはパケットキャプチャフィルターを検出するホスト制御を評価してください。実際のRedPenguinパッシブ型インプラントはルーター上のトラフィックを検査し、危険な機能を提供していました。このラボでは、意図的にそのどちらも行いません。

## <span class="translation-source-anchor" id="exercise-report-template"></span>演習報告書テンプレート

各ラボについて、以下を記録してください：

- 許可および隔離された対象範囲；
- 仮説とATT&CKのテクニック；
- トポロジーと観測者の表；
- 正確な開始／終了時刻と設定ハッシュ；
- センサーごとの予想イベント数；
- 実際に観測されたイベントと保持期間の欠落；
- 分析ロジック、しきい値、誤検知のサンプル；
- 対象チームが経路を再構成できたかどうか；
- 緩和策の再テスト結果；および
- 撤去／復旧の証拠。

緩和策の適用後に検知を再実行し、ラボのすべてのリソースを撤去するまで、演習は完了しません。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [MITRE ATT&CK — マルチホッププロキシ（T1090.003）](https://attack.mitre.org/techniques/T1090/003/)
- [2] [MITRE ATT&CK — ドメインフロンティング（T1090.004）](https://attack.mitre.org/techniques/T1090/004/)
- [3] [MITRE ATT&CK — Fast Flux DNS（T1568.001）](https://attack.mitre.org/techniques/T1568/001/)
- [4] [Volexity — 最近傍攻撃](https://www.volexity.com/blog/2024/11/22/the-nearest-neighbor-attack-how-a-russian-apt-weaponized-nearby-wi-fi-networks-for-covert-access/)
- [5] [MITRE ATT&CK — Dead Drop Resolver（T1102.001）](https://attack.mitre.org/techniques/T1102/001/)
- [6] [MITRE ATT&CK — トラフィックシグナリング（T1205）](https://attack.mitre.org/techniques/T1205/)
{{#include ../banners/hacktricks-training.md}}
