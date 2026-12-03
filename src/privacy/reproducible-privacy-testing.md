# <span class="translation-source-anchor" id="reproducible-privacy-testing"></span>再現可能なプライバシーテスト

{{#include ../banners/hacktricks-training.md}}

プライバシー保護の設定は、接続できた時点では完了ではありません。想定される境界が、通常の利用時、障害時、復旧時、終了時に検証されて初めて完了です。自分が所有する、または検査する権限を持つインフラを使ってテストしてください。公開の「漏えいテスト」サイトは、新たな観察者になってしまいます。

## <span class="translation-source-anchor" id="build-a-small-authorized-test-environment"></span>許可された小規模なテスト環境を構築する

できれば別々のプロバイダー／ネットワークに、次の3つの役割を用意します。

```text
operator endpoint ---- privacy path ---- owned web/DNS endpoint
       |                                      |
local packet/route view                 server-side logs
       |
controller/provider dashboards and payment/account records
```

各テストの前に、次の内容を記録します。

- テストID、開始・終了時刻（UTC）、担当者、許可の内容。
- エンドポイント／OS／クライアントのバージョンと設定ハッシュ。
- 想定されるIPv4、IPv6、DNS、TLS、アカウント、支払い、物理的な観測結果。
- 検査するログと、その時刻設定／タイムゾーン。
- 合格／不合格の判定基準と、環境の解体時刻。

機密性の高いIDで最初にテストしてはいけません。テスト担当者が管理する合成アカウントと、無害で一意なカナリア値を使ってください。

## <span class="translation-source-anchor" id="network-path-test"></span>ネットワーク経路のテスト

### <span class="translation-source-anchor" id="1-capture-the-baseline"></span>1. ベースラインを取得する

プライバシー保護経路を有効にする前に、ローカルの経路とリゾルバーを記録します。

```bash
ip route
ip -6 route
resolvectl status
```

macOSでは`route -n get default`、`netstat -rn -f inet6`、`scutil --dns`を使います。出力は管理された証拠保管場所にのみ保存してください。ローカル識別情報が含まれる場合があります。

### <span class="translation-source-anchor" id="2-connect-and-inspect-routing"></span>2. 接続してルーティングを確認する

VPN／Tor／ワークロードの名前空間を有効にしてから、管理下にある公開アドレスへの経路を確認します。

```bash
ip route get 192.0.2.10
ip -6 route get 2001:db8::10
```

文書用アドレスをテストサーバーのアドレスに置き換えます。選択されたインターフェース／テーブルが設計どおりであることを確認してください。

### <span class="translation-source-anchor" id="3-observe-from-both-ends"></span>3. 両端から観測する

所有するエンドポイントのURLを設定し、一意で無害なパスをリクエストします。

```bash
: "${PRIVACY_TEST_URL:?Set PRIVACY_TEST_URL to the owned HTTPS endpoint}"
curl --fail --show-error --silent \
  "${PRIVACY_TEST_URL}/privacy-check/run-20260907-001"
```

テスト担当者が管理する実ドメイン、認証済みTLS、機密性のないパストークンを使用します。サーバーログで次の項目を確認します。

- 送信元アドレス／ASNと、想定される出口。
- IPv4とIPv6の別。
- エンドポイントから見えるHost／SNIの挙動。
- ユーザーエージェントとアプリケーションのヘッダー、
- 正確な時刻とリクエストの再利用。

分離されているはずのリクエストに、`X-Forwarded-For`、固有のデバッグ用ヘッダー、または個人を特定できるCookieを追加しないでください。

### <span class="translation-source-anchor" id="4-test-dns-with-an-owned-canary"></span>4. 管理下のカナリアでDNSをテストする

クエリログを管理できる権威DNSテストゾーンを設定します。隔離環境から一意のランダムなラベルを使ってクエリします。

```bash
dig run-20260907-001.privacy-test.example A
dig run-20260907-001.privacy-test.example AAAA
```

権威DNSのログを確認します。通常、記録されるのは再帰リゾルバーであり、必ずしもクライアントではありません。そのリゾルバーを、意図したVPN/Tor/アプリケーションのDNS設計と照合します。ランダムな公開DNSリーク確認サイトは必要ありません。

### <span class="translation-source-anchor" id="5-test-fail-closed-behavior"></span>5. フェイルクローズ動作をテストする

管理下のエンドポイントを宛先とする無害なリクエストループを実行してから、プライバシー経路を停止します。ワークロードは物理インターフェースに切り替わらず、通信に失敗しなければなりません。IPv4とIPv6の両方、およびDNSを確認します。

```bash
: "${PRIVACY_TEST_URL:?Set PRIVACY_TEST_URL to the owned HTTPS endpoint}"
curl -4 --connect-timeout 5 "${PRIVACY_TEST_URL}/run-v4"
curl -6 --connect-timeout 5 "${PRIVACY_TEST_URL}/run-v6"
dig privacy-test.example
```

次の状況でも繰り返します。

- トンネルプロセスのクラッシュ時
- Wi-FiからEthernetまたはホットスポットへの切り替え時
- スリープ／復帰時
- DHCPリースの更新時
- キャプティブポータルの状態変化時
- プロバイダーへの再接続時／鍵の有効期限切れ時

Linuxのネットワーク名前空間／コンテナでは、トンネルを停止し、他のデフォルトルートやリゾルバーがないことを確認します。

```bash
ip netns exec privacy-workload ip route
ip netns exec privacy-workload ip -6 route
ip netns exec privacy-workload resolvectl status
```

名前やコマンドはデプロイ環境によって異なります。コンソールから復旧できる手段がないまま、リモートの本番ホストに貼り付けないでください。

### <span class="translation-source-anchor" id="6-inspect-local-sockets-and-packets"></span>6. ローカルソケットとパケットを調べる

許可を得たうえで、実際に通信しているプロセス／インターフェースを確認します。

```bash
ss -tpn
ss -upn
sudo tcpdump -ni any 'host TEST_SERVER_IP'
```

`TEST_SERVER_IP`を、明示的に指定した管理下のアドレスに置き換えます。無関係なユーザーの通信を広範囲にキャプチャしないでください。物理インターフェースから見えるのはトンネル／ブリッジの接続先であり、宛先が明らかな通信は意図したレイヤーでのみ確認できるはずです。

## <span class="translation-source-anchor" id="tor-and-onion-service-test"></span>Torと.onionサービスのテスト

1. Tor BrowserでTor Projectの接続確認ページを開き、Torが使用されていることを確認します。これを本人確認の証拠とみなさないでください。<sup>[[1]](#references)</sup>
2. 一意のカナリアを付けて、管理下のHTTPSエンドポイントにアクセスし、Torの出口ノードからの接続であること、識別情報を含むCookieがないこと、標準のブラウザーコンテキストであることを確認します。
3. **新しいアイデンティティ**を選択し、別のカナリアを付けて再アクセスして、想定どおりローカルの状態が消去されたことを確認します。出口IPの変更は保証されておらず、「新しいアイデンティティ」の目的でもありません。
4. オニオンサービスには、Tor Browser経由でのみアクセスしてください。許可を得た外部スキャンでサービスホストに公開リスナーがないことを確認し、アプリケーションの応答に公開ホスト名やIPアドレスが含まれていないことを確認してください。
5. オリジンからの外向きDNS/HTTP通信、テンプレート、エラーページ、メール/Webhook、サードパーティのアセットを調べてください。直接フェッチを行うと、オリジンや運用者のアカウントが特定されるおそれがあります。
6. クライアント認証が有効な場合、認証情報を持たないクリーンなTor Browserでは接続できず、認証情報を持つTor Browserでは接続できることを確認してください。
7. テスト用の認証キーをローテーションし、オニオンのIDを変更せずに、失効させたクライアントがアクセスできなくなることを確認してください。

## <span class="translation-source-anchor" id="browser-compartment-test"></span>ブラウザーのコンパートメント分離テスト

テストに必要なフィールドのみを記録し、短期間で保持期間が終了する管理下のページを作成します。個人用とプライバシー用のコンパートメントで、以下を比較してください。

- Cookie／ローカルストレージ／サービスワーカーとキャッシュ；
- ブラウザーの同期／ログイン状態；
- 言語、タイムゾーン、画面／ウィンドウのサイズ、フォント；
- WebRTC／ネットワーク候補；
- 権限と拡張機能から見える変更；
- サーバーで取得できるTLS／HTTPのユーザーエージェントデータ。

Tor Browserを「さらにランダム」にしようとしないでください。合格条件は、個人用ブラウザーとの違いを最大化することではなく、標準の匿名性セットに似ていることと、個人の状態が含まれていないことです。

コピー／貼り付け、ドラッグ／ドロップ、ダウンロードしたファイルを開く操作、パスワードマネージャーの候補、IDプロバイダーのボタンをテストしてください。これらはコンパートメント間をつなぐ一般的な経路です。

## <span class="translation-source-anchor" id="operating-system-isolation-test"></span>オペレーティングシステムの分離テスト

### Tails

1. Persistent Storageを使わないセッションで、安全なファイル／カナリアから始めてください。
2. 完全にシャットダウンして再起動し、ファイルが消えていることを確認してください。
3. 必要な永続化カテゴリを1つだけ有効にしてテストを繰り返し、無関係なブラウザー／アプリケーションの状態が保持されていないことを確認してください。
4. ポータルへのログイン後、Unsafe Browserを機密性の高い操作に使えないこと、およびTorアプリケーションが正常に再接続することを確認してください。

### Whonix/Qubes

1. Gateway／net qubeを停止し、Workstation／app qubeからIPv4、IPv6、DNSにアクセスできないことを実証してください。
2. 明示的に設定されたqube間のクリップボード／ファイル経路のみを試し、その他の共有フォルダー／デバイス経路が存在しないことを確認してください。
3. 使い捨てqubeで無害なテスト文書を開いて閉じ、状態が消えることを確認してください。
4. vault qubeにNetVMがなく、テンプレート／デフォルトの変更によってNetVMを割り当てられないことを確認してください。
5. テスト用VMのスナップショットを作成して復元し、本人確認情報を含む状態が予期せず戻るかどうかを調べます。

## <span class="translation-source-anchor" id="communications-metadata-test"></span>通信メタデータのテスト

選択した各メッセンジャーについて：

1. 管理下のデバイスで、テスト専用の参加者を作成します。
2. 登録に必要なものを記録します：電話番号、アプリストアのアカウント、IPアドレス、プッシュ通知サービス、ユーザー名、または招待。
3. 通知プレビュー、連携デスクトップ、ウェアラブル端末、バックアップを調べながら、無害なメッセージを1件送信します。
4. 安全性／セキュリティコードを、独立した経路で確認します。
5. 開封確認／プッシュ通知を無効にするか、Tor／ローカルトランスポートを一度に1つずつ有効にし、信頼性／メタデータの変化を観察します。
6. テスト用バックアップをエクスポートまたは復元し、含まれるプロフィール、連絡先、履歴を正確に記録します。
7. テスト用デバイスを紛失または失効させ、残りの参加者に想定どおりの鍵／デバイスの変更が表示されることを確認します。

関与していない人に連絡したり、迷惑なトラフィックを発生させたりしてテストしないでください。

## <span class="translation-source-anchor" id="file-sanitization-test"></span>ファイルのサニタイズテスト

1. 元ファイルのハッシュを取得し、暗号化された証拠保管領域に保存します：

```bash
sha256sum ./original/file > ./original/file.sha256
```

2. [プライバシーを保護する通信と共有](privacy-preserving-communications-and-sharing.md)に記載された形式固有の手順で、サニタイズ済みのコピーを作成します。
3. メタデータの一覧を比較します：

```bash
exiftool -a -u -g1 ./original/file
exiftool -a -u -g1 ./clean/file
```

4. 使い捨て環境でコピーをレンダリング／開きます。非表示のコンテンツ、添付ファイル、リンク、フォーム、レイヤー、サムネイル、視覚的な識別情報を確認します。
5. 既知のカナリアとなる作成者名／メールアドレス／パス文字列について、ステージング済みのコピーだけを検索します。
6. 最終出力のハッシュを取得し、公開するファイルそのものを別の担当者に確認してもらいます。

ExifToolの出力に情報がないことは、匿名性の証明にはなりません。ファイル形式の内部情報、ピクセル、文章、配布記録は残ります。

## <span class="translation-source-anchor" id="payment-privacy-test"></span>決済プライバシーのテスト

許可された最小額、または公式のテストネットワーク／サンドボックスを使用します：

1. 支払者、受取人／加盟店、発行者／取引所、ネットワーク／ノード、公開台帳、会計担当者／管理者それぞれに見える情報を想定して書き出します。
2. 虚偽の身元情報を使わずに、一意のテスト用請求書／加盟店の環境を作成します。
3. 1回だけ支払い、その後、該当する場合は**自分の**領収書、明細書、加盟店ダッシュボード、ウォレット／ノードのログ、公開チェーン上の表示を収集します。
4. 金額、タイムスタンプ、アドレス／トークン、アカウント、IP／デバイス、配送先、返金ルートが観測者テーブルと一致するか確認します。
5. ビットコインの場合、ウォレットのコインコントロール画面で、アドレスの再利用、選択された入力、釣り銭、後の統合を調べます。
6. シールド型プロトコルでは、実際に使われるプール／経路と、閲覧キーで何が明らかになるかを確認します。ウォレットのブランド表示だけからプライバシーを推測してはいけません。
7. 電子現金／Talerでは、少額を使ってバックアップ／復元、返金、償還をテストし、ミント／取引所／連合の境界記録を文書化します。
8. 仮想カード／テスト用認証情報を失効させ、その後の承認が拒否されることを確認するとともに、正当な返金処理についても把握しておきます。
9. 必要な税務／承認の証拠を照合し、暗号化して保管します。

「プライバシーテスト」と称して、循環送金、しきい値を意識した分割、偽の購入、疑わしい返金を決して行ってはいけません。

## <span class="translation-source-anchor" id="authorized-red-team-accountability-drill"></span>承認済みレッドチームの説明責任訓練

演習の前に、机上演習と技術演習を実施します。

1. オペレーターは、承認された各ソース経路から無害なカナリアを起動します。
2. ブラインドテストを意図している場合、対象のSOCはオペレーターの身元を知らされずに、検知した内容を記録します。
3. 演習管理者は、エスクローされた対応表と署名済み作業記録を使って、ソース → エンゲージメント → オペレーターを特定します。
4. 管理者は緊急停止を指示し、オペレーターとインフラ所有者は、ROEで定めた時間内に停止できることを実証します。
5. プロバイダーへの不正利用報告には、適切な24時間対応の連絡先と承認参照情報を記載します。
6. 証拠には、不要なペイロード内容を保持せずに、対象、時刻、ツール／作業、オペレーターを記録します。
7. 別のオペレーターが認証情報の失効とリソースの撤去を検証します。

SOCから個人／自宅のインフラが簡単に見えてしまう**か、** 管理者がソースを迅速に特定して停止できない場合は、準備状況の審査を不合格とします。

## <span class="translation-source-anchor" id="test-record-template"></span>テスト記録のテンプレート

```text
Test ID / date (UTC):
Authorization / owner:
Claim under test:
Expected observers:
Endpoint + versions:
Configuration hash:
Normal result:
Failure/reconnect result:
Server/provider/account evidence:
Unexpected linkage:
Pass/fail:
Remediation + retest ID:
Evidence retention/deletion date:
```

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Tor Project — 接続チェック](https://check.torproject.org/)
- [2] [WireGuard — ルーティングとネットワーク名前空間](https://www.wireguard.com/netns/)
- [3] [ExifTool — FAQとメタデータのガイダンス](https://exiftool.org/faq.html)
- [4] [NIST SP 800-115 — 情報セキュリティのテストと評価に関する技術ガイド](https://csrc.nist.gov/pubs/sp/800/115/final)
{{#include ../banners/hacktricks-training.md}}
