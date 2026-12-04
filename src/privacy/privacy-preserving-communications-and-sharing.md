# <span class="translation-source-anchor" id="privacy-preserving-communications-and-sharing"></span>プライバシーを保護する通信と共有

{{#include ../banners/hacktricks-training.md}}

エンドツーエンド暗号化はコンテンツを保護しますが、アカウント、電話番号、連絡先グラフ、IPアドレス、プッシュトークン、通知プレビュー、送信時刻、ファイルのメタデータ、受信者の行動を自動的に隠すものではありません。どのメタデータを削除できるか、またどのような監視者が新たに加わるかを基準にツールを選びましょう。

メッセンジャー固有のメタデータ漏えいについては、[配信確認のタイミング](../generic-methodologies-and-resources/side-channel-attacks-on-messaging-protocols.md)により、WhatsApp、Signal、Threemaにおけるクライアントの活動や位置の推測が可能になります。一方、[WhatsAppのプレキー・バンドル枯渇](../generic-methodologies-and-resources/whatsapp-prekey-bundle-side-channel.md)は、メッセージが配信されなくても成立する、サーバー側の別個の補充オラクルです。

## <span class="translation-source-anchor" id="compare-communication-models"></span>通信モデルを比較

| Tool/model | 有用な特性 | 残る監視者と制限事項 |
|---|---|---|
| シグナル | 成熟したE2EE。電話番号を共有せずにユーザー名から連絡を開始できる。Sealed Senderによりサービス側のメタデータを削減 | 登録に電話番号が必要。サービス、プッシュ通知プロバイダー、連絡先、エンドポイントには一部の情報が残る |
| SimpleX | グローバルなユーザー識別子なし。連絡先ごとのキュー。Tor経由の通信も利用可能 | リレーのタイミング／通信、プッシュサービス、招待、エンドポイントから情報が漏れる。比較的新しく、エコシステムも小規模 |
| Briar | 直接同期。オンライン時はTor、オフライン時はBluetooth／Wi-Fiを使用。中央メッセージストアなし | 連絡先とエンドポイントに情報が残る。近距離無線の監視者にも見える。Android中心。双方が利用可能な状態にするか、Mailboxを使用する必要がある |
| OnionShare | 一時的なオニオンサービスを介して、ファイルの直接送信・受信、チャット、サイト公開が可能。ストレージプロバイダー不要 | 送信者のコンピューターがサービスとなる。リンクを持つ人にはアクセスが分かる。タイミングとエンドポイントの情報は残る |
| `age`暗号化ファイル | 通信手段に依存しない、受信者鍵によるシンプルな暗号化 | 通信手段から送信者、受信者、タイミング、サイズが分かる。ファイル名、アーカイブのメタデータ、エンドポイントの情報も残る |
| 通常のメール＋TLS | サーバー間の通信路を暗号化 | どちらのメールプロバイダーも通常、内容を読み取り、ルーティング情報やアカウントのメタデータを保持できます |

## <span class="translation-source-anchor" id="signal-private-contact-without-number-disclosure"></span>Signal：電話番号を明かさずにプライベートに連絡

Signalのユーザー名を使えば、相手に自分の電話番号を知らせずにチャットを始められますが、登録には電話番号が必要です。<sup>[[1]](#references)</sup> Sealed Senderはメタデータ保護を段階的に強化する機能であり、IPアドレスやタイミングの相関分析をすべて防げるわけではありません。<sup>[[2]](#references)</sup>

### <span class="translation-source-anchor" id="workflow"></span>ワークフロー

1. Signalは公式のアプリストアまたはプロジェクトからインストールし、まずOSをアップデートしてください。
2. 適法に使用する権利のある電話番号で登録してください。レンタルSMS認証、他人の電話番号、または虚偽の身元情報で取得したプロバイダーアカウントは使用しないでください。
3. **設定 → プライバシー → 電話番号**で、脅威モデルに応じて、電話番号を閲覧できる人と電話番号からアカウントを検索できる人を設定してください。
4. 新しい連絡先に見つけてもらうため、ユーザー名を作成してください。正確なリンクまたはQRコードを、すでに認証済みの経路で共有してください。ユーザー名は変更でき、プロフィール名とは異なります。
5. 利便性に見合うだけの価値がなければ、連絡先のアップロードやアクセス権限を無効にしてください。プラットフォームが対応している場合は、連絡先を手動で追加してください。
6. 機密性の高い内容を送る前に、連絡先の詳細を開き、安全番号またはQRコードを別の経路か対面で照合してください。
7. リンク済みデバイス、登録ロック/PIN、通知プレビュー、画面のセキュリティ、通話のリレー、消えるメッセージの既定値、バックアップの動作を確認してください。
8. 機密性のないテストメッセージを送り、通話してください。双方でロック画面、デスクトップ、ウェアラブル端末、クラウド通知に残る痕跡を確認してください。
9. 安全番号の変更や予期しないリンク済みデバイスは、調査が必要な事象として扱い、自動的に無視する警告とは考えないでください。

仮名のプロフィール写真、自己紹介、グループ参加状況、行動予定を、本人を特定できるSignalの利用状況と結び付けないでください。

## <span class="translation-source-anchor" id="simplex-per-contact-connections-without-a-global-identifier"></span>SimpleX：全体共通の識別子を使わず、連絡先ごとに接続

SimpleXは一方向のキューを通じてメッセージをルーティングし、ネットワーク全体で共通のユーザー識別子を割り当てません。それでも、同サービスのポリシーには、通信セッション、一時的なサーバーデータ、プッシュ通知に伴うトレードオフ、エンドポイントの管理責任が記載されています。<sup>[[3]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-1"></span>ワークフロー

1. 公式プロジェクトまたはストアから、保守されているクライアントをダウンロードし、提供元を確認してください。複数の身元情報を混在させたくない場合は、専用のOS/アプリプロファイルを使用してください。
2. コンテキストに合った表示名と画像を使い、**ローカル**プロフィールを作成してください。バックアップなしでアプリを削除すると、プロフィールと接続が失われることがあります。
3. 初回起動時に、通知モードを慎重に選択してください。即時のモバイルプッシュ通知により、Apple/Googleのインフラに追加のメタデータが露出する可能性があります。
4. 連絡先ごとに、一度限りの招待リンクを作成してください。認証済みの経路で受け渡してください。有効な招待リンクを入手した人は誰でも、利用を試みる可能性があります。
5. 接続後、連絡先の詳細を開き、対面または独立した認証済みの経路でセキュリティコードを照合してください。<sup>[[4]](#references)</sup>
6. 対応している場合は、無関係なグループ間で同じプロフィールを使い回さず、グループごとにインコグニートプロフィールを使用してください。
7. ローカルネットワークやサーバーに直接のIPアドレスを知られたくない場合は、クライアントが対応するTorトランスポートを設定してください。変更後に接続を確認し、非対応のシステムプロキシを無理に適用しないでください。
8. 配信確認、リンクのプレビュー、通話、自動ダウンロード、データベースのエクスポート／バックアップを確認します。それぞれがメタデータやエンドポイントの露出に影響します。
9. 予備の隔離された端末で復元をテストし、稼働中のプロファイル状態を複製して同時に実行しないでください。プロジェクトは、複製したコピーを同時に使うと会話に支障が生じる可能性があると警告しています。

グローバル識別子がなくても、コンテンツ、プロフィールの使い回し、招待の送信、タイミング、ソーシャルグラフを通じて、連絡先にユーザーを特定される可能性があります。

## <span class="translation-source-anchor" id="briar-direct-and-disruption-resistant-messaging"></span>Briar：直接通信と妨害への耐性を備えたメッセージング

Briarは、オンライン時にはTor経由で、また地域的な通信障害時にはBluetooth／Wi-Fi経由で、端末間で直接同期します。公式の脅威モデルでは、近距離無線に対する敵対的な監視は限定的であると想定しているため、ローカル無線通信は見えないわけではありません。<sup>[[5]](#references)</sup>

### <span class="translation-source-anchor" id="workflow-2"></span>ワークフロー

1. Briarは公式の配布元からインストールし、パッケージの入手元を確認します。セキュリティ更新が最新の、サポート対象Android端末を使用してください。
2. 固有の文脈に合ったニックネームと強力なパスワードを使って、ローカルアカウントを作成します。パスワードをリセットする方法はありません。ロック解除用の秘密情報を復元できることを確認してください。
3. 可能であれば、互いのQRコードをスキャンして対面で連絡先を追加します。これにより連絡先を認証でき、相関付けられる可能性のある経路でリンクを送る必要がなくなります。
4. 接続設定では、必要な通信方式だけを有効にします。Tor／インターネット、Wi-Fi、Bluetoothのいずれか、または複数を選びます。必要がないときはローカル無線を無効にしてください。
5. 非同期配信には、専用の常時給電端末でBriar Mailboxを使用することを検討します。メッセージサーバーと同様に、所在を把握し、物理的に保護してください。
6. インターネット接続がある状態で問題のないテストメッセージを送り、次に、所有者の許可を得た場所でインターネットを無効にして、予定している通信障害時の手順をテストします。
7. Androidのバックアップ、通知のプレビュー、スクリーンショット、エクスポートしたコンテンツを確認してください。端末のロックが解除された場合や侵害された場合、ローカルの暗号化ストレージも露出します。
8. 連絡先や端末を紛失した場合は削除し、物理的な管理権限またはアカウントのパスワードが侵害された場合は、その文脈全体の利用を終了してください。

## <span class="translation-source-anchor" id="onionshare-direct-temporary-transfer"></span>OnionShare：一時的な直接転送

OnionShareは送信者／受信者のコンピューター上でオニオンサービスを実行します。ファイルはストレージプロバイダーにアップロードされず、通信はTor内でエンドツーエンド暗号化されます。<sup>[[6]](#references)</sup>完全なオニオンURLは、それを所持する人にアクセス権を与えるため、保護する必要があります。

### <span class="translation-source-anchor" id="gui-file-sharing-workflow"></span>GUIでのファイル共有手順

1. OnionShareは公式の署名済み配布版からインストールし、受信者側にはTor Browserをインストールします。
2. ファイルの**サニタイズ済みコピー**を専用の一時保管ディレクトリに入れます。OnionShareに個人用ホームディレクトリを指定しないでください。
3. **Share Files**を開き、一時保管したファイルだけを追加します。秘密鍵によるアクセス保護は有効のままにし、受信者が1人の場合は**ファイル送信後に共有を停止**も有効にしておきます。
4. 共有を開始し、完全なオニオンURLを、すでに認証済みのE2EEチャネルで送信します。メール、課題管理システム、公開チャットに貼り付けないでください。
5. 受信者はTor BrowserでURLを開き、送信者とファイル名／サイズが想定どおりであることを確認してからダウンロードします。
6. ファイル自体がセキュリティ境界となる場合は、完全性を確認するため、事前に合意したSHA-256ダイジェスト、または別途送信されたSHA-256ダイジェストを双方で照合します。
7. ダウンロード後にOnionShareが停止したことを確認します。停止していない場合は手動で停止し、アプリケーションを終了してください。
8. 保持ポリシーに従ってステージング済みのコピーを削除し、意図しないファイル名の漏えいがないか、OnionShareの履歴／ログ設定を確認します。

### <span class="translation-source-anchor" id="cli-workflow"></span>CLIでのワークフロー

公式CLIではファイルを位置引数として指定でき、既定では共有が1回完了すると停止します。公式CLIとTorがインストールされたホストで、次のようにします。

```bash
# Inspect the installed version and options first
onionshare-cli --help

# Share one sanitized file; stop after one hour even if unused
onionshare-cli --auto-stop-timer 3600 ./staging/report-clean.pdf
```

生成された完全なURLを安全な方法で送信します。脅威モデル上、その結果生じる露出が明示的に必要でない限り、`--public`、`--no-autostop-sharing`、詳細なファイル名ログ記録、永続化を追加しないでください。<sup>[[7]](#references)</sup>

受信した文書は悪意あるものとして扱います。身元と結び付くホストではなく、使い捨てVMやDangerzoneのようなレンダラーで開いてください。

## <span class="translation-source-anchor" id="encrypt-a-file-independently-with-age"></span>`age`でファイルを個別に暗号化する

保存／メールサービスのプロバイダーにファイルを見られる可能性がある場合、転送手段に依存しない暗号化が役立ちます。ただし、送信者、受信者、サイズ、タイミング、ファイル名は、それぞれ別途対処しない限り秘匿されません。

### <span class="translation-source-anchor" id="recipient-setup"></span>受信者の設定

```bash
# Creates a secret identity file; protect its permissions and backup
age-keygen -o recipient-identity.txt

# Derive a public recipient file safe to share
age-keygen -y recipient-identity.txt > recipient-public.txt
```

公開受信者文字列を別のチャネルで認証します。その後、送信者は次を実行します。

```bash
age -R recipient-public.txt -o package.tar.age package.tar
```

受信者は新しいパスに復号します。

```bash
age --decrypt -i recipient-identity.txt -o package-restored.tar package.tar.age
```

公式CLIは、`-o`を指定すると既存の出力が上書きされると警告しています。そのため、新しいディレクトリを使い、移動する前にダイジェスト／内容を検証してください。<sup>[[8]](#references)</sup> 身元ファイルを暗号文と一緒に送信してはいけません。

## <span class="translation-source-anchor" id="reproducible-file-sanitization-pipeline"></span>再現可能なファイルサニタイズの手順

メタデータの除去方法はファイル形式によって異なります。真正性、フォレンジック、または証拠保全の連鎖が重要な場合は、暗号化されたオリジナルを保持し、コピーを使って作業してください。

### <span class="translation-source-anchor" id="jpeg-example"></span>JPEGの例

```bash
mkdir -p ./clean

# Inventory embedded metadata
exiftool -a -u -g1 ./original/photo.jpg

# Write a new JPEG while retaining color-profile/color-space information
exiftool -all= --icc_profile:all -tagsfromfile @ -colorspacetags \
  -o ./clean/photo.jpg ./original/photo.jpg

# Re-inspect the output
exiftool -a -u -g1 ./clean/photo.jpg
```

これはExifToolのより安全なJPEGのガイダンスに沿っています。タグをすべて無差別に削除すると、色の情報まで削除される可能性があります。<sup>[[9]](#references)</sup> その後、顔、反射、画面、目印、固有の損傷やノイズのパターンがないか、ピクセルを目視で確認してください。

### <span class="translation-source-anchor" id="officepdf-workflow"></span>Office／PDFの手順

1. 編集可能なオリジナルは暗号化し、公開作業の環境から切り離してオフラインで保管します。
2. 作成に使用したアプリケーションで、コメント、変更履歴、非表示のスライド／シート、埋め込みファイル、個人用テンプレート、文書プロパティを削除します。
3. 専用のクリーンなプロファイルから新しいPDFを書き出します。クラウドプリンターへの「印刷」はしないでください。
4. 形式に対応したツールと使い捨てのビジュアルレンダラーの両方で確認します。

```bash
exiftool -a -u -g1 ./clean/report.pdf
pdfinfo ./clean/report.pdf
```

5. レンダリングした出力を検索し、氏名、パス、メールアドレス、改訂履歴のテキストがないか確認します。ラスタライズによってアクティブな構造は除去できますが、アクセシビリティや検索性が損なわれ、表示されている内容や文体は除去されません。
6. 最終成果物のハッシュを計算し、そのコピー**のみ**を公開用コンパートメント経由で転送します。

## <span class="translation-source-anchor" id="privacy-pass-anonymous-authorization-for-service-designers"></span>Privacy Pass：サービス設計者のための匿名認可

Privacy Passはトークンの**発行**と**利用**を分離します。オリジンは、クライアントが発行者に承認されたトークンを持っていることを知ることができますが、そのクライアントが具体的にどのような発行処理を行ったかは知りません。トークンの再利用、一意なメタデータ、タイミング、または共謀によって、再びリンク可能になることがあります。<sup>[[10]](#references)</sup>

安全な導入パターン：

1. 隠れたグローバルな身元ではなく、トークンが証明する内容（たとえば、レート制限の対象となる資格）を定義する。
2. 標準化されたアーキテクチャと発行プロトコルを使用し、ブラインド署名暗号を一から実装しない。
3. 求める特性の実現に必要な場合は、発行者／証明者の管理とオリジンの管理を分離する。
4. 公開・非公開のトークンメタデータを最小限にし、十分に大きな匿名性集合を確保する。
5. 対応している場合は、使用前にトークンをまとめて発行し、発行時刻と利用時刻が容易に結び付かないようにする。
6. 各トークンは一度だけ利用し、オリジンにひも付いたチャレンジを検証し、期限切れのトークン状態を削除する。
7. Cookie、IPログ、アプリケーションアカウントによって、トークンのプライバシー特性が知らないうちに損なわれないようにする。
8. 管理された発行・利用イベントについて、タイミング、メタデータ、一意なエラーなどを使って発行者側とオリジン側のログを突合できるかテストする。

Privacy Passはアプリケーションの機能であり、ユーザーが任意のアカウントに後付けできるものではない。

## <span class="translation-source-anchor" id="communications-verification-checklist"></span>コミュニケーションの確認チェックリスト

- [ ] 連絡先／招待／鍵を独立した方法で認証した。
- [ ] 電話番号、ユーザー名、プロフィール、グループ、連絡先アップロードによる情報露出を把握している。
- [ ] 直接接続時のIP、リレー、Tor、プッシュ通知プロバイダー、近距離無線の監視者を洗い出した。
- [ ] 通知のプレビュー、ウェアラブル端末、リンク済みデスクトップ、バックアップをテストした。
- [ ] ファイルを無害化し、必要に応じて暗号化したうえで、使い捨ての環境で開いた。
- [ ] 無関係なIDを結び付けずに復旧できる。
- [ ] ログ、履歴、一時的な共有サービスについて、停止／保持のルールを定めている。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Signal — 電話番号のプライバシーとユーザー名](https://support.signal.org/hc/en-us/articles/6829998083994-Phone-Number-Privacy-and-Usernames-Deeper-Dive)
- [2] [Signal — 封印された送信者](https://signal.org/blog/sealed-sender/)
- [3] [SimpleX — プライバシーポリシーと利用条件](https://simplex.chat/privacy/)および[プロトコル設計](https://simplex.chat/docs/simplex.html)
- [4] [SimpleX — プライバシーとセキュリティのガイド](https://simplex.chat/docs/guide/privacy-security.html)
- [5] [Briar — 仕組み](https://briarproject.org/how-it-works/)および[クイックスタート](https://briarproject.org/quick-start/)
- [6] [OnionShare — セキュリティ設計](https://docs.onionshare.org/2.6/en/security.html)
- [7] [OnionShare 2.6.3 — 高度な使い方とCLI](https://docs.onionshare.org/2.6.3/en/advanced.html)
- [8] [`age` — 公式CLIと使い方](https://github.com/FiloSottile/age)
- [9] [ExifTool FAQ — メタデータを安全に削除する](https://exiftool.org/faq.html#Q32)
- [10] [RFC 9576 — Privacy Passのアーキテクチャ](https://www.rfc-editor.org/rfc/rfc9576.html), [RFC 9577 — HTTP認証](https://www.rfc-editor.org/rfc/rfc9577.html), および [RFC 9578 — 発行プロトコル](https://www.rfc-editor.org/rfc/rfc9578.html)
{{#include ../banners/hacktricks-training.md}}
