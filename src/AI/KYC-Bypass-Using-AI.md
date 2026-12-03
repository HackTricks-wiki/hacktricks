# <span class="translation-source-anchor" id="kyc-bypass-using-ai"></span>AIを利用したKYCのバイパス

{{#include ../banners/hacktricks-training.md}}

生成モデルを使うと、**ブラウザベースのKYC、年齢確認、生体認証のライブネス確認ワークフローを回避**できます。弱点は、多くの場合、**転送**やクラウドのライブネス確認プロバイダーではなく、**カメラの信頼境界**にあります。デスクトップブラウザーは通常、`getUserMedia()`がウェブカメラとして公開するデバイスをそのまま信頼します。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="practical-attack-chain"></span>実践的な攻撃チェーン

1. 動画から動画を生成するモデルを使い、元となる人物の映像と被害者の参照画像から、**チャレンジに適合するメディアを生成**します。<sup>[[1]](#references)</sup>
2. たとえば、`v4l2loopback`で作成し、OBSまたはFFmpegから映像を入力するLinux仮想カメラを介して、**署名またはアップロードの前に偽造ストリームを注入**します。<sup>[[3]](#references)</sup>
3. ブラウザーとベンダーのSDK（WebRTC、AWSなど）に、**攻撃者が制御するフレームを実際のウェブカメラからの映像であるかのように取り込み、署名し、アップロード**させます。<sup>[[2]](#references)</sup>

これは評価において重要です。署名付きWebSocketチャンクや独自SDKのフレーミングによって**ネットワーク層での改ざん**が現実的でない場合でも、**カメラ層への注入**は依然として機能するためです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="high-value-testing-angles"></span>優先度の高いテスト項目

- **仮想ウェブカメラの受け入れ**：デスクトップブラウザーでワークフローが動作する場合、OBS、`v4l2loopback`、またはベンダー製の仮想カメラが通常の周辺機器として受け入れられるかをテストします。<sup>[[1]](#references)</sup>
- **モバイルでのカメラAPIのリダイレクト**：Fridaなどによる実行時インストルメンテーションでカメラAPIをフックし、センサーバッファーをMP4ファイルやエミュレーター上の仮想カメラからのフレームに差し替えると、ネイティブアプリのフローにも脆弱性が残る場合があります。これはクライアントの実行環境を制御する必要があるため、root化／脱獄やアプリケーションの完全性を示すシグナルと併せて評価する必要があります。<sup>[[1]](#references)</sup>
- **制約の緩和**：`deviceId`、`frameRate`、`width`、`height`、`facingMode`の厳密な指定を求めるページは、`navigator.mediaDevices.getUserMedia`をモンキーパッチして厳密な制約をより広い範囲に置き換えることで、回避できる場合があります。<sup>[[4]](#references)</sup>
- **低品質な生成と後処理の組み合わせ**：低コストで生成した動画をFFmpegで十分にアップスケールまたはフレーム補間し、キャプチャ要件を満たせるかテストします。<sup>[[1]](#references)</sup>
- **予測可能なアクティブチャレンジ**：頭の動きや光の点滅を繰り返し求めるシーケンスは、記録して生成ワークフローで再生する価値があります。
- **リプレイ検出の不備**：リプレイ対策のロジックが表面的なフレーム類似度しか確認しない場合、トリミングや位置のずらし、オーバーレイの変更、わずかな動きといった単純なシーンの変化だけで十分なことがあります。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="mobile-vs-desktop-trust-differences"></span>モバイルとデスクトップの信頼性の違い

ネイティブのモバイルアプリでは、次の方法で攻撃者のコストを高められます。<sup>[[1]](#references)</sup>

- **ハードウェアに裏付けられた来歴情報またはアテステーションシグナル**。プラットフォームとキャプチャスタックが実際に提供する場合は、セキュアエレメントに裏付けられた証拠も含みます。
- **実行環境の完全性**を示すシグナル。たとえば、**Play Integrity**や**App Attest**です。<sup>[[5]](#references)[[6]](#references)</sup>
- **動画と加速度計またはジャイロスコープのテレメトリーとの動きの相関**。

デスクトップのウェブフローには通常、同等のカメラの信頼チェーンがないため、一般に最も容易に攻撃できる経路です。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="defensive-review-notes"></span>防御面のレビュー項目

KYCまたはライブネス確認の統合をレビューする際は、次の点を確認します。<sup>[[1]](#references)</sup>

- モバイルでの撮影のみを想定して脅威モデリングされたワークフローに、**デスクトップブラウザーへのフォールバック**を許可している。
- 不審なセッションに対する人間によるエスカレーションが十分でないまま、主に**アルゴリズムによるライブネス検証**に依存している。
- 事前に録画して生成パイプラインに取り込める、**一定または予測可能なチャレンジ**を使用している。
- **`getUserMedia`のモンキーパッチ**、仮想カメラ、ブラウザーのハードウェアテレメトリーの不整合、またはデバイスアテステーションの欠如を検出する。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Synacktiv - KYC：生成動画モデルを使った年齢確認の回避](https://www.synacktiv.com/en/publications/kyc-bypass-age-verification-using-generative-video-models.html)
- [2] [Amazon Rekognition の顔のライブネス](https://docs.aws.amazon.com/rekognition/latest/dg/face-liveness.html)
- [3] [v4l2loopback](https://github.com/v4l2loopback/v4l2loopback)
- [4] [MDN - MediaDevices.getUserMedia()](https://developer.mozilla.org/en-US/docs/Web/API/MediaDevices/getUserMedia)
- [5] [Android デベロッパー — Play Integrity API](https://developer.android.com/google/play/integrity)
- [6] [Appleデベロッパ — App Attest](https://developer.apple.com/documentation/devicecheck/establishing-your-app-s-integrity)

{{#include ../banners/hacktricks-training.md}}
