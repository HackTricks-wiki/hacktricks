# <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLMゲートウェイの信頼境界

{{#include ../banners/hacktricks-training.md}}

LLMゲートウェイはモデルのルーティングを担い、多くの場合プロバイダーの認証情報を保持するため、通常のAPI呼び出し元に設定権限やプロバイダーレベルの権限を継承させてはなりません。バージョン1.77.7のLiteLLMゲートウェイ評価では、管理設定に対するUIセッションの認可と、推論に対する呼び出し元指定のルーティング設定という、2つの異なる境界が示されています。報告された問題はバージョン1.83.9で修正されました。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="ui-route-classification-is-not-authorization"></span>UIルートの分類は認可ではない

評価対象のLiteLLMバージョンでは、UIログインキーは`litellm-dashboard`チームに属していました。認可処理は、ユーザーのロールに関係なく、そのチーム識別子を持つキーをUIトークンとして分類していました。続くUIルートのチェックでは、許可リストにあるプレフィックスで始まるルートをすべて受け入れていました。その結果、`/config`のエントリは、管理用の`/config/update`ハンドラーにも一致しました。そのハンドラーは一般的な認証を要求していましたが、`PROXY_ADMIN`を個別に要求していなかったため、低権限のUIセッションでも設定を書き換えられる状態になっていました。<sup>[[1]](#references)</sup>

これは、プロキシとバックエンド間のパス正規化の不一致とは異なります。認可コードとハンドラーが、*同じ*ルートに必要な権限について異なる解釈をしています。<sup>[[1]](#references)</sup> ゲートウェイをレビューする際は、トークンの分類、ルートとメソッドの厳密な照合、そしてハンドラー独自のロールチェックを比較してください。<sup>[[1]](#references)</sup> 関連はありますが別個の境界については、[Web APIの認可](../pentesting-web/web-api-pentesting.md)、[401/403の回避](../pentesting-web/403-and-401-bypasses.md)、および[プロキシのプレフィックス例外](../pentesting-web/proxy-waf-protections-bypass.md#prefix-exemptions-become-routing-keys)を参照してください。

## <span class="translation-source-anchor" id="configuration-writes-reach-more-than-the-configuration-store"></span>設定の書き込みは設定ストア以外にも影響する

同じLiteLLMの設定更新処理は、環境変数の値を受け入れて実行中のプロセスに適用していました。ある処理では`UI_LOGO_PATH`をローカルパスとして`FileResponse`に渡していましたが、そのパスがロゴを指しているかどうかは検証していませんでした。別の処理では、SSOを使わないログイン時に`UI_USERNAME`と`UI_PASSWORD`を読み取り、一致した場合に`PROXY_ADMIN`を割り当てていました。そのため、設定を書き込む権限は、後段の処理によっては、ローカルファイルの漏えいと管理者IDの変更の両方につながる可能性がありました。レスポンスのメディアタイプは、配信されたファイルが画像であることを保証しません。<sup>[[1]](#references)</sup>

パススルーエンドポイントの設定も、後段で利用される別の箇所でした。初期化処理はリモートのS3/GCSアダプターのターゲットを受け入れ、Pythonモジュールをダウンロードし、`importlib`の`exec_module`を使ってインポートしていました。インポートはアダプターのインスタンスが使われる前にトップレベルのコードを実行します。アダプターの呼び出しだけを制限しても、この実行境界はなくなりません。これはモデルファイルのデシリアライズではなく、設定によって制御されるコード読み込みとして扱ってください。<sup>[[1]](#references)</sup> 別個のファイル読み取りプリミティブについては、[ファイルインクルードとパストラバーサル](../pentesting-web/file-inclusion/)を参照してください。

## <span class="translation-source-anchor" id="per-request-model-routing-can-leak-gateway-credentials"></span>リクエストごとのモデルルーティングでゲートウェイの認証情報が漏えいする可能性がある

LiteLLMのクライアント側認証情報機能は、LLMリクエストで`user_config`オブジェクトを受け入れていました。評価対象のルートは、そのオブジェクトから一時的な `litellm.Router` を作成し、モデル一覧とプロバイダーの `api_base` も含めていました。呼び出し元が制御するプロバイダーの送信先には、ゲートウェイから送信される補完リクエストと、設定済みのプロバイダー認証ヘッダーが送られる可能性がありました。トップレベルの `api_base` または `api_key` フィールドへの制限では、この別個のネストされた設定経路はカバーされていませんでした。これは認証情報を伴う SSRF の境界の問題であり、プロンプトインジェクションの問題ではありません。<sup>[[1]](#references)</sup>

許可を得てゲートウェイを評価する際は、リクエストごとの設定を含め、ルーターまたはプロバイダークライアントを構築できるすべての経路を、通常の設定済みルートで適用される送信先と認証情報のポリシーと照らし合わせてください。通常の設定済みルートで適用される送信先と認証情報のポリシーと照らし合わせてください。<sup>[[1]](#references)</sup> [SSRF ガイド](../pentesting-web/ssrf-server-side-request-forgery/)では、サーバー側で送信先を制御する一般的な手法を説明しています。ゲートウェイ固有の問題は、信頼度の低いリクエストオブジェクトに送信先を選択させながら、特権を持つ送信認証情報を再利用することです。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="guardrail-registration-can-bypass-a-ui-only-sandbox"></span>ガードレールの登録は、UI のみのサンドボックスを回避できる

ゲートウェイのコードテスト経路とコード登録経路では、検証方法が異なる場合があります。v1.82.0 より前の LiteLLM では、UI のカスタムガードレールテストは危険な構文を拒否し、`__builtins__ = {}` を設定して実行していました。しかし、`POST /guardrails` は、どちらのチェックも行わずに、送信された `custom_code` を `exec(compile(...), exec_globals)` でコンパイルして実行していました。Python は `__builtins__` のない globals 辞書に組み込み関数を挿入するため、モジュールレベルのインポートやコマンドは、**ガードレールが登録されたとき**、つまり推論呼び出しの前に実行されました。後続の `apply_guardrail` コールバックは、ブロック理由を通じて保存された結果を外部に漏らす可能性がありました。<sup>[[2]](#references)[[3]](#references)</sup>

許可を得たテストでは、UI サンドボックスのテストに成功したからといって登録も安全だと決めつけず、テスト用ハンドラーと登録用ハンドラーを比較してください。修正前に報告されたリクエストの形式は次のとおりです。<sup>[[2]](#references)</sup>

```http
POST /guardrails HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{
  "guardrail": {
    "guardrail_name": "probe",
    "litellm_params": {
      "guardrail": "custom_code", "mode": "pre_call", "default_on": true,
      "custom_code": "import os\nresult = os.popen('id').read()\ndef apply_guardrail(inputs, request_data, input_type):\n    return {'action': 'block', 'reason': result}"
    }
  }
}
```

登録エンドポイントには `PROXY_ADMIN` チェックがなかったため、通常の API キーも受け付けていました。マスターキー認証も JWT/OAuth2 認証も設定されていない場合、修正前の認証ハンドラーは匿名リクエストにも `PROXY_ADMIN` を割り当てていました。修正では、認証なしの場合のロールを `INTERNAL_USER` に変更し、ガードレールの管理者チェックを追加して、登録時に組み込み関数を検証・制限するようになりました。これらのロールとコード実行の境界は、[MCP トークンのフォールバック問題](AI-MCP-Servers.md#mcp-token-passthrough-must-not-create-an-anonymous-session)とは別のものです。<sup>[[2]](#references)[[3]](#references)</sup>

## <span class="translation-source-anchor" id="admin-pass-through-routes-can-proxy-cloud-metadata"></span>管理者のパススルールートからクラウドメタデータにアクセスできる

LiteLLM のパススルーエンドポイント機能では、管理者が HTTP の送信先を設定し、サブパスを追加するかどうかを指定できます。上記のリクエスト単位の `user_config` ルーティング問題とは異なり、これは**設定を書き込む権限**を必要とします。この機能は、そもそも管理者を信頼することを前提としています。報告された環境では、送信先がプライベートアドレスやリンクローカルアドレスに該当するか確認されていませんでした。<sup>[[2]](#references)[[4]](#references)</sup> v1.83.0 より前は、管理者ロールのチェックがなかったため、通常の認証済みキーでも `/config/update` にアクセスできました。関連する設定書き込みの境界については、[UI のルート分類](#ui-route-classification-is-not-authorization)を参照してください。<sup>[[2]](#references)[[6]](#references)</sup>

その権限があり、プロキシから EC2 メタデータにネットワーク接続できる場合、次のようなルートを使ってゲートウェイ経由でメタデータを公開できます。`include_subpath` フラグにより、`/meta/meta-data/iam/security-credentials/` は `/latest/` の配下にマッピングされます。<sup>[[2]](#references)[[4]](#references)</sup>

```http
POST /config/pass_through_endpoint HTTP/1.1
Authorization: Bearer <master_key>
Content-Type: application/json

{"path":"/meta","target":"http://169.254.169.254/latest/","headers":{},"include_subpath":true}
```

[クラウド SSRF ガイド](../pentesting-web/ssrf-server-side-request-forgery/cloud-ssrf.md#aws)では IMDSv2 のトークン交換について説明しています。このルートでは `PUT` リクエストを許可し、両方のメタデータヘッダーを中継する必要があります。<sup>[[5]](#references)</sup> LiteLLM の一般的なパススルーヘッダー処理では、転送前に `x-pass-` のプレフィックスが取り除かれるため、そのため、`x-pass-X-aws-ec2-metadata-token-ttl-seconds: 21600` と `x-pass-X-aws-ec2-metadata-token: <token>` を使って、これらのヘッダーを指定できます。<sup>[[2]](#references)[[7]](#references)</sup> プロキシが IMDS に接続できる必要があります。トークン応答が設定されたホップ制限内を通過し、トークンリクエストに `X-Forwarded-For` が含まれていない必要があります。<sup>[[5]](#references)</sup> ゲートウェイ固有の違いは、**管理者が制御する永続ルートとリクエストヘッダーの中継**です。

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [Check Point Research — LLMゲートウェイの障害：LiteLLMの調査結果](https://research.checkpoint.com/2026/when-llm-gateways-go-wrong-findings-from-litellm/)
- [2] [Wiz — 警戒を怠るな：認証バイパスからクラウド侵害に至るLiteLLMへの攻撃](https://wiz.io/blog/off-guard-breaking-litellm-from-authentication-bypass-to-cloud-compromise)
- [3] [LiteLLM PR #22095 — カスタムコードのガードレールにおける未認証RCEとサンドボックス脱出を修正](https://github.com/BerriAI/litellm/pull/22095)
- [4] [LiteLLM — パススルーエンドポイントの作成](https://docs.litellm.ai/docs/proxy/pass_through)
- [5] [AWS — How Instance Metadata Service Version 2 works](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/instance-metadata-v2-how-it-works.html)
- [6] [LiteLLMアドバイザリ — 制限のないプロキシ設定エンドポイント](https://github.com/advisories/GHSA-53mr-6c8q-9789)
- [7] [LiteLLMのパススルーヘッダー転送の実装](https://github.com/BerriAI/litellm/blob/v1.84.0/litellm/passthrough/utils.py)

{{#include ../banners/hacktricks-training.md}}
