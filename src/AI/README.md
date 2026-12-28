# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>サイバーセキュリティにおけるAI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>主な機械学習アルゴリズム

AIについて学ぶには、まず主要な機械学習アルゴリズムの仕組みを理解するのが最適です。これにより、AIの仕組みや使い方、攻撃方法を理解できます：


{{#ref}}
./AI-Supervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Unsupervised-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Reinforcement-Learning-Algorithms.md
{{#endref}}


{{#ref}}
./AI-Deep-Learning.md
{{#endref}}

### <span class="translation-source-anchor" id="model-data-preparation-and-evaluation"></span>モデルデータの準備と評価

データセットの分割、従来の評価指標、LLMベースの採点に対する回答側からの攻撃については、[モデルデータの準備と評価](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection)を参照してください。

### <span class="translation-source-anchor" id="llms-architecture"></span>LLMのアーキテクチャ

次のページでは、Transformersを使って基本的なLLMを構築するための各コンポーネントの基礎を説明します：


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>モデルのツールとプラットフォーム

モデルの実行、ファインチューニング、提供、試用には、[AIモデルのツールとプラットフォームのガイド](AI-Model-Tools-and-Platforms.md)を利用してください。

## <span class="translation-source-anchor" id="ai-security"></span>AIセキュリティ

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLMゲートウェイの信頼境界

ゲートウェイのセキュリティについては、こちらを参照してください：

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AIエージェントのセキュリティ手法

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AIリスクフレームワーク

AIシステムのリスク評価に役立つ出発点となるフレームワークとして、OWASP Machine Learning Security Top 10とGoogleのSecure AI Framework（SAIF）があります。これらは相互補完的なものであり、AIリスクフレームワークを網羅した一覧ではありません。<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>メカニスティック解釈可能性に基づく敵対的攻撃

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>埋め込みブラウザーの信頼境界

デスクトップアシスタントのブラウザーブリッジ、タブのアドレス偽装、ワーカーコンテキストからのローカルファイル読み取りについては、[AIアシスタントに組み込まれたブラウザーの信頼境界](AI-Embedded-Browser-Trust-Boundaries.md)を参照してください。

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AIプロンプトのセキュリティ

LLMの登場により、ここ数年でAIの利用は急速に拡大しました。しかし、LLMは完璧ではなく、敵対的なプロンプトによってだまされることがあります。AIを安全に使う方法や攻撃方法を理解するうえで、これは非常に重要なトピックです：


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AIモデルのRCE

開発者や企業がインターネットからダウンロードしたモデルを実行するのはよくあることですが、モデルを読み込むだけでシステム上の任意のコードが実行される可能性があります。AIを安全に使う方法や攻撃方法を理解するうえで、これは非常に重要なトピックです：


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Kerasの`.keras`/HDF5モデル読み込みのリスク、Lambdaレイヤー、修正後のガジェット解析については、[Kerasモデルのデシリアライゼーションとガジェット探索](keras-model-deserialization-rce-and-gadget-hunting.md)を参照してください。

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AIを利用したKYCの回避

生成動画は、仮想カメラの注入やカメラAPIの操作と組み合わせることで、脆弱なKYC、年齢確認、生体認証のライブネス判定プロセスを回避できます:


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-model-context-protocol"></span>AIモデルコンテキストプロトコル

MCP（Model Context Protocol）は、AIアプリケーションをツールやデータソースに接続するためのオープンプロトコルです。MCPサーバーはデータや操作を公開できるため、評価では認可、同意、ツール入力の検証、信頼境界の確認を含める必要があります。<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

MCPクライアントを使用して傍受したWebトラフィックを確認する方法については、[Burp MCP: LLMを活用したトラフィックレビュー](../pentesting-web/burp-mcp.md)を参照してください。MCPサーバー自体のテストについては、引き続きMCPセキュリティの章で扱います。

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AIエージェント間（A2A）プロトコル

A2Aでは、エージェントカードを通じてエージェント同士が互いを検出し、HTTP経由でタスクを送信できます。エージェントカード、タスクの認可、プッシュ通知Webhook、拡張カードをテストします:

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>公開状態のセルフホストAIサービス

認証なしで稼働する、外部に公開されたモデルランナー、エージェントビルダー、MLデモUI、コンピューティングクラスター、ベクトルデータベースのフィンガープリント取得とテスト:

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="self-hosted-llm-inference-hardening"></span>セルフホスト型LLM推論のセキュリティ強化

オンプレミス環境のデプロイ制御については、[セルフホスト型LLM推論のセキュリティ強化](AI-Self-Hosted-LLM-Inference-Hardening.md)を参照してください。プロンプト漏えい、rootlessコンテナ、GPUデバイスへのアクセス、LSMによる隔離を扱います。

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AI支援ファジングと脆弱性の自動発見


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AIを活用したソースレビューと脆弱性の検証

ソース／シンクのレビュー、モバイルのエントリーポイントのタスクフロー、カーネルパターンの監査、エビデンスに基づく検証について:

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AI支援リバースエンジニアリング

[部分的なリフティング、不変条件に基づくMBA検出、環境依存のデコード、自動抽出ツールの検証](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>Web向けブラックボックスAIペンテストボット

LLMを活用したエージェントは、可観測性、オーケストレーション、認証済みセッションの処理、敵対的検証による支援があれば、長時間にわたるブラックボックスWebペネトレーションテストのワークフローを自動化できます:


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OWASP 機械学習セキュリティトップ10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — セキュア AI フレームワーク（SAIF）](https://saif.google/)
- [3] [Model Context Protocol — はじめに](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
