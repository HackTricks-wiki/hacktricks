# <span class="translation-source-anchor" id="ai-in-cybersecurity"></span>サイバーセキュリティにおけるAI

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="main-machine-learning-algorithms"></span>主な機械学習アルゴリズム

AIについて学ぶには、まず主要な機械学習アルゴリズムの仕組みを理解するのが最適です。これにより、AIの仕組みや使い方、攻撃方法を理解する助けになります。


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

データセットの分割、従来の評価指標、LLMベースの採点に対する解答側からの攻撃については、[モデルデータの準備と評価](AI-Model-Data-Preparation-and-Evaluation.md#attacking-llm-based-evaluation-with-answer-side-injection)を参照してください。

### <span class="translation-source-anchor" id="llms-architecture"></span>LLMのアーキテクチャ

次のページでは、transformersを使って基本的なLLMを構築するための各コンポーネントの基礎を解説しています。


{{#ref}}
AI-llm-architecture/README.md
{{#endref}}

## <span class="translation-source-anchor" id="model-tools-and-platforms"></span>モデルのツールとプラットフォーム

モデルの実行、ファインチューニング、サービング、または試用には、[AIモデルのツールとプラットフォームのガイド](AI-Model-Tools-and-Platforms.md)を使用してください。

## <span class="translation-source-anchor" id="ai-security"></span>AIセキュリティ

### <span class="translation-source-anchor" id="llm-gateway-trust-boundaries"></span>LLMゲートウェイの信頼境界

ゲートウェイのセキュリティについては、以下を参照してください。

{{#ref}}
AI-LLM-Gateway-Security.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-agent-security-methodology"></span>AIエージェントのセキュリティ手法

{{#ref}}
AI-Agent-Security-Methodology.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-risk-frameworks"></span>AIリスクフレームワーク

AIシステムのリスク評価を始める際に役立つフレームワークとして、OWASP Machine Learning Security Top 10とGoogleのSecure AI Framework（SAIF）があります。これらは相互に補完するものであり、AIリスクフレームワークを網羅した一覧ではありません。<sup>[[1]](#references)[[2]](#references)</sup>


{{#ref}}
AI-Risk-Frameworks.md
{{#endref}}

### <span class="translation-source-anchor" id="mechanistic-interpretability-guided-adversarial-attacks"></span>メカニスティック解釈可能性に基づく敵対的攻撃

{{#ref}}
AI-Mechanistic-Interpretability-Adversarial-Attacks.md
{{#endref}}

### <span class="translation-source-anchor" id="embedded-browser-trust-boundaries"></span>埋め込みブラウザーの信頼境界

デスクトップアシスタントのブラウザーブリッジ、タブアドレスのなりすまし、ワーカーコンテキストからのローカルファイル読み取りについては、[AIアシスタントに埋め込まれたブラウザーの信頼境界](AI-Embedded-Browser-Trust-Boundaries.md)を参照してください。

### <span class="translation-source-anchor" id="ai-prompts-security"></span>AIプロンプトのセキュリティ

ここ数年でLLMの登場によりAIの利用が急増しましたが、完璧ではなく、敵対的なプロンプトによってだまされる可能性があります。AIを安全に使う方法と攻撃する方法を理解するうえで、これは非常に重要なテーマです。


{{#ref}}
AI-Prompts.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-models-rce"></span>AIモデルのRCE

開発者や企業がインターネットからダウンロードしたモデルを実行することは非常によくあります。しかし、モデルを読み込むだけでシステム上の任意コードが実行される場合があります。AIを安全に使う方法と攻撃する方法を理解するうえで、これは非常に重要なテーマです。


{{#ref}}
AI-Models-RCE.md
{{#endref}}

Kerasの`.keras`/HDF5モデル読み込みリスク、Lambdaレイヤー、修正後のガジェット分析については、[Kerasモデルのデシリアライゼーションとガジェットの探索](keras-model-deserialization-rce-and-gadget-hunting.md)を参照してください。

### <span class="translation-source-anchor" id="ai-assisted-kyc-bypass"></span>AIを利用したKYCの回避

生成動画は、仮想カメラのインジェクションやカメラAPIの操作と組み合わせることで、脆弱なKYC、年齢確認、生体認証によるライブネス確認のワークフローを回避できます。


{{#ref}}
KYC-Bypass-Using-AI.md
{{#endref}}

### AI Model Context Protocol

MCP（Model Context Protocol）は、AIアプリケーションをツールやデータソースに接続するためのオープンプロトコルです。MCPサーバーはデータやアクションを公開できるため、評価では認可、同意、ツール入力の検証、信頼境界の確認を含める必要があります。<sup>[[3]](#references)</sup>


{{#ref}}
AI-MCP-Servers.md
{{#endref}}

MCPクライアントを使って傍受したWebトラフィックをレビューする方法については、[Burp MCP：LLMを活用したトラフィックレビュー](../pentesting-web/burp-mcp.md)を参照してください。MCPサーバー自体のテストについては、MCPセキュリティの章を参照してください。

### <span class="translation-source-anchor" id="ai-agent-to-agent-a2a-protocol"></span>AIエージェント間（A2A）プロトコル

A2Aでは、エージェントカードを介してエージェント同士が相互に検出し、HTTP経由でタスクを送信できます。エージェントカード、タスクの認可、プッシュ通知Webhook、拡張カードをテストしてください。

{{#ref}}
AI-A2A-Protocol.md
{{#endref}}

### <span class="translation-source-anchor" id="exposed-self-hosted-ai-services"></span>外部公開されたセルフホスト型AIサービス

認証なしで稼働する、外部公開されたモデルランナー、エージェントビルダー、MLデモUI、計算クラスター、ベクトルデータベースのフィンガープリンティングとテストについて説明します。

{{#ref}}
AI-Exposed-Self-Hosted-AI-Services.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-fuzzing--automated-vulnerability-discovery"></span>AIを活用したファジングと脆弱性の自動検出


{{#ref}}
AI-Assisted-Fuzzing-and-Vulnerability-Discovery.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-source-review-and-vulnerability-validation"></span>AIを活用したソースコードレビューと脆弱性の検証

ソースとシンクのレビュー、モバイルのエントリーポイントのタスクフロー、カーネルパターンの監査、証拠に基づく検証については、以下を参照してください。

{{#ref}}
AI-Assisted-Source-Review-and-Vulnerability-Validation.md
{{#endref}}

### <span class="translation-source-anchor" id="ai-assisted-reverse-engineering"></span>AIを活用したリバースエンジニアリング

[部分的なリフティング、不変条件に基づくMBA検出、環境依存のデコード、自動抽出ツールの検証](../reversing/reversing-tools-basic-methods/README.md#bypass-flattened-control-flow-with-a-narrow-execution-slice)

### <span class="translation-source-anchor" id="web-black-box-ai-pentester-bots"></span>WebブラックボックスAIペンテストボット

LLMを利用したエージェントは、可観測性、オーケストレーション、認証済みセッションの処理、敵対的な検証によって支援される場合、長時間にわたるWebブラックボックスのペンテストワークフローを自動化できます。


{{#ref}}
Web-Black-Box-AI-Pentester-Bots.md
{{#endref}}



## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [OWASP 機械学習セキュリティトップ10](https://owasp.org/www-project-machine-learning-security-top-10/)
- [2] [Google — セキュアAIフレームワーク（SAIF）](https://saif.google/)
- [3] [Model Context Protocol — はじめに](https://modelcontextprotocol.io/docs/getting-started/intro)
{{#include ../banners/hacktricks-training.md}}
