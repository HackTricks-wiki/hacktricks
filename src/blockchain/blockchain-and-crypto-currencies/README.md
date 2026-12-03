# <span class="translation-source-anchor" id="blockchain-and-crypto-currencies"></span>ブロックチェーンと暗号通貨

{{#include ../../banners/hacktricks-training.md}}

この章では、ブロックチェーンの概念とオンチェーンのセキュリティについて説明します。外部に公開されたBitcoinピアの場合は、まず[Bitcoin P2Pサービスの列挙](../../network-services-pentesting/8333-18333-38333-18444-pentesting-bitcoin.md)を行います。ブラウザーのフロントエンド、ウォレット接続、またはオフチェーンのバックエンドの場合は、[DAppのペンテスト](../../pentesting-web/dapps-DecentralizedApplications.md)を行います。暗号通貨のプライバシー保護の運用とその限界については、[暗号通貨のプライバシーに関する章](../../privacy/cryptocurrency-privacy.md)を参照してください。

## <span class="translation-source-anchor" id="basic-concepts"></span>基本概念

- **スマートコントラクト**とは、特定の条件が満たされたときにブロックチェーン上で実行されるプログラムであり、仲介者を介さずに契約の履行を自動化します。
- **分散型アプリケーション（dApps）** はスマートコントラクトを基盤とし、使いやすいフロントエンドと透明性・監査可能性を備えたバックエンドを特徴とします。
- **トークンとコイン**は異なるもので、コインはデジタルマネーとして機能する一方、トークンは特定の状況における価値や所有権を表します。
  - **ユーティリティトークン**はサービスへのアクセスを提供し、**セキュリティトークン**は資産の所有権を示します。
- **DeFi**は分散型金融を意味し、中央機関を介さずに金融サービスを提供します。
- **DEX**は分散型取引所プラットフォームを、**DAO**は分散型自律組織をそれぞれ指します。

暗号資産市場で使われる現物注文、先物、レバレッジ、オプションの用語については、[投資用語](investment-terms.md)を参照してください。無期限プロトコルにおける資金調達率の悪用については、[無期限契約の資金調達率の悪用](perpetual-funding-rate-exploitation.md)を参照してください。

## <span class="translation-source-anchor" id="consensus-mechanisms"></span>コンセンサスメカニズム

コンセンサスメカニズムは、ブロックチェーン上のトランザクション検証を安全かつ合意に基づいて行うためのものです。

- **プルーフ・オブ・ワーク（PoW）** は、トランザクションの検証に計算能力を利用します。
- **プルーフ・オブ・ステーク（PoS）** では、バリデーターが一定量のトークンを保有する必要があり、PoWと比べてエネルギー消費を抑えられます。<sup>[[1]](#references)</sup>

## <span class="translation-source-anchor" id="bitcoin-essentials"></span>ビットコインの基礎

### <span class="translation-source-anchor" id="transactions"></span>トランザクション

ビットコインのトランザクションでは、アドレス間で資金を移転します。トランザクションはデジタル署名によって検証されるため、秘密鍵の所有者だけが送金を開始できます。<sup>[[2]](#references)</sup>

#### <span class="translation-source-anchor" id="key-components"></span>主な構成要素：

- **マルチシグトランザクション**では、トランザクションの承認に複数の署名が必要です。<sup>[[3]](#references)</sup>
- トランザクションは、**入力**（資金の送信元）、**出力**（送金先）、**手数料**（マイナーへの支払い）、および**スクリプト**（トランザクションのルール）で構成されます。

### <span class="translation-source-anchor" id="lightning-network"></span>ライトニングネットワーク

チャネル内で複数の取引を可能にし、最終状態のみをブロックチェーンにブロードキャストすることで、ビットコインのスケーラビリティ向上を目指します。

## <span class="translation-source-anchor" id="bitcoin-privacy-concerns"></span>ビットコインのプライバシーに関する懸念

**共通入力所有権**や**UTXOの釣り銭アドレス検出**などのプライバシー攻撃は、取引のパターンを悪用します。**ミキサー**や**CoinJoin**などの方法は、ユーザー間の取引のつながりを見えにくくすることで匿名性を高めます。

## <span class="translation-source-anchor" id="acquiring-bitcoins-anonymously"></span>ビットコインを匿名で入手する方法

現金取引、マイニング、ミキサーの利用などの方法があります。**CoinJoin**は複数の取引を混ぜて追跡を困難にし、**PayJoin**はCoinJoinを通常の取引に見せかけてプライバシーをさらに高めます。

# <span class="translation-source-anchor" id="summary-of-bitcoin-privacy-attacks"></span>ビットコインのプライバシー攻撃の概要

ビットコインの世界では、取引のプライバシーとユーザーの匿名性がしばしば懸念の対象となります。ここでは、攻撃者がビットコインのプライバシーを侵害する一般的な手法を、簡潔に説明します。<sup>[[6]](#references)</sup>

## <span class="translation-source-anchor" id="common-input-ownership-assumption"></span>**共通入力所有権の仮定**

複雑さを伴うため、異なるユーザーの入力が1つの取引にまとめられることは一般にまれです。そのため、**同じ取引に含まれる2つの入力アドレスは、同じ所有者のものと推測されることがよくあります**。

## <span class="translation-source-anchor" id="utxo-change-address-detection"></span>**UTXOの釣り銭アドレス検出**

UTXO（**未使用トランザクション出力**）は、取引で全額を使用する必要があります。その一部だけを別のアドレスに送る場合、残りは新しい釣り銭アドレスに送られます。第三者は、この新しいアドレスが送信者のものだと推測できるため、プライバシーが損なわれるおそれがあります。

### <span class="translation-source-anchor" id="example"></span>例

これを軽減するには、ミキシングサービスや複数のアドレスの利用によって、所有者を分かりにくくできます。

## <span class="translation-source-anchor" id="social-networks--forums-exposure"></span>**SNSやフォーラムでの露出**

ユーザーがオンラインでビットコインアドレスを共有することがあり、その結果、**アドレスと所有者を簡単に結び付けられてしまいます**。

## <span class="translation-source-anchor" id="transaction-graph-analysis"></span>**取引グラフ分析**

取引をグラフとして可視化すると、資金の流れに基づいてユーザー間のつながりが推測される場合があります。

## <span class="translation-source-anchor" id="unnecessary-input-heuristic-optimal-change-heuristic"></span>**不要な入力のヒューリスティック（最適な釣り銭のヒューリスティック）**

このヒューリスティックでは、複数の入力と出力を含む取引を分析し、どの出力が送信者に返される釣り銭なのかを推測します。

### <span class="translation-source-anchor" id="example-1"></span>例

```bash
2 btc --> 4 btc
3 btc     1 btc
```

入力を追加した結果、釣り銭の出力がどの単一の入力よりも大きくなると、このヒューリスティックによる判別を混乱させることができます。

## <span class="translation-source-anchor" id="forced-address-reuse"></span>**強制的なアドレス再利用**

攻撃者は、以前使用されたアドレスに少額を送ることがあります。受取人が将来の取引でこれらの資金をほかの入力とまとめることを期待し、アドレス同士を結び付けようとするのです。

### <span class="translation-source-anchor" id="correct-wallet-behavior"></span>ウォレットの適切な動作

ウォレットは、このプライバシー漏えいを防ぐため、すでに使用済みの空アドレスで受け取ったコインを使わないようにするべきです。

## <span class="translation-source-anchor" id="other-blockchain-analysis-techniques"></span>**その他のブロックチェーン分析手法**

- **正確な支払い額：** お釣りのない取引は、同じユーザーが所有する2つのアドレス間で行われた可能性が高いです。
- **端数のない金額：** 取引の金額に端数がない場合、支払いであることが示唆され、端数のある出力がお釣りである可能性が高いです。
- **ウォレットの指紋分析：** ウォレットごとに固有の取引作成パターンがあるため、分析者は使用されたソフトウェアを特定し、お釣り用アドレスを推測できる可能性があります。
- **金額とタイミングの相関：** 取引の時刻や金額を開示すると、取引を追跡される可能性があります。

## <span class="translation-source-anchor" id="traffic-analysis"></span>**トラフィック分析**

ネットワークトラフィックを監視することで、攻撃者は取引やブロックをIPアドレスに結び付け、ユーザーのプライバシーを侵害する可能性があります。多くのビットコインノードを運用する組織の場合は特にその可能性が高く、取引を監視する能力も強化されます。

## <span class="translation-source-anchor" id="more"></span>詳細

プライバシー攻撃とその防御策の包括的な一覧については、[Bitcoin Wikiのビットコインのプライバシー](https://en.bitcoin.it/wiki/Privacy)をご覧ください。

# <span class="translation-source-anchor" id="anonymous-bitcoin-transactions"></span>匿名でのビットコイン取引

## <span class="translation-source-anchor" id="ways-to-get-bitcoins-anonymously"></span>匿名でビットコインを入手する方法

- **現金取引**：現金でビットコインを入手する方法です。
- **現金に代わる方法**：ギフトカードを購入し、オンラインでビットコインと交換します。
- **マイニング**：ビットコインを得る最もプライバシーが保たれる方法はマイニングです。特に単独で行う場合が該当します。マイニングプールはマイナーのIPアドレスを知る可能性があるためです。[マイニングプールに関する情報](https://en.bitcoin.it/wiki/Pooled_mining)
- **盗難**：理論上、ビットコインを盗むことも匿名で入手する方法の一つですが、違法であり、推奨されません。

## <span class="translation-source-anchor" id="mixing-services"></span>ミキシングサービス

ミキシングサービスを利用すると、ユーザーは**ビットコインを送信**し、代わりに**別のビットコインを受け取る**ことができるため、元の所有者を追跡するのが難しくなります。ただし、ログを保存せず、実際にビットコインを返してくれるサービスだと信頼する必要があります。代替となるミキシング方法には、ビットコインカジノがあります。

## CoinJoin

**CoinJoin**は、複数のユーザーの取引を1つに統合し、入力と出力を照合しようとする人にとって、そのプロセスを複雑にします。効果的ではあるものの、入力と出力のサイズに固有の特徴がある取引は、依然として追跡される可能性があります。

CoinJoinが使用された可能性のある取引の例として、`402d3e1df685d1fdf82f36b220079c1bf44db227df2d676625ebcbee3f6cb22a`と`85378815f6ee170aa8c26694ee2df42b99cff7fa9357f073c1192fff1f540238`があります。

詳しくは[CoinJoin](https://coinjoin.io/en)をご覧ください。入金と後日の出金を分離するイーサリアムのスマートコントラクト型ミキサーについては、[Tornado Cash](https://tornado.cash)をご覧ください。

## PayJoin

CoinJoinの一種である**PayJoin**（またはP2EP）は、2者（顧客と販売者など）の間の取引を、CoinJoinに特徴的な同額の出力を使わず、通常の取引に見せかけます。そのため、検出は極めて困難になり、トランザクション監視事業者が使用する共通入力所有権ヒューリスティックが無効になる可能性があります。

```plaintext
2 btc --> 3 btc
5 btc     4 btc
```

上記のようなトランザクションはPayJoinである可能性があり、標準的なビットコイン取引と区別できないままプライバシーを向上させます。

**PayJoinの利用は、従来の監視手法を大きく混乱させる可能性があり**、取引プライバシーの実現に向けた有望な進展です。

# <span class="translation-source-anchor" id="best-practices-for-privacy-in-cryptocurrencies"></span>暗号通貨のプライバシーを守るためのベストプラクティス

## <span class="translation-source-anchor" id="wallet-synchronization-techniques"></span>**ウォレットの同期方法**

プライバシーとセキュリティを維持するには、ウォレットをブロックチェーンと同期することが重要です。特に、次の2つの方法があります。

- **フルノード**：ブロックチェーン全体をダウンロードすることで、フルノードは最大限のプライバシーを確保します。これまでに行われたすべてのトランザクションがローカルに保存されるため、ユーザーが関心を持つトランザクションやアドレスを第三者が特定することはできません。
- **クライアント側ブロックフィルタリング**：この方法では、ブロックチェーン内の各ブロックについてフィルターを作成し、ネットワークの監視者に特定の関心対象を明かすことなく、ウォレットが関連するトランザクションを特定できるようにします。軽量ウォレットはこれらのフィルターをダウンロードし、ユーザーのアドレスとの一致が見つかった場合にのみ、ブロック全体を取得します。

## <span class="translation-source-anchor" id="utilizing-tor-for-anonymity"></span>**匿名性を確保するためのTorの利用**

ビットコインはピアツーピアネットワーク上で動作するため、IPアドレスを隠すTorの利用が推奨されます。これにより、ネットワークとのやり取りにおけるプライバシーが向上します。

## <span class="translation-source-anchor" id="preventing-address-reuse"></span>**アドレスの再利用を防ぐ**

プライバシーを守るには、トランザクションごとに新しいアドレスを使うことが重要です。アドレスを再利用すると、複数のトランザクションが同一の主体に結び付けられ、プライバシーが損なわれる可能性があります。最新のウォレットは、設計上、アドレスの再利用を避けるようになっています。

## <span class="translation-source-anchor" id="strategies-for-transaction-privacy"></span>**取引プライバシーを守るための戦略**

- **複数のトランザクション**：支払いを複数のトランザクションに分割すると、取引額を分かりにくくし、プライバシーを侵害する攻撃を防ぐことができます。
- **お釣りの回避**：お釣りの出力が不要なトランザクションを選ぶと、お釣りを検出する手法を妨げ、プライバシーを高められます。
- **複数のお釣り出力**：お釣りを避けられない場合でも、お釣りの出力を複数生成することで、プライバシーを向上させられます。

# <span class="translation-source-anchor" id="monero-a-beacon-of-anonymity"></span>**モネロ：匿名性の灯台**

モネロは、取引のプライバシーを最優先するよう設計されています。

# <span class="translation-source-anchor" id="ethereum-gas-and-transactions"></span>**イーサリアム：ガスとトランザクション**

## <span class="translation-source-anchor" id="understanding-gas"></span>**ガスを理解する**

ガスは、イーサリアム上で操作を実行するために必要な計算量を表し、**gwei**で価格が設定されます。たとえば、2,310,000 gwei（または0.00231 ETH）の手数料がかかるトランザクションでは、ガス上限と基本手数料に加え、バリデーターに取り込んでもらうための優先手数料が設定されます。ユーザーは最大手数料を設定して、払い過ぎを防ぐことができます。余った分は返金されます。<sup>[[5]](#references)</sup>

## <span class="translation-source-anchor" id="executing-transactions"></span>**トランザクションの実行**

Ethereumのトランザクションには送信者と受信者が関与し、どちらもユーザーまたはスマートコントラクトのアドレスです。トランザクションには手数料が必要で、ブロックに含められなければなりません。トランザクションに含まれる重要な情報は、受信者、送信者の署名、値、任意のデータ、ガス上限、手数料です。特筆すべき点として、送信者のアドレスは署名から導出されるため、トランザクションデータに含める必要はありません。<sup>[[4]](#references)</sup>

こうした慣行や仕組みは、プライバシーとセキュリティを重視しながら暗号資産を利用したい人にとって、基礎となるものです。

## <span class="translation-source-anchor" id="value-centric-web3-red-teaming"></span>価値を重視したWeb3レッドチーム演習

- 価値を持つコンポーネント（署名者、オラクル、ブリッジ、自動化）の一覧を作成し、資金を移動できる主体とその方法を把握します。
- 各コンポーネントを関連するMITRE AADAPTの戦術に対応付け、権限昇格につながる経路を明らかにします。
- フラッシュローン、オラクル、認証情報、クロスチェーンを組み合わせた攻撃チェーンをリハーサルし、影響を検証するとともに、悪用可能となる前提条件を記録します。

{{#ref}}
value-centric-web3-red-teaming.md
{{#endref}}

## <span class="translation-source-anchor" id="web3-signing-workflow-compromise"></span>Web3署名ワークフローの侵害

- ウォレットUIのサプライチェーン改ざんにより、署名直前にEIP-712のペイロードが書き換えられ、delegatecallベースのプロキシ乗っ取り（例：SafeのmasterCopyをスロット0で上書きする攻撃）に使える有効な署名が窃取される可能性があります。

{{#ref}}
web3-signing-workflow-compromise-safe-delegatecall-proxy-takeover.md
{{#endref}}

## <span class="translation-source-anchor" id="account-abstraction-erc-4337"></span>アカウント抽象化（ERC-4337）

- スマートアカウントでよくある障害モードには、`EntryPoint`のアクセス制御の回避、署名されていないガス関連フィールド、状態を変更する検証、ERC-1271のリプレイ、検証後のrevertによる手数料の枯渇などがあります。

{{#ref}}
erc-4337-smart-account-security-pitfalls.md
{{#endref}}

## <span class="translation-source-anchor" id="smart-contract-security"></span>スマートコントラクトのセキュリティ

- テストスイートの盲点を見つけるためのミューテーションテスト：

{{#ref}}
../smart-contract-security/mutation-testing-with-slither.md
{{#endref}}

## <span class="translation-source-anchor" id="zk-proof--zkvm-guest-integrity"></span>ZK証明／zkVMゲストの完全性

証明者が**zkVM**またはアプリケーション固有の証明回路を使って主張を証明する場合、検証者が確認できるのは、**ゲストプログラムが記述どおりに実行された**ということだけです。ゲストに**安全でないデシリアライズ**、**未定義動作**、または**意味上の制約の欠落**がある場合、悪意ある証明者は、**公開メトリクスや主張された不変条件が偽**であるにもかかわらず検証に通る証明を生成できる可能性があります。<sup>[[7]](#references)</sup>

### <span class="translation-source-anchor" id="unsafe-deserialization-inside-proof-guests"></span>証明ゲスト内での安全でないデシリアライズ

- プライベートなウィットネスや回路のバイト列は、証明によって隠されている場合でも、**信頼できない攻撃者入力**として扱ってください。
- バイト列が別途検証済みでない限り、`rkyv::access_unchecked`のような検証なしのヘルパーを使ったデシリアライズは避けてください。
- 信頼できないシリアライズデータから読み込まれる列挙型の判別値、相対ポインター、長さ、インデックスは、制御フローやメモリアクセスに影響する前に検証する必要があります。

実践的な監査パターン：

```rust
let private_circuit_bytes = sp1_zkvm::io::read_vec();
let ops = unsafe {
    rkyv::access_unchecked::<rkyv::Archived<Vec<Op>>>(&private_circuit_bytes)
};
```

`op.kind`のようなフィールドが列挙型で、攻撃者が**範囲外の判別値**を注入できる場合、その値に対する下流の`match`はすべて疑わしいと考えられます。

### <span class="translation-source-anchor" id="jump-table--ub-counter-bypass"></span>ジャンプテーブル／未定義動作カウンターのバイパス

Rustが大きな`match`を**ジャンプテーブル**に変換すると、不正な列挙型の判別値によって**未定義の制御フロー**が発生する可能性があります。危険なパターンは次のとおりです。<sup>[[7]](#references)[[9]](#references)</sup>

1. 一方の`match`が**セキュリティ上重要なカウンター／制約**を更新する。
2. もう一方の`match`が**実際の命令セマンティクス**を実行する。
3. 範囲外の判別値が最初のジャンプテーブルの末尾を越えてインデックスされ、2つ目のテーブルに対応するコードへ飛ぶ。

結果として、操作自体は実行されるものの、計上処理がスキップされます。zkVMでは、ゲート数や高コスト操作の数が実際より少ないなど、不可能なメトリクスを報告する偽造証明が作られるおそれがあります。また、上限付きリソースが虚偽に報告される可能性もあります。

レビュー用チェックリスト：

- witness／プライベート入力からデシリアライズされる、攻撃者が制御可能な列挙型を探す。
- 同じopcode/kindフィールドに対して、繰り返し使われている`match`文を調べる。
- `unsafe`、検証なしのデシリアライズ、大規模なopcodeディスパッチの組み合わせは、高リスクと見なす。
- 必要に応じて生成されたバイナリをリバースエンジニアリングする。ジャンプテーブルの配置が、ソースコードよりも重要になる場合がある。

### <span class="translation-source-anchor" id="missing-semantic-constraints-in-reversiblespecialized-interpreters"></span>可逆／特化インタープリターにおける意味制約の欠落

メモリ安全性を検証するだけでは不十分です。証明で強制するべき**意味上の規則**も検証してください。

可逆／量子風の命令セットでは、異なる値でなければならないオペランドが、実際に異なる値になるよう制約されていることを確認してください。Toffoli/CCX風の演算が次のように実装されているとします。<sup>[[7]](#references)[[8]](#references)</sup>

```rust
let v = cond & self.qubit(op.q_control1) & self.qubit(op.q_control2);
*self.qubit_mut(op.q_target) ^= v;
```

ゲスト側で次の入力が拒否されない場合、安全ではありません。

```text
op.q_control1 == op.q_control2 == op.q_target
```

その場合、遷移は次のように縮退します。

```text
q = q ^ (q & q) = 0
```

これにより**決定的なリセットプリミティブ**が生まれ、可逆性の前提が崩れ、意図されていない計算をより低コストで実行できるようになります。リソース使用量を証明するシステムでは、検証者が強制されていると考えるコストモデルを回避しながら、機能上の検証を満たせる可能性があります。

### <span class="translation-source-anchor" id="underconstrained-prover-advice-and-modular-arithmetic"></span>制約が不十分なprover adviceと剰余演算

**advice/witnessスタックから読み込まれる値は、事前計算された商、剰余、逆数、ヒントなどと説明されていても、proverが制御する値です**。証明によって示されるのは、witnessが実装された制約を満たすことだけです。型、範囲、正規形の検査が制約から抜けていれば、意図された計算が行われたことまでは証明されません。<sup>[[13]](#references)</sup>

剰余計算やユークリッド除算のヘルパーでは、最後の減算や乗算だけでなく、整数関係全体を監査してください。`q`と`r`の各limbが宣言された幅に制約されていること、再構成式`x = q * m + r`が意図された整数表現で成り立つこと、そして正規形の上限`0 <= r < m`が強制されていることを確認してください。値をより狭い`u32`/`u64`命令に渡す**前に**検証してください。狭い型の演算を行っても、元のフィールド要素または複数limbの値が想定された型だったことが遡って証明されるわけではありません。<sup>[[12]](#references)[[13]](#references)</sup>

```text
prover advice (q, r)
    -> limb/type assertions
    -> x = q * m + r
    -> 0 <= r < m
    -> consume q/r in narrow arithmetic
```

Midenの`mod_12289`の不具合は、この悪用パターンを示しています。商は2 limbの64ビット値として検証されていましたが、adviceから与えられた剰余は、同等の検証を受けないまま`u32overflowing_sub`に渡されていました。悪意ある証明者は、不正な商や剰余の値を協調させ、実装された減算制約を満たしたまま、手続きに数学的に正しくない剰余を返させることができます。この結果は Falcon の検証に使われるため、健全性の破綻は単に誤った算術結果を生むだけでなく、偽造された認証署名にまで発展しかねません。<sup>[[13]](#references)</sup>

### <span class="translation-source-anchor" id="auditing-implicit-stack-cryptographic-vms"></span>暗黙スタック型暗号 VM の監査

スタック型言語ではオペランドが隠されるため、まず命令を IR に変換し、消費・生成される各スタック値を由来情報付きの式として表します。その後、保守的な解析パイプラインで次の処理を行えます。<sup>[[10]](#references)[[11]](#references)[[12]](#references)[[13]](#references)</sup>

1. 呼び出しグラフを構築し、手続きのスタック入出力効果を推論する。
2. 対応する命令を記号実行し、制御フローを SSA／構造化式へ変換する。
3. `Unknown`、`ProvenU32`、`Bool`、値の由来情報、ローカル変数の初期化状態などの抽象的な事実を、不動点に達するまで伝播させる。
4. アドバイス由来の値が、サニタイザーを経由せずに**すべて**の入力経路で型付き算術演算または非ゼロシンクに到達する場合にフラグを立てる。
5. 宣言されたシグネチャと推論されたシグネチャを比較し、各終了箇所で呼び出し元所有のスタック値がすべて保たれていることを検証する。

シグネチャが不明な場合や未対応の構文がある場合は、問題なしとせず**解析上の空白**として扱う。動的呼び出し、スタック効果が中立でないループ、スタック効果が異なる分岐は、健全なスタックスロット追跡を不可能にすることがあります。より安全な逆コンパイラは、もっともらしく見えても誤った擬似コードを出力するのではなく、こうしたケースを拒否するか、印を付けます。<sup>[[10]](#references)[[13]](#references)</sup>

制御フローの合流点では、すべての先行ブロックで成り立つ場合に限り、性質を保持します（例：`ProvenU32 join Unknown = Unknown`）。また、不動点への収束と反復上限への到達を区別します。収束した健全な過大近似であって初めて、診断がないことを、表現対象となるすべての実行がその性質を満たす証拠として扱えます。<sup>[[11]](#references)</sup>

### <span class="translation-source-anchor" id="use-proof-obligations-to-expose-hidden-preconditions"></span>証明義務を使って隠れた前提条件を明らかにする

命令セットが小規模なら、手続きを実行可能な形式的 VM モデルに変換し、結果とスタック全体の変換の両方を証明します。定理では、停止性、型付き入力、期待される出力プレフィックス、変更されていない呼び出し元スタックの保持を扱う必要があります。証明だけでなく定理の記述も慎重に監査してください。証明カーネルは、意図せず弱められた主張の証明も検証してしまいます。<sup>[[12]](#references)[[13]](#references)</sup>

予想外の仮定は有用な発見につながります。Miden のレビューでは、64 ビット右ローテーションの証明に `shift mod 32 != 0` が必要であることが分かり、シフト量が 32 の倍数である大きな入力で失敗する境界ケースが明らかになりました。別の証明では、256 ビットの `wrapping_mul` が呼び出し元所有のスタック値を破棄することが判明しました。発見した境界ケースをテストに追加し、余分な仮定を黙って受け入れるのではなく、実装を修正するか、公開する事前条件を意図的に強化してください。<sup>[[12]](#references)[[13]](#references)</sup>

### <span class="translation-source-anchor" id="what-to-test-in-zk-systems"></span>ZK システムでテストすべきこと

- 不正な証人／プライベート入力エンコーディングを使って、すべてのゲストパーサーをファズテストする。
- オペコードのディスパッチ前に、列挙型の値域が検証されることをアサートする。
- オペランドのエイリアスやその他の無効な命令形式に対する意味的チェックを追加する。
- すべての助言／証人ソースから型付き算術シンクまでの経路を追跡し、すべての経路で検証を必須にする。<sup>[[11]](#references)[[13]](#references)</sup>
- 正規形でないリム、範囲外の剰余、境界値のシフト回数を使って算術ヘルパーをテストする。<sup>[[12]](#references)[[13]](#references)</sup>
- すべてのリターン時に、スタックの高さと、プロシージャで宣言された引数より下にある値が保持されていることをアサートする。<sup>[[10]](#references)[[12]](#references)[[13]](#references)</sup>
- 報告値／公開カウンターを、独立した参照実装と照合する。
- ゲストプログラムにバグがあれば、有効な証明でも**誤った命題**を証明してしまうことを忘れない。

## <span class="translation-source-anchor" id="state-dependent-authorization"></span>状態依存の認可

{{#ref}}
state-divergence-default-value-authorization-bypasses.md
{{#endref}}

## <span class="translation-source-anchor" id="defiamm-exploitation"></span>DeFi／AMMの悪用

DEXやAMM（Uniswap v4のフック、丸め／精度の悪用、フラッシュローンで閾値を超えさせるスワップ）の実践的な悪用を調査している場合は、以下を確認してください。

{{#ref}}
defi-amm-hook-precision.md
{{#endref}}

仮想残高をキャッシュし、`supply == 0`のときに汚染される可能性がある複数資産の加重プールについては、以下を調べてください。

{{#ref}}
defi-amm-virtual-balance-cache-exploitation.md
{{#endref}}

## <span class="translation-source-anchor" id="references"></span>参考資料

- [1] [プルーフ・オブ・ステーク - Wikipedia](https://en.wikipedia.org/wiki/Proof_of_stake)
- [2] [公開鍵と秘密鍵の解説 - Mycryptopedia](https://www.mycryptopedia.com/public-key-private-key-explained/)
- [3] [マルチシグトランザクションとは？ - Bitcoin Stack Exchange](https://bitcoin.stackexchange.com/questions/3718/what-are-multi-signature-transactions)
- [4] [トランザクション | ethereum.org](https://ethereum.org/en/developers/docs/transactions/)
- [5] [ガスと手数料 | ethereum.org](https://ethereum.org/en/developers/docs/gas/)
- [6] [プライバシー - Bitcoin Wiki](https://en.bitcoin.it/wiki/Privacy#Forced_address_reuse)
- [7] [Trail of Bits - Googleのゼロ知識証明による量子暗号解析を打ち破った](https://blog.trailofbits.com/2026/04/17/we-beat-googles-zero-knowledge-proof-of-quantum-cryptanalysis/)
- [8] [量子脆弱性から楕円曲線暗号通貨を保護する：リソースの見積もりと緩和策（修正版）](https://arxiv.org/abs/2603.28846v2)
- [9] [Trail of Bitsの概念実証リポジトリ](https://github.com/trailofbits/quantum-zk-proof-poc)
- [10] [MASM逆コンパイラのアーキテクチャ](https://github.com/trailofbits/masm-decompiler/blob/main/ARCHITECTURE.md)
- [11] [MASM静的解析エンジン](https://github.com/trailofbits/masm-lsp/tree/main/crates/masm-analysis)
- [12] [MASMからLeanへのモデルと正しさの証明](https://github.com/trailofbits/masm-lean)
- [13] [（十分に優秀な）AI時代の監査](https://blog.trailofbits.com/2026/09/18/auditing-in-the-age-of-good-enough-ai/)

{{#include ../../banners/hacktricks-training.md}}
