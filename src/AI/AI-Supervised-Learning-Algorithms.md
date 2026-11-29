# 教師あり学習アルゴリズム

{{#include ../banners/hacktricks-training.md}}

## 基本情報

教師あり学習では、ラベル付きデータを使ってモデルを学習させ、新しい未知の入力に対する予測を行います。サイバーセキュリティでは、教師あり機械学習は、侵入検知（ネットワークトラフィックを*正常*または*攻撃*に分類）、マルウェア検知（悪意のあるソフトウェアと無害なソフトウェアを区別）、フィッシング検知（不正なWebサイトやメールを特定）、スパムフィルタリングなど、さまざまなタスクに広く利用されています。<sup>[[1]](#references)</sup> 各アルゴリズムにはそれぞれ強みがあり、異なる種類の問題（分類または回帰）に適しています。以下では、主要な教師あり学習アルゴリズムを概説し、その仕組みを説明するとともに、実際のサイバーセキュリティデータセットでの使用例を示します。また、モデルを組み合わせることで（アンサンブル学習）、予測性能が向上することが多い点についても説明します。

## アルゴリズム

-   **線形回帰:** データに線形方程式を当てはめ、数値の結果を予測する基本的な回帰アルゴリズム。

-   **ロジスティック回帰:** 名前に反して分類アルゴリズムであり、ロジスティック関数を使って二値の結果が得られる確率をモデル化する。

-   **決定木:** 特徴量に基づいてデータを分割し、予測を行う木構造のモデル。解釈しやすいため、よく利用される。

-   **ランダムフォレスト:** 決定木のアンサンブル（バギングによる）で、精度を高め、過学習を抑える。

-   **サポートベクターマシン (SVM):** 最適な分離超平面を見つけるマージン最大化分類器。非線形データにはカーネルを使用できる。

-   **ナイーブベイズ:** 特徴量が独立しているという仮定に基づく、ベイズの定理を用いた確率的分類器。スパムフィルタリングで広く使われている。

-   **k近傍法 (k-NN):** 最も近い近傍の多数派クラスに基づいてサンプルを分類する、シンプルな「インスタンスベース」の分類器。

-   **勾配ブースティングマシン:** 弱い学習器（通常は決定木）を順次追加して強力な予測器を構築するアンサンブルモデル（例: XGBoost、LightGBM）。

以下の各セクションでは、アルゴリズムの説明を詳しく行い、`pandas`や`scikit-learn`などのライブラリ（ニューラルネットワークの例では`PyTorch`）を使った**Pythonコード例**を示します。例では、一般公開されているサイバーセキュリティデータセット（侵入検知用のNSL-KDDやPhishing Websitesデータセットなど）を使い、次の一貫した手順に従います。

1.  **データセットを読み込む**（利用可能な場合はURLからダウンロード）。

2.  **データを前処理する**（例: カテゴリ特徴量のエンコード、値のスケーリング、学習用とテスト用の分割）。

3.  **モデルを学習する**（学習データを使用）。

4.  **評価する**（テストセットを使い、分類ではaccuracy、precision、recall、F1-score、ROC AUC、回帰ではmean squared errorなどの指標を使用）。

それでは、各アルゴリズムを見ていきましょう。

### 線形回帰

線形回帰は、連続する数値を予測するための**回帰**アルゴリズムです。入力特徴量（独立変数）と出力（従属変数）の間に線形関係があると仮定します。このモデルは、特徴量と目的変数の関係を最もよく表す直線（高次元では超平面）を当てはめようとします。通常は、予測値と実際の値の二乗誤差の合計を最小化してこれを行います（最小二乗法）。<sup>[[2]](#references)</sup>

線形回帰を最も簡単に表す方法は、直線を使うことです。

```plaintext
y = mx + b
```

ここで:

- `y` は予測値（出力）
- `m` は直線の傾き（係数）
- `x` は入力特徴量
- `b` は y 切片

線形回帰の目的は、データセット内の予測値と実際の値の差を最小化する、最もよく当てはまる直線を見つけることです。もちろん、これは非常に単純で、2つのカテゴリを分ける直線になりますが、次元が増えると、直線はより複雑になります:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *サイバーセキュリティでのユースケース:* 線形回帰自体は、セキュリティの中核的なタスク（多くは分類）ではあまり使われませんが、数値の結果を予測するために適用できます。たとえば、過去のデータに基づいて**ネットワークトラフィックの量を予測**したり、**一定期間内の攻撃件数を推定**したりするために、線形回帰を使うことができます。特定のシステム指標からリスクスコアや、攻撃が検知されるまでの予想時間を予測することもできます。実際には、侵入やマルウェアの検知には分類アルゴリズム（ロジスティック回帰や決定木など）がより頻繁に使われますが、線形回帰は基礎となる手法であり、回帰を用いた分析に役立ちます。

#### **線形回帰の主な特徴:**

-   **問題の種類:** 回帰（連続値の予測）。出力にしきい値を適用しない限り、直接の分類には適していません。

-   **解釈可能性:** 高い -- 係数は解釈しやすく、各特徴量の線形的な影響を示します。

-   **利点:** シンプルで高速。回帰タスクの優れたベースラインとなり、真の関係がおおよそ線形の場合に効果を発揮します。

-   **制約:** 手動で特徴量エンジニアリングを行わないと、複雑な関係や非線形な関係を捉えられません。関係が非線形の場合はアンダーフィッティングになりやすく、外れ値の影響を受けて結果が歪む可能性があります。

-   **最適な当てはめの見つけ方:** 考えられるカテゴリを分ける最適な当てはめ線を見つけるには、**最小二乗法（OLS）**と呼ばれる手法を使います。この手法では、観測値と線形モデルによる予測値の差の二乗和が最小になるようにします。

<details>
<summary>例 -- 侵入検知データセットにおける接続時間の予測（回帰）
</summary>
ここでは、NSL-KDDサイバーセキュリティデータセットを使った線形回帰を示します。他の特徴量に基づいてネットワーク接続の`duration`を予測する回帰問題として扱います。（実際には、`duration`はNSL-KDDの特徴量の1つです。ここでは回帰を説明するために使用します。）データセットを読み込み、前処理（カテゴリ特徴量のエンコード）を行い、線形回帰モデルを訓練して、テストセットで平均二乗誤差（MSE）とR²スコアを評価します。


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.linear_model import LinearRegression
from sklearn.metrics import mean_squared_error, r2_score

# ── 1. Column names taken from the NSL‑KDD documentation ──────────────
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root",
    "num_file_creations","num_shells","num_access_files","num_outbound_cmds",
    "is_host_login","is_guest_login","count","srv_count","serror_rate",
    "srv_serror_rate","rerror_rate","srv_rerror_rate","same_srv_rate",
    "diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

# ── 2. Load data *without* header row ─────────────────────────────────
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ── 3. Encode the 3 nominal features ─────────────────────────────────
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# ── 4. Prepare features / target ─────────────────────────────────────
X_train = df_train.drop(columns=['class', 'difficulty_level', 'duration'])
y_train = df_train['duration']

X_test  = df_test.drop(columns=['class', 'difficulty_level', 'duration'])
y_test  = df_test['duration']

# ── 5. Train & evaluate simple Linear Regression ─────────────────────
model = LinearRegression().fit(X_train, y_train)
y_pred = model.predict(X_test)

print(f"Test MSE: {mean_squared_error(y_test, y_pred):.2f}")
print(f"Test R² : {r2_score(y_test, y_pred):.3f}")

"""
Test MSE: 3021333.56
Test R² : -0.526
"""
```

この例では、線形回帰モデルは他のネットワーク特徴量から接続の `duration` を予測しようとします。平均二乗誤差（MSE）と R² で性能を測定します。R² が 1.0 に近ければ、モデルが `duration` の分散の大部分を説明できていることを示します。一方、R² が低いか負の場合は、適合度が低いことを示します。（ここで R² が低くても驚かないでください。与えられた特徴量から `duration` を予測するのは難しい可能性があり、パターンが複雑な場合、線形回帰では捉えられないことがあります。）
</details>

### ロジスティック回帰

ロジスティック回帰は、あるインスタンスが特定のクラス（通常は「陽性」クラス）に属する確率をモデル化する**分類**アルゴリズムです。名前に「回帰」とありますが、ロジスティック回帰は離散的な結果に使われます（連続的な結果を扱う線形回帰とは異なります）。特に**二値分類**（2つのクラス。例：悪意のあるものと無害なもの）に使われますが、多クラス問題にも拡張できます（softmax または one-vs-rest アプローチを使用）。<sup>[[3]](#references)</sup>

ロジスティック回帰では、ロジスティック関数（シグモイド関数とも呼ばれます）を使って、予測値を確率に変換します。シグモイド関数は、分類の要件に応じて S 字曲線を描きながら、0 から 1 の範囲の値を取る関数です。そのため、二値分類タスクに適しています。各入力の特徴量に割り当てられた重みを掛け、その結果をシグモイド関数に渡して確率を算出します。

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

ここで：

- `p(y=1|x)` は、入力 `x` に対して出力 `y` が 1 となる確率
- `e` は自然対数の底
- `z` は入力特徴量の線形結合で、通常は `z = w1*x1 + w2*x2 + ... + wn*xn + b` と表されます。ここでも、最も単純な形では直線ですが、より複雑な場合は複数の次元（特徴量ごとに1つ）を持つ超平面になります。

> [!TIP]
> *サイバーセキュリティでの用途:* セキュリティ上の問題の多くは、基本的にyes/noの判断であるため、ロジスティック回帰は広く利用されています。たとえば、侵入検知システムは、ネットワーク接続の特徴に基づいて、その接続が攻撃かどうかを判断するためにロジスティック回帰を使用できます。フィッシング検出では、Webサイトの特徴（URLの長さ、「@」記号の有無など）を組み合わせ、フィッシングである確率を算出できます。初期世代のスパムフィルターで使用され、現在も多くの分類タスクにおいて強力なベースラインです。

#### 二値分類以外のロジスティック回帰

ロジスティック回帰は二値分類向けに設計されていますが、**one-vs-rest**（OvR）や**softmax regression**などの手法を用いて、多クラス問題にも対応できます。OvRでは、クラスごとに個別のロジスティック回帰モデルを学習し、そのクラスを正例、その他すべてを負例として扱います。予測確率が最も高いクラスが最終的な予測として選ばれます。Softmax回帰は、出力層にsoftmax関数を適用して全クラスの確率分布を生成することで、ロジスティック回帰を複数クラスに一般化します。

#### **ロジスティック回帰の主な特徴:**

-   **問題の種類:** 分類（通常は二値分類）。正例クラスの確率を予測します。

-   **解釈可能性:** 高い -- 線形回帰と同様に、特徴量の係数から各特徴量が結果の対数オッズに与える影響を把握できます。この透明性は、アラートにつながる要因を理解するうえでセキュリティ分野で重視されます。

-   **利点:** シンプルで学習が速く、特徴量と結果の対数オッズの関係が線形の場合に効果を発揮します。確率を出力するため、リスクスコアの算出に利用できます。適切な正則化を行えば汎化性能が高く、通常の線形回帰よりも多重共線性にうまく対処できます。

-   **制約:** 特徴空間における決定境界が線形であると仮定します（実際の境界が複雑または非線形の場合はうまく機能しません）。多項式特徴量や交互作用特徴量を手動で追加しない限り、特徴量間の相互作用や非線形効果が重要な問題では性能が低下することがあります。また、特徴量の線形結合ではクラスを容易に分離できない場合、ロジスティック回帰の効果は限定的です。


<details>
<summary>例 -- ロジスティック回帰によるフィッシングWebサイトの検出:</summary>

UCIリポジトリの**Phishing Websites Dataset**を使用します。このデータセットには、Webサイトから抽出した特徴量（URLにIPアドレスが含まれているか、ドメインの登録期間、HTML内の不審な要素の有無など）と、そのサイトがフィッシングか正規サイトかを示すラベルが含まれています。<sup>[[4]](#references)</sup> ロジスティック回帰モデルを学習してWebサイトを分類し、テスト分割データで正解率、適合率、再現率、F1スコア、ROC AUCを評価します。

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load dataset
data = fetch_openml(data_id=4534, as_frame=True)  # PhishingWebsites
df   = data.frame
print(df.head()) 

# 2. Target mapping ─ legitimate (1) → 0, everything else → 1
df['Result'] = df['Result'].astype(int)
y = (df['Result'] != 1).astype(int)

# 3. Features
X = df.drop(columns=['Result'])

# 4. Train/test split with stratify
## Stratify ensures balanced classes in train/test sets
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.20, random_state=42, stratify=y)

# 5. Scale
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 6. Logistic Regression
## L‑BFGS is a modern, memory‑efficient “quasi‑Newton” algorithm that works well for medium/large datasets and supports multiclass natively.
## Upper bound on how many optimization steps the solver may take before it gives up.	Not all steps are guaranteed to be taken, but would be the maximum before a "failed to converge" error.
clf = LogisticRegression(max_iter=1000, solver='lbfgs', random_state=42)
clf.fit(X_train, y_train)

# 7. Evaluation
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1-score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.928
Precision: 0.934
Recall   : 0.901
F1-score : 0.917
ROC AUC  : 0.979
"""
```

このフィッシング検出の例では、ロジスティック回帰により、各Webサイトがフィッシングである確率が算出されます。正解率、適合率、再現率、F1スコアを評価することで、モデルの性能を把握できます。たとえば、再現率が高ければ、ほとんどのフィッシングサイトを検出できていることを意味します（見逃す攻撃を減らすうえで重要です）。一方、適合率が高ければ、誤検知が少ないことを意味します（アナリストの疲弊を防ぐうえで重要です）。ROC AUC（ROC曲線下面積）は、しきい値に依存しない性能指標です（1.0が理想的で、0.5はランダムな予測と同程度です）。ロジスティック回帰はこのようなタスクで良好な性能を示すことが多いですが、フィッシングサイトと正規サイトの決定境界が複雑な場合は、より強力な非線形モデルが必要になることがあります。

</details>

### 決定木

決定木は、分類と回帰の両方のタスクに使える汎用性の高い**教師あり学習アルゴリズム**です。データの特徴に基づき、階層的な木構造の決定モデルを学習します。木の各内部ノードは特定の特徴に対するテストを表し、各枝はそのテストの結果を表します。また、各葉ノードは予測クラス（分類の場合）または値（回帰の場合）を表します。<sup>[[5]](#references)</sup>

木の構築には、CART（Classification and Regression Tree）などのアルゴリズムが使われ、各ステップでデータを分割する最適な特徴としきい値を選ぶために、**ジニ不純度**や**情報利得（エントロピー）**などの指標を用います。各分割の目的は、分割後のサブセットにおける目的変数の均質性を高めることです（分類の場合、各ノードに単一のクラスが主に含まれるよう、できる限り純度を高めます）。

決定木は**非常に解釈しやすく**、根から葉までの経路をたどることで、予測の根拠となるロジックを理解できます（例：*「IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN 攻撃として分類」*）。これは、特定のアラートが発生した理由を説明するうえで、サイバーセキュリティに役立ちます。木は数値データとカテゴリデータの両方を自然に扱え、前処理もほとんど必要ありません（例：特徴量のスケーリングは不要です）。

ただし、単一の決定木は、特に深く成長させた場合（分割数が多い場合）、訓練データに簡単に過学習します。過学習を防ぐために、枝刈り（木の深さを制限する、または葉あたりのサンプル数に最小値を設ける）などの手法がよく使われます。

決定木には、主に3つの構成要素があります。
- **ルートノード**: 木の最上位のノードで、データセット全体を表します。
- **内部ノード**: 特徴と、その特徴に基づく決定を表すノードです。
- **葉ノード**: 最終的な結果または予測を表すノードです。

木は次のような形になります。

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *サイバーセキュリティでのユースケース:* 決定木は、攻撃を特定するための**ルール**を導き出す侵入検知システムで使用されてきました。たとえば、ID3/C4.5ベースの初期のIDSは、正常なトラフィックと悪意のあるトラフィックを区別する、人が読めるルールを生成していました。また、ファイルの属性（ファイルサイズ、セクションのエントロピー、API呼び出しなど）に基づいてファイルが悪意のあるものかどうかを判断するマルウェア解析にも使用されます。決定木は明快なため、透明性が必要な場合に役立ちます。分析者は木を調べて、検知ロジックを検証できます。

#### **決定木の主な特徴:**

-   **問題の種類:** 分類と回帰の両方。攻撃と正常なトラフィックの分類などによく使用されます。

-   **解釈可能性:** 非常に高い -- モデルの判断を可視化し、一連のif-thenルールとして理解できます。これは、モデルの動作に対する信頼と検証が重要なセキュリティ分野において、大きな利点です。

-   **利点:** 特徴量間の非線形な関係や相互作用を捉えられます（各分割を相互作用として捉えることができます）。特徴量のスケーリングやカテゴリ変数のワンホットエンコーディングは不要で、木がネイティブに処理します。推論が高速です（予測では木の中の経路をたどるだけです）。

-   **制限事項:** 制御しないと過学習しやすくなります（深い木は訓練セットを記憶する可能性があります）。また、安定性に欠けることがあり、データのわずかな変化で木の構造が変わる場合があります。単体のモデルとしては、より高度な手法の精度に及ばないことがあります（Random Forestのようなアンサンブルは、通常、分散を減らすことでより高い性能を発揮します）。

-   **最適な分割の決定:**
  - **ジニ不純度**: ノードの不純度を測定します。ジニ不純度が低いほど、より良い分割であることを示します。式は次のとおりです:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  `p_i` はクラス `i` に属するインスタンスの割合です。
  
  - **Entropy**: データセットの不確実性を測定します。エントロピーが低いほど、分割の質が高いことを示します。式は次のとおりです。

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  ここで、`p_i` はクラス `i` に属するインスタンスの割合です。
  
  - **情報利得**: 分割後のエントロピーまたはジニ不純度の減少量です。情報利得が高いほど、より良い分割です。次のように計算されます:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

さらに、以下の場合にツリーは終了します。
- ノード内のすべてのインスタンスが同じクラスに属する場合。これにより過学習が発生する可能性があります。
- ツリーの最大深度（ハードコードされた値）に達した場合。これは過学習を防ぐ方法です。
- ノード内のインスタンス数が特定のしきい値を下回った場合。これも過学習を防ぐ方法です。
- さらに分割した場合の情報利得が特定のしきい値を下回った場合。これも過学習を防ぐ方法です。

<details>
<summary>例 -- 侵入検知のためのDecision Tree:</summary>
NSL-KDDデータセットを使ってDecision Treeを学習させ、ネットワーク接続を*normal*または*attack*に分類します。NSL-KDDは、従来のKDD Cup 1999データセットを改良したもので、プロトコルの種類、サービス、接続時間、ログイン失敗回数などの特徴と、攻撃の種類または「normal」を示すラベルが含まれています。すべての攻撃の種類を「anomaly」クラスにまとめます（二値分類: normalとanomaly）。学習後、テストセットでツリーの性能を評価します。


```python
import pandas as pd
from sklearn.tree import DecisionTreeClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣  NSL‑KDD column names (41 features + class + difficulty)
col_names = [
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in","num_compromised",
    "root_shell","su_attempted","num_root","num_file_creations","num_shells",
    "num_access_files","num_outbound_cmds","is_host_login","is_guest_login","count",
    "srv_count","serror_rate","srv_serror_rate","rerror_rate","srv_rerror_rate",
    "same_srv_rate","diff_srv_rate","srv_diff_host_rate","dst_host_count",
    "dst_host_srv_count","dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate","dst_host_serror_rate",
    "dst_host_srv_serror_rate","dst_host_rerror_rate","dst_host_srv_rerror_rate",
    "class","difficulty_level"
]

# 2️⃣  Load data ➜ *headerless* CSV
train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 3️⃣  Encode the 3 nominal features
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 4️⃣  Prepare X / y   (binary: 0 = normal, 1 = attack)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
y_train = (df_train['class'].str.lower() != 'normal').astype(int)

X_test  = df_test.drop(columns=['class', 'difficulty_level'])
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# 5️⃣  Train Decision‑Tree
clf = DecisionTreeClassifier(max_depth=10, random_state=42)
clf.fit(X_train, y_train)

# 6️⃣  Evaluate
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")


"""
Accuracy : 0.772
Precision: 0.967
Recall   : 0.621
F1‑score : 0.756
ROC AUC  : 0.758
"""
```

この決定木の例では、過度な過学習を避けるため、木の深さを10に制限しました（`max_depth=10`パラメーター）。指標は、この木が正常なトラフィックと攻撃トラフィックをどの程度区別できるかを示しています。再現率が高ければ、ほとんどの攻撃を検知できることを意味します（IDSでは重要です）。一方、適合率が高ければ、誤警報は少なくなります。決定木は構造化データで十分な精度を達成することがよくありますが、単一の木では最高の性能に届かない場合もあります。それでも、モデルの*解釈可能性*は大きな利点です。木の分岐を調べることで、たとえば、どの特徴量（`service`、`src_bytes`など）が接続を悪意のあるものと判定するうえで最も大きな影響を与えているかを確認できます。

</details>

### ランダムフォレスト

ランダムフォレストは、決定木を基盤として性能を高める**アンサンブル学習**手法です。複数の決定木（そのため「フォレスト」と呼ばれます）を学習させ、その出力を組み合わせて最終的な予測を行います（分類の場合は通常、多数決を用います）。ランダムフォレストの主な考え方は、**バギング**（ブートストラップ集約）と**特徴量のランダム性**です。

-   **バギング:** 各木は、訓練データからランダムに抽出したブートストラップサンプル（復元抽出）を使って学習します。これにより、木同士に多様性が生まれます。

-   **特徴量のランダム性:** 木の各分岐では、すべての特徴量ではなく、ランダムに選んだ特徴量のサブセットを使って分岐を決定します。これにより、木同士の相関がさらに低くなります。

多くの木の結果を平均することで、ランダムフォレストは単一の決定木が持つ可能性のある分散を低減します。簡単に言えば、個々の木は過学習したり、ノイズの影響を受けたりすることがありますが、多様な木が多数集まって投票することで、こうした誤りが平滑化されます。その結果、単一の決定木よりも**高い精度**と優れた汎化性能を持つモデルになることがよくあります。また、ランダムフォレストは特徴量重要度を推定できます（各特徴量による分岐が平均してどれだけ不純度を低減したかを確認します）。

ランダムフォレストは、侵入検知、マルウェア分類、スパム検知などのタスクで、**サイバーセキュリティの定番手法**となっています。最小限の調整で優れた性能を発揮することが多く、大規模な特徴量セットにも対応できます。たとえば侵入検知では、ランダムフォレストは個々の決定木よりも、誤検知を減らしながら、より微妙な攻撃パターンを検出できる場合があります。NSL-KDDやUNSW-NB15などのデータセットで攻撃を分類する際に、ランダムフォレストが他のアルゴリズムより良好な結果を示すことが研究で報告されています。<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **ランダムフォレストの主な特徴:**

-   **問題の種類:** 主に分類（回帰にも使用）。セキュリティログによく見られる、高次元の構造化データに非常に適しています。

-   **解釈可能性:** 単一の決定木より低く、数百本の木を一度に可視化したり説明したりするのは簡単ではありません。ただし、特徴量重要度スコアから、どの属性が最も大きな影響を与えているかをある程度把握できます。

-   **利点:** アンサンブル効果により、単一の木のモデルより一般に精度が高くなります。過学習にも強く、個々の木が過学習しても、アンサンブル全体ではより良く汎化します。数値特徴量とカテゴリ特徴量の両方を扱い、ある程度は欠損データにも対応できます。また、外れ値にも比較的強い手法です。

-   **制限:** モデルのサイズが大きくなることがあります（木の数が多く、それぞれが深くなる場合もあります）。複数の木の結果を集約する必要があるため、単一の木より予測が遅くなります。解釈可能性も低く、重要な特徴量はわかっても、正確なロジックを単純なルールのように追跡するのは容易ではありません。データセットが極端に高次元かつ疎な場合、非常に大規模なフォレストの学習には多くの計算が必要になることがあります。

-   **学習プロセス:**
  1. **ブートストラップサンプリング**: 訓練データを復元抽出でランダムにサンプリングし、複数のサブセット（ブートストラップサンプル）を作成します。
  2. **木の構築**: 各ブートストラップサンプルに対し、各分岐でランダムに選んだ特徴量のサブセットを使って決定木を構築します。これにより、木同士に多様性が生まれます。
  3. **集約**: 分類タスクでは、すべての木の予測の多数決によって最終的な予測を決定します。回帰タスクでは、すべての木の予測の平均を最終的な予測とします。

<details>
<summary>例 -- 侵入検知のためのランダムフォレスト（NSL-KDD）:</summary>
同じNSL-KDDデータセット（正常か異常かの二値ラベル）を使い、ランダムフォレスト分類器を学習させます。アンサンブルで平均することで分散が低減されるため、ランダムフォレストは単一の決定木と同等以上の性能を発揮すると予想されます。同じ指標で評価します。


```python
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1. LOAD DATA  ➜  files have **no header row**, so we
#                 pass `header=None` and give our own column names.
# ──────────────────────────────────────────────
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# ──────────────────────────────────────────────
# 2. PRE‑PROCESSING
# ──────────────────────────────────────────────
# 2‑a) Encode the three categorical columns so that the model
#      receives integers instead of strings.
#      LabelEncoder gives an int to each unique value in the column: {'icmp':0, 'tcp':1, 'udp':2}
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder().fit(pd.concat([df_train[col], df_test[col]]))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])

# 2‑b) Build feature matrix X  (drop target & difficulty)
X_train = df_train.drop(columns=['class', 'difficulty_level'])
X_test  = df_test.drop(columns=['class', 'difficulty_level'])

# 2‑c) Convert multi‑class labels to binary
#      label 0 → 'normal' traffic, label 1 → any attack
y_train = (df_train['class'].str.lower() != 'normal').astype(int)
y_test  = (df_test['class'].str.lower() != 'normal').astype(int)

# ──────────────────────────────────────────────
# 3. MODEL: RANDOM FOREST
# ──────────────────────────────────────────────
# • n_estimators = 100 ➜ build 100 different decision‑trees.
# • max_depth=None  ➜ let each tree grow until pure leaves
#                    (or until it hits other stopping criteria).
# • random_state=42 ➜ reproducible randomness.
model = RandomForestClassifier(
    n_estimators=100,
    max_depth=None,
    random_state=42,
    bootstrap=True          # default: each tree is trained on a
                             # bootstrap sample the same size as
                             # the original training set.
    # max_samples           # ← you can set this (float or int) to
                             #     use a smaller % of samples per tree.
)

model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4. EVALUATION
# ──────────────────────────────────────────────
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.770
Precision: 0.966
Recall:    0.618
F1-score:  0.754
ROC AUC:   0.962
"""
```

この侵入検知タスクでは、ランダムフォレストは通常、高い性能を発揮します。データによっては、単一の決定木と比べて、特に再現率や適合率などの指標、あるいはF1やAUCの向上が見られるでしょう。これは、*"Random Forest (RF) is an ensemble classifier and performs well compared to other traditional classifiers for effective classification of attacks."* という理解と一致しています。<sup>[[6]](#references)</sup> セキュリティ運用の現場では、多数の判定ルールを平均化することで、ランダムフォレストモデルは誤警報を減らしながら、より確実に攻撃を検出できる可能性があります。フォレストの特徴量重要度を確認すれば、どのネットワーク特徴量が攻撃を最もよく示すか（例：特定のネットワークサービスや、通常とは異なるパケット数）を把握できます。

</details>

### サポートベクターマシン (SVM)

サポートベクターマシンは、主に分類（およびSVRによる回帰）に用いられる強力な教師あり学習モデルです。SVMは、2つのクラス間のマージンを最大化する**最適分離超平面**を見つけようとします。この超平面の位置を決定するのは、訓練データのうち、境界に最も近い一部の点（「サポートベクター」）だけです。マージン（サポートベクターと超平面の間の距離）を最大化することで、SVMは高い汎化性能を実現しやすくなります。<sup>[[8]](#references)</sup>

SVMの強みの鍵となるのは、**カーネル関数**を使って非線形の関係に対応できることです。データを、線形分離が可能なより高次元の特徴空間へ暗黙的に変換できます。一般的なカーネルには、多項式カーネル、動径基底関数（RBF）カーネル、シグモイドカーネルがあります。たとえば、ネットワークトラフィックのクラスが元の特徴空間で線形分離できない場合、RBFカーネルを使ってより高次元の空間に写像することで、SVMは線形の分割を見つけられます（これは元の空間では非線形の境界に相当します）。カーネルを選択できる柔軟性により、SVMはさまざまな問題に対応できます。

SVMは、特徴空間の次元が高い状況（テキストデータやマルウェアのオペコード列など）や、サンプル数に対して特徴量数が多い場合に優れた性能を発揮することで知られています。2000年代には、マルウェア分類や異常検知型の侵入検知など、初期のサイバーセキュリティ用途で広く使われ、高い精度を示すこともよくありました。

ただし、SVMは非常に大規模なデータセットには容易にスケールしません（訓練の計算量はサンプル数に対して超線形で、サポートベクターを多数保存する必要があるため、メモリ使用量も大きくなることがあります）。実際には、数百万レコードを扱うネットワーク侵入検知などのタスクでは、慎重にサブサンプリングするか近似手法を使わないと、SVMの処理が遅すぎる可能性があります。

#### **SVMの主な特徴:**

-   **問題の種類:** 分類（二値分類またはone-vs-one/one-vs-restによる多クラス分類）および回帰の派生手法。明確なマージン分離が可能な二値分類でよく使われます。

-   **解釈可能性:** 中程度 -- SVMは決定木やロジスティック回帰ほど解釈しやすくありません。どのデータ点がサポートベクターかを特定し、影響の大きい特徴量についてある程度把握することはできます（線形カーネルの場合は重みから判断できます）が、実際にはSVM（特に非線形カーネルを使うもの）はブラックボックス分類器として扱われます。

-   **利点:** 高次元空間で効果的。カーネルトリックにより複雑な決定境界をモデル化できる。マージンを最大化することで過学習に強い（特に正則化パラメータCを適切に設定した場合）。クラス間の距離が大きくない場合でもうまく機能する（最適な妥協点となる境界を見つける）。

-   **制限:** 大規模データセットでは**計算負荷が高い**（データ量が増えると、訓練と予測の両方でスケーリングが悪化します）。カーネルや正則化パラメータ（C、カーネルの種類、RBFのgammaなど）を慎重に調整する必要があります。確率出力は直接得られません（ただし、Platt scalingを使って確率を算出できます）。また、SVMはカーネルパラメータの選択に敏感なことがあり、選択を誤るとアンダーフィットや過学習につながります。

*サイバーセキュリティでの用途:* SVMは、**マルウェア検出**（例：抽出した特徴量やオペコード列に基づくファイルの分類）、**ネットワーク異常検知**（トラフィックを正常か悪意のあるものかに分類）、**フィッシング検出**（URLの特徴量を使用）に使われてきました。たとえば、メールの特徴量（特定のキーワードの出現回数、送信者のレピュテーションスコアなど）をSVMに入力して、フィッシングか正規のメールかを分類できます。また、KDDなどの特徴量セットを用いた**侵入検知**にも適用されており、計算コストと引き換えに高い精度を達成することがよくあります。

<details>
<summary>例 -- マルウェア分類に使うSVM:</summary>
ここでもフィッシングサイトのデータセットを使い、今度はSVMを適用します。SVMは処理が遅くなることがあるため、必要に応じて訓練データの一部を使います（このデータセットは約11k件で、SVMでも十分扱える規模です）。非線形データでよく使われるRBFカーネルを使用し、ROC AUCを計算できるように確率推定を有効にします。

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ─────────────────────────────────────────────────────────────
# 1️⃣  LOAD DATASET   (OpenML id 4534: “PhishingWebsites”)
#     • as_frame=True  ➜  returns a pandas DataFrame
# ─────────────────────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame
print(df.head())          # quick sanity‑check

# ─────────────────────────────────────────────────────────────
# 2️⃣  TARGET: 0 = legitimate, 1 = phishing
#     The raw column has values {1, 0, -1}:
#       1  → legitimate   → 0
#       0  &  -1          → phishing    → 1
# ─────────────────────────────────────────────────────────────
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split  (stratified keeps class proportions)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ─────────────────────────────────────────────────────────────
# 3️⃣  PRE‑PROCESS: Standardize features (mean‑0 / std‑1)
# ─────────────────────────────────────────────────────────────
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# ─────────────────────────────────────────────────────────────
# 4️⃣  MODEL: RBF‑kernel SVM
#     • C=1.0         (regularization strength)
#     • gamma='scale' (1 / [n_features × var(X)])
#     • probability=True  → enable predict_proba for ROC‑AUC
# ─────────────────────────────────────────────────────────────
clf = SVC(kernel="rbf", C=1.0, gamma="scale",
          probability=True, random_state=42)
clf.fit(X_train, y_train)

# ─────────────────────────────────────────────────────────────
# 5️⃣  EVALUATION
# ─────────────────────────────────────────────────────────────
y_pred = clf.predict(X_test)
y_prob = clf.predict_proba(X_test)[:, 1]   # P(class 1)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.956
Precision: 0.963
Recall   : 0.937
F1‑score : 0.950
ROC AUC  : 0.989
"""
```

SVMモデルは、同じタスクにおけるロジスティック回帰と比較できる指標を出力します。特徴量によってデータが明確に分離されていれば、SVMは高い正解率とAUCを達成するかもしれません。一方で、データセットにノイズが多い、またはクラスが重なり合っている場合、SVMはロジスティック回帰を大きく上回らない可能性があります。実際には、特徴量とクラスの間に複雑な非線形関係がある場合、SVMが性能を向上させることがあります。RBFカーネルは、ロジスティック回帰では捉えられない曲線状の決定境界を捉えることができます。すべてのモデルと同様に、バイアスと分散のバランスを取るには、`C`（正則化）とカーネルパラメータ（RBFの`gamma`など）を慎重に調整する必要があります。

</details>

#### ロジスティック回帰とSVMの違い

| Aspect | **ロジスティック回帰** | **サポートベクターマシン** |
|---|---|---|
| **目的関数** | **log-loss**（交差エントロピー）を最小化する。 | **hinge-loss**を最小化しながら、**マージン**を最大化する。 |
| **決定境界** | _P(y\|x)_をモデル化する**最適適合超平面**を見つける。 | **最大マージン超平面**（最も近い点との間隔が最大の超平面）を見つける。 |
| **出力** | **確率的** – σ(w·x + b)を介して、較正済みのクラス確率を返す。 | **決定論的** – クラスラベルを返す。確率を得るには追加処理（Platt scalingなど）が必要。 |
| **正則化** | L2（デフォルト）またはL1を使い、過少適合と過剰適合のバランスを直接調整する。 | Cパラメータでマージン幅と誤分類のトレードオフを調整する。カーネルパラメータは複雑さを加える。 |
| **カーネル / 非線形性** | 標準形は**線形**。特徴量エンジニアリングによって非線形性を追加する。 | 組み込みの**カーネルトリック**（RBF、polyなど）により、高次元空間で複雑な境界をモデル化できる。 |
| **スケーラビリティ** | **O(nd)**で凸最適化を解き、非常に大きなnにも適切に対応できる。 | 特殊なソルバーを使わない場合、学習に**O(n²–n³)**のメモリと時間がかかることがあり、非常に大きなnには向かない。 |
| **解釈可能性** | **高い** – 重みから特徴量の影響が分かり、オッズ比も直感的。 | 非線形カーネルでは**低い**。サポートベクターは疎だが、説明は容易ではない。 |
| **外れ値への感度** | 滑らかなlog-lossを使うため、感度は低い。 | ハードマージンでのhinge-lossは**影響を受けやすい**。ソフトマージン（C）で緩和できる。 |
| **典型的な用途** | クレジットスコアリング、医療リスク評価、A/Bテストなど、**確率と説明可能性**が重要な場面。 | 画像・テキスト分類、バイオインフォマティクスなど、**複雑な境界**と**高次元データ**が重要な場面。 |

* 較正済み確率、解釈可能性、または巨大なデータセットへの対応が必要な場合は、ロジスティック回帰を選びましょう。
* 手動の特徴量エンジニアリングなしで非線形関係を捉えられる柔軟なモデルが必要な場合は、SVM（カーネルを使用）を選びましょう。
* どちらも凸目的関数を最適化するため、**大域的最小値が保証されます**。ただし、SVMのカーネルにはハイパーパラメータと計算コストが追加されます。

### ナイーブベイズ

ナイーブベイズは、特徴量間に強い独立性の仮定を置き、ベイズの定理を適用する**確率的分類器**の一群です。この「ナイーブ」な仮定にもかかわらず、ナイーブベイズは、特にスパム検出などのテキストやカテゴリデータを扱う用途で、驚くほどうまく機能することがあります。<sup>[[9]](#references)</sup>


#### ベイズの定理

ベイズの定理は、ナイーブベイズ分類器の基礎です。これは、ランダムな事象の条件付き確率と周辺確率を関連付けます。式は次のとおりです。

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

ここで:
- `P(A|B)` は、特徴 `B` が与えられた場合のクラス `A` の事後確率です。
- `P(B|A)` は、クラス `A` が与えられた場合の特徴 `B` の尤度です。
- `P(A)` は、クラス `A` の事前確率です。
- `P(B)` は、特徴 `B` の事前確率です。

たとえば、あるテキストが子どもと大人のどちらによって書かれたかを分類したい場合、テキスト内の単語を特徴として使用できます。初期データに基づいて、Naive Bayes 分類器は各単語が各候補クラス（子どもまたは大人）に属する確率をあらかじめ計算します。新しいテキストが与えられると、そのテキスト内の単語をもとに各候補クラスの確率を計算し、最も確率の高いクラスを選択します。

この例からわかるように、Naive Bayes 分類器は非常にシンプルで高速ですが、特徴が互いに独立していると仮定します。これは現実世界のデータでは常に成り立つとは限りません。


#### Naive Bayes 分類器の種類

データの種類や特徴の分布に応じて、Naive Bayes 分類器にはいくつかの種類があります。
- **Gaussian Naive Bayes**: 特徴がガウス（正規）分布に従うと仮定します。連続データに適しています。
- **Multinomial Naive Bayes**: 特徴が多項分布に従うと仮定します。テキスト分類における単語数などの離散データに適しています。
- **Bernoulli Naive Bayes**: 特徴が二値（0 または 1）であると仮定します。テキスト分類における単語の有無など、二値データに適しています。
- **Categorical Naive Bayes**: 特徴がカテゴリ変数であると仮定します。色や形状に基づく果物の分類など、カテゴリデータに適しています。


#### **Naive Bayes の主な特徴:**

-   **問題の種類:** 分類（二値またはマルチクラス）。サイバーセキュリティのテキスト分類タスク（spam、フィッシングなど）でよく使用されます。

-   **解釈可能性:** 中程度です。決定木ほど直接的には解釈できませんが、学習された確率（例: spam メールと ham メールのどちらに多く含まれる単語か）を調べることができます。必要に応じて、モデルの形式（クラスごとの各特徴の確率）を理解できます。

-   **利点:** 大規模なデータセットでも、学習と予測が**非常に高速**です（インスタンス数 × 特徴数に対して線形）。適切な平滑化を行えば、確率を信頼性高く推定するために必要なデータ量は比較的少なくて済みます。特に、各特徴がクラスの判定に独立して寄与する場合、ベースラインとして驚くほど正確なことがよくあります。高次元データ（例: テキストから得られる数千の特徴）にも適しています。平滑化パラメーターの設定以外に複雑なチューニングは必要ありません。

-   **制約:** 特徴の独立性という仮定は、特徴間の相関が強い場合に精度を制限することがあります。たとえば、ネットワークデータでは `src_bytes` と `dst_bytes` のような特徴に相関がある可能性がありますが、Naive Bayes はその相互作用を捉えられません。データ量が非常に大きくなると、より表現力の高いモデル（アンサンブルやニューラルネットなど）が特徴間の依存関係を学習し、NB を上回ることがあります。また、攻撃の特定に特徴の組み合わせが必要な場合（個々の特徴が独立しているだけでは不十分な場合）、NB は苦戦します。

> [!TIP]
> *サイバーセキュリティでの使用例:* 古典的な用途は**spam 検出**です。Naive Bayes は初期の spam フィルターの中核であり、特定のトークン（単語、フレーズ、IP アドレス）の出現頻度を使って、メールが spam である確率を計算していました。また、特定のキーワードや特徴（URL 内の「login.php」や URL パス内の `@` など）の有無がフィッシングの確率に影響する、**フィッシングメールの検出**や**URL 分類**にも使われます。マルウェア分析では、ソフトウェア内の特定の API 呼び出しや権限の有無を使って、マルウェアかどうかを予測する Naive Bayes 分類器も考えられます。より高度なアルゴリズムのほうが優れた性能を発揮することはよくありますが、Naive Bayes は高速でシンプルなため、今でも優れたベースラインです。

<details>
<summary>例 -- フィッシング検出における Naive Bayes:</summary>
Naive Bayes の例として、二値ラベルを持つ NSL-KDD 侵入検知データセットに Gaussian Naive Bayes を使用します。Gaussian NB は、各クラスにおいてそれぞれの特徴が正規分布に従うものとして扱います。多くのネットワーク特徴は離散的、または大きく偏っているため、これは大まかな選択ですが、連続特徴データに NB を適用する方法を示すことができます。アラートの発生有無などの二値特徴を持つデータセットに Bernoulli NB を使うこともできますが、ここでは一貫性を保つため NSL-KDD を使用します。

```python
import pandas as pd
from sklearn.naive_bayes import GaussianNB
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD data
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

# 2. Preprocess (encode categorical features, prepare binary labels)
from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X_train = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_train = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
X_test  = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test  = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 3. Train Gaussian Naive Bayes
model = GaussianNB()
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
# For ROC AUC, need probability of class 1:
y_prob = model.predict_proba(X_test)[:, 1] if hasattr(model, "predict_proba") else y_pred
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.450
Precision: 0.937
Recall:    0.037
F1-score:  0.071
ROC AUC:   0.867
"""
```

このコードは、攻撃を検出するためにNaive Bayes分類器を学習します。Naive Bayesは、特徴量間の独立性を仮定し、学習データに基づいて`P(service=http | Attack)`や`P(Service=http | Normal)`などを計算します。その後、観測された特徴量に基づき、新しい接続を正常または攻撃に分類します。特徴量の独立性が成り立たないため、NSL-KDDでのNBの性能はより高度なモデルほど高くない場合がありますが、多くの場合、十分な性能を発揮し、非常に高速という利点もあります。リアルタイムのメールフィルタリングやURLの初期トリアージなどの状況では、Naive Bayesモデルはリソース使用量を抑えながら、明らかに悪意のあるケースをすばやく検出できます。

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighborsは、最もシンプルなmachine learningアルゴリズムの1つです。**ノンパラメトリックなインスタンスベース**の手法で、学習セット内の例との類似度に基づいて予測します。分類の考え方は、新しいデータポイントを分類する際に、学習データの中から**k**個の最も近いポイント（「最近傍」）を見つけ、その近傍における多数派クラスを割り当てるというものです。「近さ」は距離尺度によって定義され、数値データでは通常、ユークリッド距離が使われます（特徴量や問題の種類によって、別の距離を使うこともできます）。<sup>[[10]](#references)</sup>

K-NNでは、*明示的な学習は不要*です。「学習」段階では、データセットを保存するだけです。すべての処理はクエリ（予測）時に行われ、アルゴリズムは最近傍を見つけるために、クエリポイントから学習データ内のすべてのポイントまでの距離を計算する必要があります。そのため、予測時間は**学習サンプル数に対して線形**となり、大規模なデータセットではコストが高くなることがあります。このため、k-NNは小規模なデータセットや、シンプルさのためにメモリと速度をある程度犠牲にできる状況に適しています。

シンプルでありながら、k-NNは非常に複雑な決定境界をモデル化できます（実質的に、決定境界は例の分布に応じてどのような形にもなり得るためです）。決定境界が非常に不規則で、データが豊富にある場合に、うまく機能する傾向があります。つまり、データに「語らせる」手法です。ただし、高次元では距離尺度の意味が薄れることがあり（次元の呪い）、膨大なサンプル数がないと、この手法はうまく機能しない場合があります。

*サイバーセキュリティでの使用例:* k-NNは、異常検知に応用されています。たとえば、侵入検知システムでは、近傍（過去のイベント）の大半が悪意のあるものだった場合に、ネットワークイベントを悪意のあるものと判定することがあります。正常なトラフィックがクラスターを形成し、攻撃が外れ値となる場合、k=1または小さなkを使ったK-NNは、実質的に**最近傍による異常検知**を行います。また、k-NNは、バイナリ特徴ベクトルを使ったマルウェアファミリーの分類にも使われています。新しいファイルが、既知のあるマルウェアファミリーのインスタンスと（特徴空間上で）非常に近ければ、そのファミリーに分類される可能性があります。実際には、k-NNはよりスケーラブルなアルゴリズムほど一般的ではありませんが、概念的にわかりやすく、ベースラインや小規模な問題で使われることがあります。

#### **k-NNの主な特性:**

-   **問題の種類:** 分類（回帰版もあります）。これは*遅延学習*の手法であり、明示的なモデルの学習は行いません。

-   **解釈可能性:** 低から中程度です。全体的なモデルや簡潔な説明はありませんが、判断に影響した最近傍を確認することで結果を解釈できます（例: 「このネットワークフローは、既知の悪意のある3つのフローに類似しているため、悪意のあるものと分類された」）。したがって、説明は事例ベースで行えます。

-   **利点:** 実装と理解が非常に簡単です。データ分布について仮定を置きません（ノンパラメトリック）。マルチクラス問題を自然に扱えます。データ分布に応じて非常に複雑な決定境界を形成できるという意味で、**適応性**があります。

-   **制限事項:** 大規模なデータセットでは予測が遅くなることがあります（多数の距離を計算する必要があります）。学習データをすべて保存するため、メモリを多く消費します。高次元の特徴空間では、すべてのポイントの距離がほぼ等しくなる傾向があり（その結果、「最近傍」という概念の意味が薄れます）、性能が低下します。*k*（近傍の数）を適切に選ぶ必要があります。kが小さすぎるとノイズの影響を受けやすく、大きすぎると他クラスの無関係なポイントが含まれる可能性があります。また、距離計算はスケールに敏感なため、特徴量を適切にスケーリングする必要があります。

<details>
<summary>例 -- フィッシング検出のためのk-NN:</summary>

ここでもNSL-KDD（二値分類）を使います。k-NNは計算負荷が高いため、このデモでは処理可能な範囲に収めるため、学習データの一部を使います。たとえば、全125kサンプルのうち20,000個を選び、近傍数をk=5に設定します。学習後（実際にはデータを保存するだけです）、テストセットで評価します。また、距離計算の際に特定の特徴量だけがスケールの影響で支配的にならないよう、特徴量をスケーリングします。

```python
import pandas as pd
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1. Load NSL-KDD and preprocess similarly
col_names = [                       # 41 features + 2 targets
    "duration","protocol_type","service","flag","src_bytes","dst_bytes","land",
    "wrong_fragment","urgent","hot","num_failed_logins","logged_in",
    "num_compromised","root_shell","su_attempted","num_root","num_file_creations",
    "num_shells","num_access_files","num_outbound_cmds","is_host_login",
    "is_guest_login","count","srv_count","serror_rate","srv_serror_rate",
    "rerror_rate","srv_rerror_rate","same_srv_rate","diff_srv_rate",
    "srv_diff_host_rate","dst_host_count","dst_host_srv_count",
    "dst_host_same_srv_rate","dst_host_diff_srv_rate",
    "dst_host_same_src_port_rate","dst_host_srv_diff_host_rate",
    "dst_host_serror_rate","dst_host_srv_serror_rate","dst_host_rerror_rate",
    "dst_host_srv_rerror_rate","class","difficulty_level"
]

train_url = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Train.csv"
test_url  = "https://raw.githubusercontent.com/Mamcose/NSL-KDD-Network-Intrusion-Detection/master/NSL_KDD_Test.csv"

df_train = pd.read_csv(train_url, header=None, names=col_names)
df_test  = pd.read_csv(test_url,  header=None, names=col_names)

from sklearn.preprocessing import LabelEncoder
for col in ['protocol_type', 'service', 'flag']:
    le = LabelEncoder()
    le.fit(pd.concat([df_train[col], df_test[col]], axis=0))
    df_train[col] = le.transform(df_train[col])
    df_test[col]  = le.transform(df_test[col])
X = df_train.drop(columns=['class', 'difficulty_level'], errors='ignore')
y = df_train['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)
# Use a random subset of the training data for K-NN (to reduce computation)
X_train = X.sample(n=20000, random_state=42)
y_train = y[X_train.index]
# Use the full test set for evaluation
X_test = df_test.drop(columns=['class', 'difficulty_level'], errors='ignore')
y_test = df_test['class'].apply(lambda x: 0 if x.strip().lower() == 'normal' else 1)

# 2. Feature scaling for distance-based model
from sklearn.preprocessing import StandardScaler
scaler = StandardScaler()
X_train = scaler.fit_transform(X_train)
X_test  = scaler.transform(X_test)

# 3. Train k-NN classifier (store data)
model = KNeighborsClassifier(n_neighbors=5, n_jobs=-1)
model.fit(X_train, y_train)

# 4. Evaluate on test set
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]
print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1-score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.780
Precision: 0.972
Recall:    0.632
F1-score:  0.766
ROC AUC:   0.837
"""
```

k-NNモデルは、トレーニングセットのサブセット内で最も近い5つの接続を調べて、接続を分類します。たとえば、近傍のうち4つが攻撃（異常）で、1つが正常であれば、新しい接続は攻撃として分類されます。性能は妥当な場合もありますが、同じデータで適切に調整されたRandom ForestやSVMほど高くないことがよくあります。しかし、クラス分布が非常に不規則で複雑な場合、k-NNが力を発揮することもあります。実質的には、メモリベースの検索を行うためです。サイバーセキュリティでは、k-NN（k=1または小さなk）は、既知の攻撃パターンを例に基づいて検出する用途や、より複雑なシステムの構成要素（例：クラスタリング後にクラスタへの所属に基づいて分類する）として使用できます。
</details>

### Gradient Boosting Machines (例: XGBoost)

Gradient Boosting Machinesは、構造化データに対して最も強力なアルゴリズムの一つです。**gradient boosting**とは、弱学習器（多くの場合、決定木）のアンサンブルを逐次的に構築し、新しいモデルが直前のアンサンブルの誤りを修正していく手法を指します。木を並行して構築して平均するbagging（Random Forests）とは異なり、boostingでは木を*一つずつ*構築し、それぞれが前の木で誤って予測されたインスタンスに重点を置きます。<sup>[[11]](#references)</sup>

近年、最もよく使われている実装は**XGBoost**、**LightGBM**、**CatBoost**で、いずれもgradient boosting decision tree（GBDT）ライブラリです。これらは機械学習コンペティションや実用分野で非常に高い成果を上げており、**表形式データセットで最先端の性能を達成する**こともよくあります。サイバーセキュリティでは、研究者や実務者がgradient boosted treeを、**マルウェア検出**（ファイルや実行時の挙動から抽出した特徴を使用）や**ネットワーク侵入検知**などのタスクに使用しています。たとえば、gradient boostingモデルは「SYNパケットが多く、通常と異なるポートが使われている場合は、スキャンの可能性が高い」といった多数の弱いルール（木）を組み合わせ、多くの微妙なパターンを考慮する強力な複合検出器を構築できます。

boosted treeはなぜこれほど効果的なのでしょうか？系列内の各木は、現在のアンサンブルの予測における*残差誤差*（勾配）を使って学習します。これにより、モデルは弱点のある領域を徐々に**「boost」**していきます。基礎学習器として決定木を使うことで、最終モデルは複雑な相互作用や非線形の関係を捉えられます。また、boostingには組み込みの正則化機能もあります。多数の小さな木を追加し（学習率でそれぞれの寄与を調整し）、適切なパラメータを選べば、過剰適合を大きく起こすことなく汎化できることがよくあります。

#### **Gradient Boostingの主な特徴:**

-   **問題の種類:** 主に分類と回帰です。セキュリティでは通常、分類（例：接続やファイルを二値分類する）に使われます。二値分類、多クラス分類（適切な損失関数を使用）、ランキング問題にも対応します。

-   **解釈可能性:** 低〜中程度です。単一のboosted treeは小規模でも、モデル全体には数百の木が含まれることがあり、人間が全体を解釈するのは困難です。ただし、Random Forestと同様に特徴量重要度スコアを出力でき、SHAP（SHapley Additive exPlanations）などのツールを使うと、個々の予測をある程度解釈できます。

-   **利点:** 構造化データや表形式データに対して、**最も高い性能を発揮する**ことがよくあります。複雑なパターンや相互作用を検出できます。モデルの複雑さを調整し、過剰適合を防ぐための調整項目（木の数、木の深さ、学習率、正則化項）が豊富にあります。最新の実装は速度面で最適化されています（例：XGBoostは二次勾配情報と効率的なデータ構造を使用します）。適切な損失関数を使ったり、サンプル重みを調整したりすると、不均衡データにも比較的うまく対応できます。

-   **制約:** 単純なモデルより調整が複雑です。木が深い場合や木の数が多い場合は、学習に時間がかかることがあります（ただし、同じデータで同等の深層ニューラルネットワークを学習させるよりは、通常高速です）。適切に調整しないと、モデルが過剰適合する可能性があります（例：正則化が不十分な状態で深い木を作りすぎる）。ハイパーパラメータが多いため、gradient boostingを効果的に使うには、より高い専門知識や実験が必要になる場合があります。また、木ベースの手法と同様に、線形モデルやNaive Bayesほど効率的に、非常に疎な高次元データを本質的に扱えるわけではありません（テキスト分類などにも適用できますが、特徴量エンジニアリングなしでは第一候補にならないことがあります）。

> [!TIP]
> *サイバーセキュリティでの使用例:* 決定木やrandom forestを使える場面のほとんどで、gradient boostingモデルはより高い精度を達成できる可能性があります。たとえば、**Microsoftのマルウェア検出**コンペティションでは、バイナリファイルから抽出した特徴量にXGBoostが多用されてきました。**ネットワーク侵入検知**の研究では、GBDT（例：CIC-IDS2017やUNSW-NB15データセットでのXGBoost）が最高水準の結果を報告することがよくあります。これらのモデルは、さまざまな特徴量（プロトコルの種類、特定のイベントの発生頻度、トラフィックの統計的特徴など）を受け取り、それらを組み合わせて脅威を検出できます。フィッシング検出では、gradient boostingを使ってURLの字句的特徴、ドメインの評判に関する特徴、ページコンテンツの特徴を組み合わせることで、非常に高い精度を達成できます。アンサンブル手法により、データに含まれる多くの例外的なケースや微妙な特徴を網羅できます。

<details>
<summary>例 -- フィッシング検出のためのXGBoost:</summary>
フィッシングデータセットでgradient boosting分類器を使います。例を簡潔にして自己完結させるため、`sklearn.ensemble.GradientBoostingClassifier`（低速ですが、単純明快な実装）を使います。通常は、性能や追加機能に優れた`xgboost`または`lightgbm`ライブラリを使うこともあります。モデルを学習し、これまでと同様に評価します。

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.ensemble import GradientBoostingClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score

# 1️⃣ Load the “Phishing Websites” data directly from OpenML
data = fetch_openml(data_id=4534, as_frame=True)   # or data_name="PhishingWebsites"
df   = data.frame

# 2️⃣ Separate features/target & make sure everything is numeric
X = df.drop(columns=["Result"])
y = df["Result"].astype(int).apply(lambda v: 1 if v == 1 else 0)  # map {-1,1} → {0,1}

# (If any column is still object‑typed, coerce it to numeric.)
X = X.apply(pd.to_numeric, errors="coerce").fillna(0)

# 3️⃣ Train/test split
X_train, X_test, y_train, y_test = train_test_split(
    X.values, y, test_size=0.20, random_state=42
)

# 4️⃣ Gradient Boosting model
model = GradientBoostingClassifier(
    n_estimators=100, learning_rate=0.1, max_depth=3, random_state=42
)
model.fit(X_train, y_train)

# 5️⃣ Evaluation
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:, 1]

print(f"Accuracy:  {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall:    {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score:  {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC:   {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy:  0.951
Precision: 0.949
Recall:    0.965
F1‑score:  0.957
ROC AUC:   0.990
"""
```

勾配ブースティングモデルは、このフィッシングデータセットで非常に高い精度とAUCを達成する可能性があります（適切にチューニングすれば、このようなデータでは95%を超える精度を達成することも多く、文献でも確認されています）。これは、GBDTが「表形式データに対する最先端のモデル」と見なされる理由を示しています。複雑なパターンを捉えることで、より単純なアルゴリズムを上回ることがよくあります。<sup>[[11]](#references)</sup> サイバーセキュリティの文脈では、見逃しを減らしながら、より多くのフィッシングサイトや攻撃を検知できる可能性があります。もちろん、過学習には注意が必要です。このようなモデルをデプロイするために開発する際は、通常、交差検証などの手法を使い、検証セットでの性能を監視します。

</details>

### モデルの組み合わせ: アンサンブル学習とスタッキング

アンサンブル学習は、**複数のモデルを組み合わせて**全体的な性能を高める手法です。すでに具体的なアンサンブル手法として、Random Forest（バギングによる木のアンサンブル）とGradient Boosting（逐次的なブースティングによる木のアンサンブル）を見てきました。アンサンブルは、**投票アンサンブル**や**スタック汎化（スタッキング）**など、ほかの方法でも構成できます。基本的な考え方は、モデルごとに捉えるパターンや弱点が異なる場合があるため、組み合わせることで、**あるモデルの誤りを別のモデルの強みで補える**というものです。<sup>[[12]](#references)</sup>

-   **投票アンサンブル:** シンプルな投票分類器では、複数の異なるモデル（たとえば、ロジスティック回帰、決定木、SVM）を学習させ、最終的な予測について投票させます（分類の場合は多数決）。投票に重みを付ける場合（たとえば、精度の高いモデルに大きな重みを与える場合）は、重み付き投票方式になります。個々のモデルが妥当な性能を持ち、互いに独立していれば、通常、性能が向上します。ほかのモデルが誤りを訂正する可能性があるため、アンサンブルによって個々のモデルの誤りのリスクが低減されます。これは、単独の意見ではなく、専門家のパネルに判断を委ねるようなものです。

-   **スタッキング（スタックアンサンブル）:** スタッキングはさらに一歩進んだ手法です。単純な投票の代わりに、**ベースモデルの予測を最適に組み合わせる方法を学習する****メタモデル**を学習させます。たとえば、異なる3つの分類器（ベース学習器）を学習させ、その出力（または確率）を特徴量としてメタ分類器（多くの場合、ロジスティック回帰のようなシンプルなモデル）に入力し、最適な組み合わせ方を学習させます。過学習を避けるため、メタモデルは検証セットまたは交差検証を用いて学習させます。スタッキングは、*状況に応じてどのモデルをより信頼すべきか*を学習できるため、単純な投票を上回ることがよくあります。サイバーセキュリティでは、あるモデルがネットワークスキャンの検知に優れ、別のモデルがマルウェアのビーコン通信の検知に優れている場合、スタッキングモデルは状況に応じて各モデルを適切に頼る方法を学習できます。

投票でもスタッキングでも、アンサンブルは**精度**と堅牢性を高める傾向があります。欠点は、複雑さが増すことと、場合によっては解釈可能性が下がることです（ただし、決定木の平均のように、特徴量の重要度などからある程度の洞察を得られるアンサンブル手法もあります）。実運用上の制約が許せば、アンサンブルを使うことで検知率を高められます。サイバーセキュリティのチャレンジや、Kaggleのコンペティション全般では、最後のわずかな性能向上を狙うためにアンサンブル手法を使う優勝ソリューションが数多くあります。

<details>
<summary>例 -- フィッシング検知のための投票アンサンブル:</summary>
モデルスタッキングを説明するため、フィッシングデータセットで、これまでに説明したモデルをいくつか組み合わせてみましょう。ベース学習器としてロジスティック回帰、決定木、k-NNを使い、予測を集約するメタ学習器としてRandom Forestを使います。メタ学習器は、ベース学習器の出力を使って学習します（学習セットに対する交差検証を使用）。スタックモデルは、個々のモデルと同程度か、やや高い性能を発揮すると期待できます。

```python
import pandas as pd
from sklearn.datasets import fetch_openml
from sklearn.model_selection import train_test_split
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.ensemble import StackingClassifier, RandomForestClassifier
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, roc_auc_score)

# ──────────────────────────────────────────────
# 1️⃣  LOAD DATASET (OpenML id 4534)
# ──────────────────────────────────────────────
data = fetch_openml(data_id=4534, as_frame=True)     # “PhishingWebsites”
df   = data.frame

# Target mapping:  1 → legitimate (0),   0/‑1 → phishing (1)
y = (df["Result"].astype(int) != 1).astype(int)
X = df.drop(columns=["Result"])

# Train / test split (stratified to keep class balance)
X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.20, random_state=42, stratify=y)

# ──────────────────────────────────────────────
# 2️⃣  DEFINE BASE LEARNERS
#     • LogisticRegression and k‑NN need scaling ➜ wrap them
#       in a Pipeline(StandardScaler → model) so that scaling
#       happens inside each CV fold of StackingClassifier.
# ──────────────────────────────────────────────
base_learners = [
    ('lr',  make_pipeline(StandardScaler(),
                          LogisticRegression(max_iter=1000,
                                             solver='lbfgs',
                                             random_state=42))),
    ('dt',  DecisionTreeClassifier(max_depth=5, random_state=42)),
    ('knn', make_pipeline(StandardScaler(),
                          KNeighborsClassifier(n_neighbors=5)))
]

# Meta‑learner (level‑2 model)
meta_learner = RandomForestClassifier(n_estimators=50, random_state=42)

stack_model = StackingClassifier(
    estimators      = base_learners,
    final_estimator = meta_learner,
    cv              = 5,        # 5‑fold CV to create meta‑features
    passthrough     = False     # only base learners’ predictions go to meta‑learner
)

# ──────────────────────────────────────────────
# 3️⃣  TRAIN ENSEMBLE
# ──────────────────────────────────────────────
stack_model.fit(X_train, y_train)

# ──────────────────────────────────────────────
# 4️⃣  EVALUATE
# ──────────────────────────────────────────────
y_pred = stack_model.predict(X_test)
y_prob = stack_model.predict_proba(X_test)[:, 1]   # P(phishing)

print(f"Accuracy : {accuracy_score(y_test, y_pred):.3f}")
print(f"Precision: {precision_score(y_test, y_pred):.3f}")
print(f"Recall   : {recall_score(y_test, y_pred):.3f}")
print(f"F1‑score : {f1_score(y_test, y_pred):.3f}")
print(f"ROC AUC  : {roc_auc_score(y_test, y_prob):.3f}")

"""
Accuracy : 0.954
Precision: 0.951
Recall   : 0.946
F1‑score : 0.948
ROC AUC  : 0.992
"""
```
stacked ensembleは、base modelそれぞれの相補的な強みを活用します。たとえば、logistic regressionはデータの線形的な側面を処理し、decision treeは特定のルールのような相互作用を捉え、k-NNは特徴空間の局所的な近傍で優れた性能を発揮する可能性があります。meta-model（ここではrandom forest）は、これらの入力にどのような重みを付けるかを学習できます。得られる指標は、多くの場合、単一モデルの指標を（わずかでも）上回ります。フィッシングの例では、logistic regression単体のF1がたとえば0.95、treeが0.94なら、各モデルの誤りを補うことでstackが0.96を達成する可能性があります。

このようなensemble methodは、*「複数のモデルを組み合わせると、通常は汎化性能が向上する」*という原則を示しています。<sup>[[12]](#references)</sup> サイバーセキュリティでは、複数の検知エンジン（1つはルールベース、1つはmachine learningベース、もう1つは異常検知ベースなど）と、それらのアラートを集約するレイヤーを設けることで実装できます。これは実質的にensembleの一種であり、より高い信頼度で最終判断を下せます。このようなシステムを導入する際は、複雑さが増すことを考慮し、ensembleの管理や説明が困難になりすぎないようにする必要があります。しかし、精度の観点では、ensembleとstackingはモデル性能を向上させる強力な手段です。

</details>

[deep-learning page](AI-Deep-Learning.md)で説明されているneural networkの手法は、データセットと計算予算が追加の複雑さに見合う場合、侵入検知においてこれらの古典的なモデルを補完できます。<sup>[[13]](#references)</sup>

## References

- [1] [サイバーセキュリティにおけるAIとMachine Learning - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Linear Regressionの解説 - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - 「Machine Learningと複数のデータセットを用いたフィッシング攻撃およびWebサイトの分類（比較分析）」](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - 「Information Gainを用いたRandom Forest ClassifierによるDenial of Services攻撃の検知」](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - 「Gini ImpurityベースのWeighted Random Forest（GIWRF）特徴選択手法を用いた侵入検知システム向けMachine Learningモデルの性能分析」](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machineとは？ - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayesによるスパムフィルタリング - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors（KNN）とは？ - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDTを解き明かす：LightGBM、XGBoost、CatBoostの仕組み - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning：強みを組み合わせてモデル性能を向上させる - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Deep Learningが侵入検知システムを強化する仕組み](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
