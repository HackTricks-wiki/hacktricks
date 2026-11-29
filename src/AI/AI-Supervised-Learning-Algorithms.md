# 监督学习算法

{{#include ../banners/hacktricks-training.md}}

## 基本信息

监督学习使用带标签的数据训练模型，使其能够对新的、未见过的输入进行预测。在网络安全领域，监督机器学习广泛应用于入侵检测（将网络流量分类为*正常*或*攻击*）、恶意软件检测（区分恶意软件与良性软件）、钓鱼检测（识别欺诈网站或电子邮件）以及垃圾邮件过滤等任务。<sup>[[1]](#references)</sup> 每种算法都有各自的优势，适用于不同类型的问题（分类或回归）。下面我们将介绍主要的监督学习算法，解释其工作原理，并演示如何将其应用于真实的网络安全数据集。我们还将讨论组合模型（集成学习）如何提高预测性能。

## 算法

-   **线性回归：** 一种基础的回归算法，通过拟合数据的线性方程来预测数值结果。

-   **逻辑回归：** 一种分类算法（尽管名称中含有“回归”），使用逻辑函数对二元结果的概率进行建模。

-   **决策树：** 通过特征划分数据并进行预测的树状模型；因其可解释性而经常使用。

-   **随机森林：** 由多个决策树组成的集成模型（通过 bagging），可提高准确率并减少过拟合。

-   **支持向量机 (SVM)：** 寻找最优分离超平面的最大间隔分类器；可使用核函数处理非线性数据。

-   **朴素贝叶斯：** 基于贝叶斯定理、假设特征相互独立的概率分类器，常用于垃圾邮件过滤。

-   **k-最近邻 (k-NN)：** 一种简单的“基于实例”的分类器，根据样本最近邻的多数类别为其分类。

-   **梯度提升机：** 集成模型（例如 XGBoost、LightGBM），通过依次添加较弱的学习器（通常是决策树）来构建强预测器。

以下每个部分都会更详细地介绍算法，并提供使用 `pandas` 和 `scikit-learn` 等库的 **Python 代码示例**（神经网络示例使用 `PyTorch`）。示例使用公开可用的网络安全数据集（例如用于入侵检测的 NSL-KDD 和 Phishing Websites 数据集），并遵循一致的结构：

1.  **加载数据集**（如有可用 URL，则通过 URL 下载）。

2.  **预处理数据**（例如，对分类特征进行编码、缩放数值、划分训练集和测试集）。

3.  **训练模型**，使用训练数据进行训练。

4.  **评估模型**，使用以下指标在测试集上进行评估：分类任务的准确率、精确率、召回率、F1-score 和 ROC AUC（回归任务则使用均方误差）。

下面开始介绍各个算法：

### 线性回归

线性回归是一种用于预测连续数值的**回归**算法。它假设输入特征（自变量）与输出（因变量）之间存在线性关系。模型试图拟合一条能够最佳描述特征与目标值之间关系的直线（或更高维度中的超平面）。通常通过最小化预测值与实际值之间的误差平方和来实现（普通最小二乘法）。<sup>[[2]](#references)</sup>

表示线性回归最简单的形式是一条直线：

```plaintext
y = mx + b
```

其中：

- `y` 是预测值（输出）
- `m` 是直线的斜率（系数）
- `x` 是输入特征
- `b` 是 y 轴截距

线性回归的目标是找到一条最佳拟合直线，使预测值与数据集中的实际值之间的差异最小。当然，这非常简单：它只是一条区分两个类别的直线；但如果增加更多维度，这条直线就会变得更加复杂：

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *网络安全中的用例：* 线性回归本身较少用于核心安全任务（这类任务通常是分类），但可用于预测数值结果。例如，可以根据历史数据，使用线性回归来**预测网络流量**或**估算某一时间段内的攻击次数**。给定特定的系统指标，它也可以预测风险评分或攻击被检测到前的预计时间。在实践中，分类算法（如 logistic regression 或树模型）更常用于检测入侵或恶意软件，但线性回归是基础方法，可用于面向回归的分析。

#### **线性回归的主要特征：**

-   **问题类型：** 回归（预测连续值）。除非对输出应用阈值，否则不适合直接用于分类。

-   **可解释性：** 高——系数易于解释，能够体现每个特征的线性影响。

-   **优点：** 简单且快速；是回归任务的良好基线；当真实关系近似线性时，效果良好。

-   **局限性：** 无法捕捉复杂或非线性关系（除非手动进行特征工程）；当关系呈非线性时容易欠拟合；对异常值敏感，异常值可能会使结果发生偏差。

-   **寻找最佳拟合：** 要找到区分可能类别的最佳拟合线，我们使用一种称为**普通最小二乘法（OLS）**的方法。该方法会最小化观测值与线性模型预测值之间差值的平方和。

<details>
<summary>示例 -- 在入侵数据集中预测连接持续时间（回归）
</summary>
下面演示如何使用 NSL-KDD 网络安全数据集进行线性回归。我们将其视为回归问题，根据其他特征预测网络连接的 `duration`。（实际上，`duration` 是 NSL-KDD 的一个特征；这里仅用它来演示回归。）我们加载数据集，对其进行预处理（对类别特征进行编码），训练线性回归模型，并在测试集上评估均方误差（MSE）和 R² 分数。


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

在此示例中，线性回归模型尝试根据其他网络特征预测连接的 `duration`。我们使用均方误差（MSE）和 R² 衡量性能。R² 接近 1.0 表示模型能够解释 `duration` 的大部分方差，而 R² 较低或为负则表示拟合效果不佳。（如果这里的 R² 较低，不必感到意外——根据给定特征预测 `duration` 可能很困难；如果模式较复杂，线性回归可能无法捕捉到这些模式。）
</details>

### Logistic Regression

Logistic regression 是一种**分类**算法，用于对某个实例属于特定类别（通常是“正”类）的概率进行建模。尽管名称中有 regression，*logistic* regression 用于离散结果（而线性回归用于连续结果）。它尤其适用于**二元分类**（两个类别，例如恶意与良性），但也可以扩展到多类别问题（使用 softmax 或 one-vs-rest 方法）。<sup>[[3]](#references)</sup>

Logistic regression 使用 logistic 函数（也称为 sigmoid 函数）将预测值映射为概率。请注意，sigmoid 函数的取值范围为 0 到 1，并会根据分类需求沿 S 形曲线增长，因此适用于二元分类任务。因此，每个输入的每个特征都会乘以其对应的权重，然后将结果传入 sigmoid 函数以生成概率：

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

其中：

- `p(y=1|x)` 表示给定输入 `x` 时，输出 `y` 为 1 的概率
- `e` 是自然对数的底数
- `z` 是输入特征的线性组合，通常表示为 `z = w1*x1 + w2*x2 + ... + wn*xn + b`。请注意，在最简单的形式中它仍是一条直线；在更复杂的情况下，它会变成具有多个维度（每个特征对应一个维度）的超平面。

> [!TIP]
> *网络安全中的应用场景：* 由于许多安全问题本质上都是是/否判断，逻辑回归被广泛使用。例如，入侵检测系统可以利用逻辑回归，根据网络连接的特征判断其是否属于攻击。在 phishing 检测中，逻辑回归可以将网站的特征（URL 长度、是否包含“@”符号等）组合起来，计算其属于 phishing 的概率。早期一代的垃圾邮件过滤器曾使用逻辑回归；如今，它仍是许多分类任务的强有力基线。

#### 用于非二分类的逻辑回归

逻辑回归专为二分类设计，但可以通过**一对多**（OvR）或**softmax 回归**等技术扩展，以处理多分类问题。在 OvR 中，会为每个类别分别训练一个逻辑回归模型，将该类别视为正类，并将其他所有类别视为负类。最终选择预测概率最高的类别作为预测结果。softmax 回归通过对输出层应用 softmax 函数，将逻辑回归推广到多个类别，并生成所有类别上的概率分布。

#### **逻辑回归的关键特征：**

-   **问题类型：** 分类（通常为二分类）。它预测正类的概率。

-   **可解释性：** 高——与线性回归类似，特征系数可以表明每个特征如何影响结果的对数优势。对于安全领域而言，这种透明性通常很有价值，因为它能帮助理解哪些因素导致了告警。

-   **优点：** 训练简单且快速；当特征与结果的对数优势呈线性关系时，效果良好。输出概率，因此可以用于风险评分。经过适当的正则化后，它具有良好的泛化能力，并且比普通线性回归更能处理多重共线性。

-   **局限性：** 假设特征空间中的决策边界是线性的（如果真实边界复杂或非线性，则效果不佳）。如果交互作用或非线性效应至关重要，它可能表现不佳，除非手动添加多项式特征或交互特征。此外，如果类别无法通过特征的线性组合轻易分开，逻辑回归的效果也会较差。


<details>
<summary>示例 -- 使用逻辑回归检测 phishing 网站：</summary>

我们将使用**Phishing Websites Dataset**（来自 UCI repository），其中包含提取的网站特征（例如 URL 是否包含 IP 地址、域名的年龄、HTML 中是否存在可疑元素等），以及用于标记网站属于 phishing 还是合法网站的标签。<sup>[[4]](#references)</sup> 我们训练一个逻辑回归模型来分类网站，然后在测试集划分上评估其准确率、精确率、召回率、F1 分数和 ROC AUC。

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

在这个 phishing detection 示例中，逻辑回归会为每个网站生成一个属于 phishing 的概率。通过评估准确率、精确率、召回率和 F1，我们可以了解模型的表现。例如，高召回率意味着它能捕获大多数 phishing 网站（这对安全至关重要，可尽量减少漏掉的攻击），而高精确率意味着误报较少（这有助于避免分析人员疲劳）。ROC AUC（ROC 曲线下面积）提供了一个不受阈值影响的性能衡量指标（1.0 为理想值，0.5 则不优于随机猜测）。逻辑回归通常能很好地完成这类任务，但如果 phishing 网站与合法网站之间的决策边界很复杂，则可能需要更强大的非线性模型。

</details>

### 决策树

决策树是一种用途广泛的**监督学习算法**，可用于分类和回归任务。它会根据数据特征学习一个层级式的树状决策模型。树中的每个内部节点表示对某个特征进行测试，每条分支表示该测试的一种结果，每个叶节点则表示预测的类别（用于分类）或数值（用于回归）。<sup>[[5]](#references)</sup>

要构建决策树，CART（分类与回归树）等算法会使用**基尼不纯度**或**信息增益（熵）**等指标，在每一步选择最佳特征和阈值来划分数据。每次划分的目标都是对数据进行分区，以提高结果子集中的目标变量同质性（对于分类，每个节点都力求尽可能纯，即主要包含单一类别）。

决策树**可解释性很强**——人们可以沿着从根节点到叶节点的路径，理解预测背后的逻辑（例如，*“如果 `service = telnet`，并且 `src_bytes > 1000`，并且 `failed_logins > 3`，那么将其分类为攻击”*）。这对于网络安全领域解释某个警报为何触发很有价值。决策树可以自然地处理数值型和类别型数据，且所需的预处理很少（例如，无需进行特征缩放）。

然而，单棵决策树很容易对训练数据过拟合，尤其是在树生长得很深（包含许多分裂）时。通常会使用剪枝等技术（限制树的深度，或要求每个叶节点至少包含一定数量的样本）来防止过拟合。

决策树有 3 个主要组成部分：
- **根节点**：树的顶部节点，代表整个数据集。
- **内部节点**：代表特征以及基于这些特征做出的决策的节点。
- **叶节点**：代表最终结果或预测的节点。

一棵树最终可能看起来像这样：

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *网络安全中的用例：* 决策树已用于入侵检测系统，以推导用于识别攻击的 **规则**。例如，早期基于 ID3/C4.5 的 IDS 会生成易于理解的规则，用于区分正常流量与恶意流量。它们还用于恶意软件分析，根据文件属性（文件大小、节熵、API 调用等）判断文件是否具有恶意。决策树清晰易懂，因此在需要透明度时很有用——分析人员可以检查树结构，验证检测逻辑。

#### **决策树的主要特征：**

-   **问题类型：** 分类和回归均适用。常用于区分攻击流量与正常流量等分类任务。

-   **可解释性：** 非常高——模型的决策可以可视化，并理解为一组 if-then 规则。这是在安全领域中建立信任并验证模型行为的一大优势。

-   **优点：** 能够捕捉特征之间的非线性关系和交互（每次分裂都可以视为一种交互）。无需对特征进行缩放，也无需对分类变量进行独热编码——决策树可以原生处理这些变量。推理速度快（预测只需沿着树中的路径进行）。

-   **局限性：** 如果不加以控制，容易过拟合（深树可能会记住训练集）。它们也可能不稳定——数据的细微变化就可能导致树结构不同。作为单一模型，其准确率可能不及更先进的方法（随机森林等集成方法通常能通过降低方差取得更好的表现）。

-   **寻找最佳分裂：**
  - **基尼不纯度**：用于衡量节点的不纯度。基尼不纯度越低，分裂效果越好。公式如下：】【。
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  其中，`p_i` 是类别 `i` 中实例所占的比例。
  
  - **熵**：衡量数据集中的不确定性。熵越低，表示划分效果越好。公式为：

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  其中 `p_i` 是类别 `i` 中样本所占的比例。
  
  - **信息增益**：划分后熵或基尼不纯度的减少量。信息增益越高，划分效果越好。其计算方式如下：

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

此外，满足以下条件时会结束树的生长：
- 节点中的所有实例都属于同一类别。这可能导致过拟合。
- 达到树的最大深度（硬编码）。这是防止过拟合的一种方法。
- 节点中的实例数量低于某个阈值。这也是防止过拟合的一种方法。
- 进一步划分所带来的信息增益低于某个阈值。这也是防止过拟合的一种方法。

<details>
<summary>示例 -- 用于入侵检测的决策树：</summary>
我们将在 NSL-KDD 数据集上训练一棵决策树，将网络连接分类为*正常*或*攻击*。NSL-KDD 是经典 KDD Cup 1999 数据集的改进版本，包含协议类型、服务、持续时间、失败登录次数等特征，以及用于标注攻击类型或“正常”的标签。我们会将所有攻击类型映射到“异常”类别（二分类：正常与异常）。训练完成后，我们将评估这棵树在测试集上的表现。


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

在这个决策树示例中，我们将树的深度限制为 10，以避免严重过拟合（`max_depth=10` 参数）。这些指标展示了决策树区分正常流量与攻击流量的能力。较高的召回率意味着它能捕获大多数攻击（这对 IDS 很重要），而较高的精确率意味着误报较少。决策树在结构化数据上通常能取得不错的准确率，但单棵树可能无法达到最佳性能。尽管如此，模型的*可解释性*是一大优势——我们可以检查树的划分，例如了解哪些特征（如 `service`、`src_bytes` 等）对将连接标记为恶意影响最大。

</details>

### 随机森林

随机森林是一种**集成学习**方法，在决策树的基础上进一步提升性能。随机森林会训练多棵决策树（因此称为“森林”），并结合它们的输出得出最终预测（对于分类任务，通常采用多数投票）。随机森林的两个主要思想是**装袋法**（bootstrap aggregating）和**特征随机性**：

-   **装袋法：** 每棵树都使用从训练数据中随机抽取的自助样本（有放回抽样）进行训练。这使各棵树之间产生差异。

-   **特征随机性：** 在树的每次划分中，都会随机选取一部分特征用于划分（而不是使用全部特征）。这会进一步降低树之间的相关性。

通过对多棵树的结果取平均，随机森林降低了单棵决策树可能存在的方差。简单来说，单棵树可能过拟合或预测不稳定，但大量具有差异的树共同投票能够平滑这些误差。因此，与单棵决策树相比，随机森林通常具有**更高的准确率**和更好的泛化能力。此外，随机森林还可以估算特征重要性（通过考察每个特征划分平均降低了多少不纯度）。

随机森林已成为**网络安全领域的常用工具**，适用于入侵检测、恶意软件分类和垃圾邮件检测等任务。它通常无需大量调参就能取得良好效果，也能处理大量特征。例如，在入侵检测中，随机森林可能比单棵决策树表现更好，能够捕获更隐蔽的攻击模式，同时减少误报。研究表明，在 NSL-KDD 和 UNSW-NB15 等数据集的攻击分类任务中，随机森林的表现优于其他算法。<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **随机森林的主要特征：**

-   **问题类型：** 主要用于分类（也用于回归）。非常适合处理安全日志中常见的高维结构化数据。

-   **可解释性：** 低于单棵决策树——无法轻易地同时可视化或解释数百棵树。不过，特征重要性分数可以帮助了解哪些属性影响最大。

-   **优点：** 由于集成效应，准确率通常高于单棵树模型。抗过拟合能力强——即使单棵树过拟合，集成模型的泛化能力也更好。可处理数值型和类别型特征，并能在一定程度上处理缺失数据；对异常值也相对稳健。

-   **局限性：** 模型可能很大（包含许多树，而且每棵树都可能很深）。预测速度比单棵树慢（因为需要汇总多棵树的结果）。可解释性较差——虽然可以了解重要特征，但难以像简单规则那样追踪具体逻辑。如果数据集维度极高且稀疏，训练非常大的随机森林可能会消耗大量计算资源。

-   **训练过程：**
  1. **自助采样**：从训练数据中随机进行有放回抽样，创建多个子集（自助样本）。
  2. **构建决策树**：针对每个自助样本，在每次划分时使用随机选取的特征子集来构建决策树。这使各棵树之间产生差异。
  3. **汇总**：对于分类任务，最终预测通过对所有树的预测结果进行多数投票得出。对于回归任务，最终预测是所有树预测结果的平均值。

<details>
<summary>示例 -- 用于入侵检测的随机森林（NSL-KDD）：</summary>
我们将使用相同的 NSL-KDD 数据集（标签为正常或异常的二分类），并训练一个随机森林分类器。得益于集成平均降低方差，我们预计随机森林的表现不逊于单棵决策树，甚至更好。我们将使用相同的指标对其进行评估。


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

随机森林通常在这项入侵检测任务中表现出色。与单棵决策树相比，我们可能会观察到 F1 或 AUC 等指标有所提升，尤其是召回率或精确率，具体取决于数据。这与以下观点一致：*"Random Forest (RF) 是一种集成分类器，与其他传统分类器相比，在有效分类攻击方面表现良好。"*.<sup>[[6]](#references)</sup> 在安全运营场景中，随机森林模型可能更可靠地标记攻击，同时减少误报，这得益于对众多决策规则取平均。森林模型的特征重要性可以告诉我们哪些网络特征最能表明攻击（例如，某些网络服务或异常的数据包计数）。

</details>

### 支持向量机 (SVM)

支持向量机是功能强大的监督学习模型，主要用于分类（也可用于回归，即 SVR）。SVM 尝试寻找能够最大化两个类别之间间隔的**最优分离超平面**。只有一部分训练点（最靠近边界的“支持向量”）决定了该超平面的位置。通过最大化间隔（支持向量与超平面之间的距离），SVM 往往能实现良好的泛化能力。<sup>[[8]](#references)</sup>

SVM 的强大之处主要在于它能够使用**核函数**处理非线性关系。数据可以被隐式转换到更高维的特征空间，在该空间中可能存在一个线性分隔面。常见的核包括多项式核、径向基函数 (RBF) 核和 sigmoid 核。例如，如果网络流量类别在原始特征空间中无法线性分离，RBF 核可以将它们映射到更高维空间，使 SVM 能够找到线性分界（这对应于原始空间中的非线性边界）。核函数的选择灵活多样，使 SVM 能够应对各种问题。

SVM 在高维特征空间（如文本数据或恶意软件操作码序列）以及特征数量相对于样本数量较多的情况下表现出色。2000 年代，SVM 曾广泛用于许多早期网络安全应用，例如恶意软件分类和基于异常的入侵检测，并且通常展现出较高的准确率。

然而，SVM 不容易扩展到非常大的数据集（训练复杂度随样本数量呈超线性增长，而且由于可能需要存储许多支持向量，内存用量可能很高）。在实际应用中，对于拥有数百万条记录的网络入侵检测任务，如果不仔细进行子采样或使用近似方法，SVM 可能会过于缓慢。

#### **SVM 的主要特征：**

-   **问题类型：**分类（二分类或通过 one-vs-one/one-vs-rest 实现多分类）以及回归变体。常用于具有明显间隔分离的二分类问题。

-   **可解释性：**中等 —— SVM 的可解释性不如决策树或逻辑回归。虽然可以识别哪些数据点是支持向量，并大致了解哪些特征可能具有影响力（在线性核的情况下，可通过权重判断），但在实践中，SVM（尤其是使用非线性核时）通常被视为黑盒分类器。

-   **优点：**在高维空间中效果良好；可通过核技巧建模复杂的决策边界；如果间隔最大化，则能有效防止过拟合（尤其是在正则化参数 C 设置适当时）；即使类别之间没有较大间隔，也能很好地工作（找到折中的最佳边界）。

-   **局限性：****计算开销大**，不适用于大型数据集（随着数据增长，训练和预测的扩展性都较差）。需要仔细调整核函数和正则化参数（C、核类型、RBF 的 gamma 等）。不会直接提供概率输出（不过可以使用 Platt scaling 获取概率）。此外，SVM 对核参数的选择可能较为敏感 —— 参数选择不当可能导致欠拟合或过拟合。

*网络安全中的应用场景：*SVM 已用于**恶意软件检测**（例如，根据提取的特征或操作码序列对文件分类）、**网络异常检测**（将流量分类为正常或恶意）以及**网络钓鱼检测**（使用 URL 特征）。例如，SVM 可以使用电子邮件特征（某些关键词的计数、发件人信誉评分等），并将邮件分类为网络钓鱼邮件或合法邮件。SVM 也已用于基于 KDD 等特征集的**入侵检测**，通常以较高的计算开销换取高准确率。

<details>
<summary>示例 -- 用于恶意软件分类的 SVM：</summary>
我们将再次使用网络钓鱼网站数据集，这次采用 SVM。由于 SVM 可能运行较慢，如果需要，我们会使用部分数据进行训练（该数据集约有 11k 个实例，SVM 可以较好地处理）。我们将使用 RBF 核，这是处理非线性数据时常用的选择，并启用概率估计来计算 ROC AUC。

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

SVM 模型会输出一些指标，我们可以将其与同一任务上的逻辑回归进行比较。如果特征能够很好地区分类别，我们可能会发现 SVM 的准确率和 AUC 都很高。反过来，如果数据集噪声较多或类别重叠，SVM 的表现可能不会明显优于逻辑回归。在实践中，当特征与类别之间存在复杂的非线性关系时，SVM 能带来提升——RBF kernel 可以捕捉逻辑回归无法识别的弯曲决策边界。与所有模型一样，需要仔细调整 `C`（正则化）和 kernel 参数（如 RBF 的 `gamma`），以平衡偏差和方差。

</details>

#### 逻辑回归与 SVM 的区别

| 方面 | **逻辑回归** | **支持向量机** |
|---|---|---|
| **目标函数** | 最小化 **log-loss**（交叉熵）。 | 在最小化 **hinge-loss** 的同时最大化 **margin**。 |
| **决策边界** | 找到对 _P(y\|x)_ 进行建模的**最佳拟合超平面**。 | 找到**最大间隔超平面**（与最近点之间间隔最大的超平面）。 |
| **输出** | **概率型**——通过 σ(w·x + b) 给出校准后的类别概率。 | **确定型**——返回类别标签；要获得概率还需要额外处理（例如 Platt scaling）。 |
| **正则化** | L2（默认）或 L1，直接平衡欠拟合与过拟合。 | C 参数用于权衡间隔宽度与误分类；kernel 参数会增加复杂度。 |
| **Kernels / 非线性** | 原生形式是**线性**的；可通过特征工程加入非线性。 | 内置的 **kernel trick**（RBF、poly 等）使其能够在高维空间中建模复杂边界。 |
| **可扩展性** | 以 **O(nd)** 求解凸优化；能够很好地处理非常大的 n。 | 如果没有专用求解器，训练可能需要 **O(n²–n³)** 的内存/时间；不太适合超大的 n。 |
| **可解释性** | **高**——权重可以显示特征的影响；优势比也直观易懂。 | 对非线性 kernels 来说**较低**；支持向量较稀疏，但不易解释。 |
| **对异常值的敏感度** | 使用平滑的 log-loss → 敏感度较低。 | 使用硬间隔时，hinge-loss 可能**容易受到影响**；软间隔（C）可以缓解这一问题。 |
| **典型应用场景** | 信用评分、医疗风险评估、A/B 测试——适用于重视**概率与可解释性**的场景。 | 图像/文本分类、生物信息学——适用于重视**复杂边界**和**高维数据**的场景。 |

* **如果你需要校准后的概率、可解释性，或需要处理超大数据集——选择逻辑回归。**
* **如果你需要一种灵活的模型，能够在无需手动进行特征工程的情况下捕捉非线性关系——选择 SVM（使用 kernels）。**
* 两者都优化凸目标，因此都能保证找到**全局最小值**；但 SVM 的 kernels 会增加超参数和计算成本。

### 朴素贝叶斯

朴素贝叶斯是一类**概率分类器**，其基础是应用贝叶斯定理，并对特征之间作出强独立性假设。尽管这一假设看起来很“朴素”，朴素贝叶斯在某些应用中往往表现出人意料地好，尤其是涉及文本或分类数据的应用，例如垃圾邮件检测。<sup>[[9]](#references)</sup>


#### 贝叶斯定理

贝叶斯定理是朴素贝叶斯分类器的基础。它将随机事件的条件概率与边缘概率联系起来。公式如下：

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

其中：
- `P(A|B)` 是给定特征 `B` 时类别 `A` 的后验概率。
- `P(B|A)` 是给定类别 `A` 时特征 `B` 的似然。
- `P(A)` 是类别 `A` 的先验概率。
- `P(B)` 是特征 `B` 的先验概率。

例如，如果我们想判断一段文本是由儿童还是成人写的，可以使用文本中的词语作为特征。根据一些初始数据，Naive Bayes 分类器会预先计算每个词属于各个潜在类别（儿童或成人）的概率。给定一段新文本后，它会根据文本中的词语计算各个潜在类别的概率，并选择概率最高的类别。

从这个例子可以看出，Naive Bayes 分类器非常简单且快速，但它假设特征彼此独立，而现实世界的数据并不总是如此。


#### Naive Bayes 分类器的类型

根据数据类型和特征分布，Naive Bayes 分类器有多种类型：
- **Gaussian Naive Bayes**：假设特征服从 Gaussian（正态）分布。适用于连续数据。
- **Multinomial Naive Bayes**：假设特征服从多项式分布。适用于离散数据，例如文本分类中的词频。
- **Bernoulli Naive Bayes**：假设特征为二进制值（0 或 1）。适用于二进制数据，例如文本分类中词语是否出现。
- **Categorical Naive Bayes**：假设特征是类别变量。适用于类别数据，例如根据水果的颜色和形状对水果进行分类。


#### **Naive Bayes 的关键特征：**

-   **问题类型：** 分类（二分类或多分类）。常用于网络安全中的文本分类任务（spam、phishing 等）。

-   **可解释性：** 中等——它不像决策树那样直观易懂，但可以检查模型学到的概率（例如，哪些词最可能出现在 spam 邮件中，而不是正常邮件中）。如果需要，也可以理解模型的形式（给定类别时各个特征的概率）。

-   **优点：** 训练和预测**非常快速**，即使面对大型数据集也是如此（复杂度与实例数 * 特征数成线性关系）。要可靠地估算概率所需的数据量相对较少，尤其是在使用适当平滑处理的情况下。它作为基线模型的准确度往往出人意料地高，特别是在各个特征能独立地为类别判断提供证据时。适用于高维数据（例如文本中的数千个特征）。除了设置平滑参数外，无需复杂调优。

-   **局限性：** 如果特征高度相关，独立性假设会限制准确度。例如，在网络数据中，`src_bytes` 和 `dst_bytes` 等特征可能相关；Naive Bayes 无法捕捉这种交互关系。随着数据量变得非常大，更具表达能力的模型（如集成模型或神经网络）可以通过学习特征依赖关系超越 NB。此外，如果识别攻击需要结合特定特征，而不是分别依赖各个特征，NB 的表现就会不佳。

> [!TIP]
> *网络安全中的用例：* 经典用途是**垃圾邮件检测**——早期的垃圾邮件过滤器以 Naive Bayes 为核心，通过某些 token（词语、短语、IP 地址）的频率计算邮件属于垃圾邮件的概率。它也用于**phishing 邮件检测**和**URL 分类**，其中某些关键词或特征（例如 URL 中的“login.php”，或 URL 路径中的 `@`）会影响 phishing 的概率。在 malware 分析中，可以使用 Naive Bayes 分类器，根据软件中是否存在某些 API 调用或权限来预测其是否为 malware。尽管更先进的算法往往表现更好，但 Naive Bayes 仍因其速度和简单性而适合作为基线模型。

<details>
<summary>示例 -- 使用 Naive Bayes 检测 Phishing：</summary>
为了演示 Naive Bayes，我们将在 NSL-KDD 入侵数据集（二进制标签）上使用 Gaussian Naive Bayes。Gaussian NB 会将每个特征视为在每个类别中都服从正态分布。这并非理想选择，因为许多网络特征都是离散的或高度偏斜的，但它展示了如何将 NB 应用于连续特征数据。我们也可以在二进制特征数据集（例如一组已触发的警报）上选择 Bernoulli NB，但为了保持连贯性，这里仍使用 NSL-KDD。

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

这段代码训练一个 Naive Bayes 分类器来检测攻击。Naive Bayes 会根据训练数据计算诸如 `P(service=http | Attack)` 和 `P(Service=http | Normal)` 这样的概率，并假设特征之间相互独立。然后，它会根据观察到的特征，使用这些概率将新连接分类为正常或攻击。由于特征独立性这一假设并不成立，NB 在 NSL-KDD 上的性能可能不如更先进的模型，但通常表现尚可，而且速度极快。在实时电子邮件过滤或 URL 初步分流等场景中，Naive Bayes 模型可以快速标记明显的恶意情况，同时只需消耗很少的资源。

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors 是最简单的机器学习算法之一。它是一种**非参数、基于实例**的方法，根据与训练集样例的相似性进行预测。其分类思路是：对一个新的数据点进行分类时，找到训练数据中距离它最近的 **k** 个点（即它的“最近邻”），并将这些邻居中占多数的类别分配给它。“距离”由距离度量定义，数值数据通常使用欧几里得距离（对于不同类型的特征或问题，也可以使用其他距离度量）。<sup>[[10]](#references)</sup>

K-NN *无需显式训练*——“训练”阶段只是存储数据集。所有计算都发生在查询（预测）阶段：算法必须计算查询点与所有训练点之间的距离，以找到最近的点。因此，预测时间会随训练样本数量**线性增长**，这对于大型数据集来说可能代价高昂。因此，k-NN 最适合较小的数据集，或可以用内存和速度换取简单性的场景。

尽管很简单，k-NN 仍能建模非常复杂的决策边界（因为实际上，决策边界可以是由样例分布决定的任意形状）。当决策边界非常不规则且数据量充足时，它往往表现良好——本质上就是让数据“自己说话”。但是，在高维空间中，距离度量可能会失去意义（维度灾难），如果样本数量不够庞大，该方法就可能难以奏效。

*网络安全中的用例：* k-NN 已被用于异常检测——例如，如果某个网络事件的大多数最近邻（之前发生的事件）都是恶意的，入侵检测系统就可以将该事件标记为恶意。如果正常流量形成聚类，而攻击属于离群点，那么 K-NN 方法（k=1 或较小的 k）本质上就是一种**最近邻异常检测**。K-NN 也被用于通过二进制特征向量对 malware 家族进行分类：如果一个新文件在特征空间中与某个已知 malware 家族的样本非常接近，就可以将其分类到该家族。实际应用中，k-NN 不如可扩展性更好的算法常见，但它概念直观，有时会被用作基线，或用于小规模问题。

#### **k-NN 的主要特征：**

-   **问题类型：**分类（也有回归变体）。它是一种*惰性学习*方法——不会显式拟合模型。

-   **可解释性：**低到中等——没有全局模型或简洁的解释，但可以通过查看影响决策的最近邻来解释结果（例如，“这个网络流被分类为恶意，因为它与这 3 个已知的恶意网络流相似”）。因此，解释可以基于样例。

-   **优点：**实现和理解都非常简单。不对数据分布作任何假设（非参数）。可以自然地处理多分类问题。从某种意义上说，它具有**自适应性**，因为决策边界可以非常复杂，并由数据分布决定。

-   **局限性：**大型数据集上的预测可能很慢（必须计算大量距离）。占用内存较多——它会存储全部训练数据。在高维特征空间中，性能会下降，因为所有点往往变得几乎等距（使“最近”这一概念不再那么有意义）。需要恰当选择 *k*（邻居数量）——k 太小可能会受噪声影响，k 太大则可能纳入其他类别中的无关点。此外，特征应进行适当缩放，因为距离计算对尺度很敏感。

<details>
<summary>示例 -- 使用 k-NN 进行 Phishing Detection：</summary>

我们仍将使用 NSL-KDD（二元分类）。由于 k-NN 的计算开销较大，我们会使用训练数据的一个子集，以便在本演示中控制计算量。比如，我们从完整的 125k 个样本中选取 20,000 个训练样本，并使用 k=5 个邻居。训练后（实际上只是存储数据），我们将在测试集上进行评估。我们还会对特征进行缩放，以便计算距离时不会有单个特征因尺度问题而占据主导地位。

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

k-NN 模型会查看训练集子集中距离最近的 5 个连接，并据此对一个连接进行分类。例如，如果其中 4 个邻居是攻击（异常），1 个是正常连接，那么这个新连接就会被分类为攻击。它的性能可能还不错，不过通常不如在相同数据上经过良好调优的 Random Forest 或 SVM。但当类别分布非常不规则且复杂时，k-NN 有时会表现出色——它实际上使用的是基于记忆的查找。在网络安全中，k-NN（k=1 或较小的 k）可用于通过示例检测已知攻击模式，也可以作为更复杂系统的组成部分（例如，先进行聚类，再根据簇成员关系进行分类）。
</details>

### 梯度提升机（例如 XGBoost）

梯度提升机是处理结构化数据时最强大的算法之一。**梯度提升**是指按顺序构建弱学习器（通常是决策树）集成的一种技术，其中每个新模型都会修正前一个集成模型的错误。与并行构建树并对结果取平均的 bagging（Random Forests）不同，boosting 会*逐棵*构建决策树，每棵树都更关注之前的树预测错误的实例。<sup>[[11]](#references)</sup>

近年来最受欢迎的实现包括 **XGBoost**、**LightGBM** 和 **CatBoost**，它们都是梯度提升决策树（GBDT）库。这些库在机器学习竞赛和应用中取得了极大成功，通常能在**表格数据集上达到最先进的性能**。在网络安全领域，研究人员和从业者使用梯度提升树执行诸如**恶意软件检测**（使用从文件或运行时行为中提取的特征）和**网络入侵检测**等任务。例如，梯度提升模型可以将许多弱规则（决策树）组合起来，例如“如果 SYN 数据包很多且端口异常 -> 可能是扫描”，从而构建一个强大的综合检测器，以识别许多细微模式。

为什么提升树如此有效？序列中的每棵树都是针对当前集成模型预测的*残差错误*（梯度）进行训练的。这样，模型就能逐步**“提升”**自身较弱的部分。以决策树作为基学习器，意味着最终模型可以捕捉复杂的交互关系和非线性关系。此外，boosting 本身具备某种内置正则化：通过添加许多小树（并使用学习率缩放它们的贡献），只要选择合适的参数，模型通常就能很好地泛化，而不会严重过拟合。

#### **梯度提升的主要特点：**

-   **问题类型：** 主要用于分类和回归。在安全领域，通常用于分类（例如，对连接或文件进行二元分类）。它支持二分类、多分类（使用适当的损失函数），甚至排序问题。

-   **可解释性：** 低到中等。虽然单棵提升树规模不大，但完整模型可能包含数百棵树，整体上难以由人直接理解。不过，与 Random Forest 类似，它可以提供特征重要性分数；还可以使用 SHAP（SHapley Additive exPlanations）等工具，在一定程度上解释单次预测。

-   **优点：** 通常是结构化/表格数据上**表现最佳**的算法。能够检测复杂模式和交互关系。提供许多可调参数（树的数量、树的深度、学习率、正则化项），可用于定制模型复杂度并防止过拟合。现代实现经过速度优化（例如，XGBoost 使用二阶梯度信息和高效的数据结构）。结合适当的损失函数或调整样本权重时，往往能更好地处理类别不平衡。

-   **局限性：** 相比简单模型，调优更复杂；如果树较深或树的数量较多，训练可能会比较慢（不过，在相同数据上，它通常仍比训练规模相当的深度神经网络快）。如果调优不当，模型可能会过拟合（例如，使用过多深树且正则化不足）。由于超参数较多，要有效使用梯度提升可能需要更多专业知识或试验。此外，与基于树的方法类似，它在处理非常稀疏的高维数据时，效率不如线性模型或 Naive Bayes（不过仍可用于文本分类等场景，只是如果不进行特征工程，通常不会是首选）。

> [!TIP]
> *网络安全中的用例：* 几乎所有可以使用决策树或随机森林的场景，都可以尝试梯度提升模型来获得更高的准确率。例如，**Microsoft 的恶意软件检测**竞赛中，大量使用了基于二进制文件工程特征的 XGBoost。**网络入侵检测**研究经常报告 GBDT 取得了最佳结果（例如，在 CIC-IDS2017 或 UNSW-NB15 数据集上使用 XGBoost）。这些模型可以接收各种特征（协议类型、特定事件的发生频率、流量的统计特征等），并将它们组合起来检测威胁。在 phishing 检测中，梯度提升可以组合 URL 的词法特征、域名信誉特征和页面内容特征，以达到非常高的准确率。集成方法有助于覆盖数据中的许多边缘情况和细微特征。

<details>
<summary>示例 -- 使用 XGBoost 进行 Phishing 检测：</summary>
我们将在 phishing 数据集上使用梯度提升分类器。为保持简单且独立，我们将使用 `sklearn.ensemble.GradientBoostingClassifier`（它的实现较慢，但简单直接）。通常，人们会使用 `xgboost` 或 `lightgbm` 库来获得更好的性能和更多功能。我们将训练模型，并像之前一样对其进行评估。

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

梯度提升模型很可能在这个钓鱼数据集上取得很高的准确率和 AUC（文献显示，经过适当调优，这类模型在此类数据上的准确率通常可超过 95%。这说明了为什么 GBDT 被认为是*"表格数据集上的最先进模型"*——它们往往能通过捕捉复杂模式，胜过更简单的算法。<sup>[[11]](#references)</sup> 在网络安全场景中，这意味着能够发现更多钓鱼网站或攻击，减少漏报。当然，必须谨慎防止过拟合——在开发此类模型以供部署时，我们通常会使用交叉验证等技术，并监控模型在验证集上的表现。

</details>

### 组合模型：集成学习与堆叠

集成学习是一种通过**组合多个模型**来提升整体性能的策略。我们已经看过具体的集成方法：随机森林（通过 bagging 集成决策树）和梯度提升（通过顺序 boosting 集成决策树）。但也可以通过其他方式构建集成模型，例如**投票集成**或**堆叠泛化（stacking）**。其核心思想是，不同模型可能会捕捉到不同的模式，或存在不同的弱点；通过组合它们，我们可以**利用一个模型的优势来弥补另一个模型的错误**。<sup>[[12]](#references)</sup>

-   **投票集成：**在简单的投票分类器中，我们训练多个不同的模型（例如逻辑回归、决策树和 SVM），让它们对最终预测进行投票（分类时采用多数投票）。如果对投票赋予不同权重（例如，给准确率更高的模型更高权重），这就是加权投票方案。当各个模型本身表现尚可且相互独立时，这通常能提升性能——集成模型可以降低单个模型出错的风险，因为其他模型可能会纠正它的错误。这就像由一组专家共同给出意见，而不是只听取一个人的看法。

-   **堆叠（堆叠集成）：**堆叠更进一步。它不采用简单投票，而是训练一个**元模型**来**学习如何最佳地组合各个基础模型的预测结果**。例如，你可以训练 3 个不同的分类器（基础学习器），然后将它们的输出（或概率）作为特征输入元分类器（通常是逻辑回归等简单模型），由它学习最佳的融合方式。为避免过拟合，元模型会在验证集上训练，或通过交叉验证进行训练。与简单投票相比，堆叠通常表现更好，因为它能学习到*在不同情况下应该更信任哪些模型*。在网络安全领域，一个模型可能更擅长发现网络扫描，另一个则更擅长发现恶意软件信标通信；堆叠模型可以学习如何恰当地依赖各个模型。

无论采用投票还是堆叠，集成模型通常都能**提高准确率**和稳健性。缺点是复杂度会增加，有时可解释性也会降低（不过，有些集成方法仍能提供一定的洞见，例如对决策树取平均，并查看特征重要性）。在实际应用中，如果运营限制允许，使用集成模型可以提高检测率。许多网络安全挑战赛（以及 Kaggle 竞赛）的优胜方案都会使用集成技术，以榨取最后一点性能提升。

<details>
<summary>示例 -- 用于钓鱼检测的投票集成：</summary>
为说明模型堆叠，我们来结合前面讨论过的几种模型，并在钓鱼数据集上进行应用。我们将使用逻辑回归、决策树和 k-NN 作为基础学习器，并使用随机森林作为元学习器来整合它们的预测结果。元学习器将在基础学习器的输出上进行训练（使用训练集上的交叉验证）。我们预计，堆叠模型的表现会与各个单独模型相当，或略胜一筹。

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
堆叠集成利用了各个基模型的互补优势。例如，logistic regression 可能擅长处理数据的线性部分，decision tree 可能捕捉特定的规则式交互，而 k-NN 可能在特征空间的局部邻域中表现出色。元模型（这里使用 random forest）可以学习如何对这些输入赋予权重。最终指标通常会有所提升（即使提升幅度很小），优于任何单个模型的指标。在我们的 phishing 示例中，如果 logistic 单独使用时的 F1 为 0.95，而 tree 为 0.94，那么堆叠模型可能达到 0.96，因为它能弥补各个模型出错的部分。

此类集成方法体现了这样一条原则：*"组合多个模型通常能带来更好的泛化能力"*。<sup>[[12]](#references)</sup> 在网络安全领域，可以部署多个检测引擎（一个可能基于规则，一个使用机器学习，另一个基于异常检测），再由一个层来汇总它们发出的告警——这实际上是一种集成形式——从而以更高的置信度做出最终决策。部署此类系统时，必须考虑其额外复杂性，并确保集成系统不会变得过于难以管理或解释。但从准确率的角度来看，集成方法和 stacking 是提升模型性能的有力工具。

</details>

[deep-learning 页面](AI-Deep-Learning.md)中介绍的神经网络方法，在数据集和计算预算足以支撑额外复杂性时，可以与这些经典模型互补，用于入侵检测。<sup>[[13]](#references)</sup>

## References

- [1] [网络安全中的 AI 和机器学习 - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [线性回归详解 - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - “使用机器学习和多个数据集进行 phishing 攻击及网站分类（比较分析）”](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - “使用带有信息增益的 Random Forest Classifier 检测拒绝服务攻击”](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - “使用基于 Gini 不纯度的加权 Random Forest（GIWRF）特征选择技术对入侵检测系统机器学习模型的性能分析”](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [什么是 Support Vector Machine？ - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayes 垃圾邮件过滤 - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [什么是 k-Nearest Neighbors（KNN）？ - IBM](https://www.ibm.com/think/topics/knn)
- [11] [揭秘 GBDT：LightGBM、XGBoost 和 CatBoost 的工作原理 - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [集成学习：结合优势以提升模型性能 - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [深度学习如何增强入侵检测系统](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
