# Supervised Learning Algorithms

{{#include ../banners/hacktricks-training.md}}

## Basic Information

Supervised learning은 레이블이 지정된 데이터를 사용해 새로운 미관측 입력에 대한 예측을 수행할 수 있는 모델을 학습시킵니다. 사이버 보안에서 supervised machine learning은 침입 탐지(네트워크 트래픽을 *정상* 또는 *공격*으로 분류), malware 탐지(악성 소프트웨어와 정상 소프트웨어 구분), phishing 탐지(사기성 웹사이트 또는 이메일 식별), spam 필터링 등 다양한 작업에 널리 활용됩니다.<sup>[[1]](#references)</sup> 각 알고리즘은 저마다 강점이 있으며, 서로 다른 유형의 문제(분류 또는 회귀)에 적합합니다. 아래에서는 주요 supervised learning 알고리즘을 살펴보고, 작동 방식을 설명하며, 실제 사이버 보안 데이터셋을 사용한 예제를 보여줍니다. 또한 모델을 결합하는 방법(ensemble learning)이 예측 성능을 향상시키는 경우가 많다는 점도 다룹니다.

## Algorithms

-   **Linear Regression:** 데이터에 선형 방정식을 맞춰 수치 결과를 예측하는 기본 회귀 알고리즘입니다.

-   **Logistic Regression:** 이름과 달리 분류 알고리즘이며, logistic 함수를 사용해 이진 결과의 확률을 모델링합니다.

-   **Decision Trees:** 특성을 기준으로 데이터를 분할해 예측을 수행하는 트리 구조의 모델로, 해석이 쉬워 자주 사용됩니다.

-   **Random Forests:** Decision Tree의 ensemble(bagging 방식)로, 정확도를 높이고 overfitting을 줄입니다.

-   **Support Vector Machines (SVM):** 최적의 분리 hyperplane을 찾는 최대 마진 분류기로, 비선형 데이터에 kernel을 사용할 수 있습니다.

-   **Naive Bayes:** 특성 간 독립성을 가정하고 Bayes' theorem을 기반으로 하는 확률적 분류기로, spam 필터링에 널리 사용됩니다.

-   **k-Nearest Neighbors (k-NN):** 가장 가까운 이웃의 다수 클래스에 따라 샘플에 레이블을 지정하는 간단한 "instance-based" 분류기입니다.

-   **Gradient Boosting Machines:** XGBoost, LightGBM 등의 ensemble 모델로, 약한 학습기(일반적으로 Decision Tree)를 순차적으로 추가해 강력한 예측기를 만듭니다.

아래 각 섹션에서는 알고리즘에 대한 설명을 개선해 제공하고, `pandas`와 `scikit-learn` 같은 라이브러리(신경망 예제에는 `PyTorch`)를 사용하는 **Python 코드 예제**를 보여줍니다. 예제에서는 NSL-KDD(침입 탐지용)와 Phishing Websites 데이터셋 등 공개 사이버 보안 데이터셋을 사용하며, 다음과 같이 일관된 구조를 따릅니다.

1.  **데이터셋 로드** (사용 가능한 경우 URL을 통해 다운로드)

2.  **데이터 전처리** (예: 범주형 특성 인코딩, 값 스케일링, 학습/테스트 세트 분할)

3.  **모델 학습** (학습 데이터 사용)

4.  **평가** (테스트 세트에서 정확도, 정밀도, 재현율, F1-score, 분류의 ROC AUC 및 회귀의 평균 제곱 오차 등의 지표 사용)

각 알고리즘을 살펴보겠습니다.

### Linear Regression

Linear regression은 연속적인 수치 값을 예측하는 데 사용되는 **회귀** 알고리즘입니다. 입력 특성(독립 변수)과 출력(종속 변수) 사이에 선형 관계가 있다고 가정합니다. 모델은 특성과 target 간의 관계를 가장 잘 설명하는 직선(또는 고차원 공간의 hyperplane)에 맞추려고 합니다. 일반적으로 예측값과 실제값 간 오차 제곱합을 최소화하여 이를 수행합니다(Ordinary Least Squares 방법).<sup>[[2]](#references)</sup>

Linear regression을 가장 간단하게 표현하는 방법은 직선입니다:

```plaintext
y = mx + b
```

Where:

- `y`는 예측값(출력값)
- `m`은 직선의 기울기(계수)
- `x`는 입력 특성
- `b`는 y절편

선형 회귀의 목표는 데이터셋의 예측값과 실제값 사이의 차이를 최소화하는 최적의 직선을 찾는 것입니다. 물론 이는 매우 단순한 경우로, 두 범주를 구분하는 직선 하나가 됩니다. 하지만 차원이 더 추가되면 직선은 더 복잡해집니다:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *사이버 보안에서의 활용 사례:* 선형 회귀 자체는 핵심 보안 작업(대개 분류 작업)에는 덜 일반적으로 사용되지만, 수치 결과를 예측하는 데 적용할 수 있습니다. 예를 들어 과거 데이터를 바탕으로 **네트워크 트래픽 양을 예측**하거나 **특정 기간의 공격 횟수를 추정**하는 데 선형 회귀를 사용할 수 있습니다. 특정 시스템 지표를 바탕으로 위험 점수나 공격이 탐지될 때까지 걸리는 예상 시간도 예측할 수 있습니다. 실제로 침입이나 malware를 탐지할 때는 분류 알고리즘(logistic regression 또는 trees 등)이 더 자주 사용되지만, 선형 회귀는 기초가 되는 방법이며 회귀 중심 분석에 유용합니다.

#### **선형 회귀의 주요 특성:**

-   **문제 유형:** 회귀(연속값 예측). 출력값에 임계값을 적용하지 않는 한 직접적인 분류에는 적합하지 않습니다.

-   **해석 가능성:** 높음 -- 계수를 간단하게 해석할 수 있으며, 각 feature의 선형 효과를 보여 줍니다.

-   **장점:** 간단하고 빠르며, 회귀 작업의 좋은 기준 모델입니다. 실제 관계가 대략 선형일 때 잘 작동합니다.

-   **한계:** (수동 feature engineering 없이는) 복잡하거나 비선형적인 관계를 포착할 수 없습니다. 관계가 비선형이면 underfitting이 발생하기 쉽고, 결과를 왜곡할 수 있는 outlier에 민감합니다.

-   **최적 적합선 찾기:** 가능한 범주를 구분하는 최적 적합선을 찾기 위해 **Ordinary Least Squares (OLS)**라는 방법을 사용합니다. 이 방법은 관측값과 선형 모델이 예측한 값 사이의 차이를 제곱한 값의 합을 최소화합니다.

<details>
<summary>예시 -- 침입 데이터셋에서 연결 지속 시간 예측(회귀)
</summary>
아래에서는 NSL-KDD 사이버 보안 데이터셋을 사용해 선형 회귀를 살펴봅니다. 다른 feature를 바탕으로 네트워크 연결의 `duration`을 예측하는 회귀 문제로 다룹니다. (실제로 `duration`은 NSL-KDD의 feature 중 하나이며, 여기서는 회귀를 설명하기 위해 사용합니다.) 데이터셋을 불러오고, 전처리한 다음(범주형 feature 인코딩), 선형 회귀 모델을 학습하고 테스트 세트에서 Mean Squared Error (MSE)와 R² 점수를 평가합니다.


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

이 예제에서 선형 회귀 모델은 다른 네트워크 특성으로 연결의 `duration`을 예측합니다. 평균 제곱 오차(MSE)와 R²로 성능을 측정합니다. R²가 1.0에 가까우면 모델이 `duration`의 분산 대부분을 설명한다는 뜻이고, R²가 낮거나 음수이면 적합도가 낮다는 뜻입니다. (여기서 R²가 낮더라도 놀라지 마세요. 주어진 특성만으로 `duration`을 예측하기 어려울 수 있고, 패턴이 복잡하다면 선형 회귀가 이를 포착하지 못할 수 있습니다.)
</details>

### 로지스틱 회귀

로지스틱 회귀는 인스턴스가 특정 클래스(일반적으로 "양성" 클래스)에 속할 확률을 모델링하는 **분류** 알고리즘입니다. 이름과 달리 *로지스틱* 회귀는 연속형 결과를 다루는 선형 회귀와 달리 이산형 결과에 사용됩니다. 특히 **이진 분류**(두 클래스, 예: 악성 vs. 정상)에 사용되지만, 다중 클래스 문제로 확장할 수도 있습니다(softmax 또는 one-vs-rest 방식 사용).<sup>[[3]](#references)</sup>

로지스틱 회귀는 로지스틱 함수(시그모이드 함수라고도 함)를 사용해 예측값을 확률로 변환합니다. 시그모이드 함수는 분류의 목적에 따라 S자 곡선으로 증가하며, 값의 범위가 0과 1 사이라는 점에 유의하세요. 이러한 특성은 이진 분류 작업에 유용합니다. 따라서 입력의 각 특성에 할당된 가중치를 곱한 뒤, 그 결과를 시그모이드 함수에 전달해 확률을 구합니다:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Where:

- `p(y=1|x)`는 입력 `x`가 주어졌을 때 출력 `y`가 1일 확률입니다.
- `e`는 자연로그의 밑입니다.
- `z`는 입력 특성의 선형 결합으로, 일반적으로 `z = w1*x1 + w2*x2 + ... + wn*xn + b`로 표현됩니다. 가장 단순한 형태에서는 직선이지만, 더 복잡한 경우에는 여러 차원(특성마다 하나씩)을 가진 초평면이 됩니다.

> [!TIP]
> *사이버 보안에서의 활용 사례:* 많은 보안 문제는 본질적으로 예/아니요를 판단하는 문제이므로, logistic regression은 널리 사용됩니다. 예를 들어 침입 탐지 시스템은 네트워크 연결의 특성을 바탕으로 해당 연결이 공격인지 판단하는 데 logistic regression을 사용할 수 있습니다. phishing 탐지에서는 웹사이트의 특성(URL 길이, "@" 기호의 유무 등)을 결합해 phishing일 확률을 계산할 수 있습니다. 초기 세대의 spam 필터에 사용되었으며, 현재도 여러 분류 작업에서 강력한 기준 모델로 쓰입니다.

#### 비이진 분류를 위한 Logistic Regression

Logistic regression은 이진 분류를 위해 설계되었지만, **one-vs-rest**(OvR) 또는 **softmax regression**과 같은 기법으로 다중 클래스 문제를 처리하도록 확장할 수 있습니다. OvR에서는 각 클래스마다 별도의 logistic regression 모델을 학습하고, 해당 클래스를 양성 클래스로, 나머지 클래스를 모두 음성 클래스로 취급합니다. 예측 확률이 가장 높은 클래스를 최종 예측으로 선택합니다. Softmax regression은 출력 계층에 softmax 함수를 적용해 모든 클래스에 대한 확률 분포를 생성함으로써 logistic regression을 다중 클래스로 일반화합니다.

#### **Logistic Regression의 주요 특성:**

-   **문제 유형:** 분류(주로 이진 분류). 양성 클래스일 확률을 예측합니다.

-   **해석 가능성:** 높음 -- linear regression과 마찬가지로 특성 계수는 각 특성이 결과의 로그 오즈에 미치는 영향을 보여줄 수 있습니다. 이러한 투명성은 어떤 요인이 alert에 기여하는지 파악하는 데 유용하므로 보안 분야에서 특히 중요하게 여겨집니다.

-   **장점:** 학습이 간단하고 빠릅니다. 특성과 결과의 로그 오즈 사이의 관계가 선형일 때 잘 작동합니다. 확률을 출력하므로 위험 점수 산정이 가능합니다. 적절한 regularization을 적용하면 일반화 성능이 좋고, 일반적인 linear regression보다 다중공선성에 더 잘 대응할 수 있습니다.

-   **한계:** 특성 공간에서 결정 경계가 선형이라고 가정하므로, 실제 경계가 복잡하거나 비선형이면 제대로 작동하지 않습니다. 다항 특성이나 상호작용 특성을 직접 추가하지 않는 한, 상호작용이나 비선형 효과가 중요한 문제에서는 성능이 떨어질 수 있습니다. 또한 특성의 선형 결합으로 클래스를 쉽게 분리할 수 없는 경우 logistic regression의 효과가 낮습니다.


<details>
<summary>예제 -- Logistic Regression을 이용한 Phishing Website 탐지:</summary>

UCI repository의 **Phishing Websites Dataset**을 사용합니다. 이 데이터셋에는 웹사이트에서 추출한 특성(URL에 IP 주소가 있는지, 도메인의 생성 시점, HTML에 의심스러운 요소가 있는지 등)과 해당 사이트가 phishing인지 정상 사이트인지를 나타내는 label이 포함되어 있습니다.<sup>[[4]](#references)</sup> logistic regression 모델을 학습해 웹사이트를 분류한 다음, 테스트 분할 데이터에서 accuracy, precision, recall, F1-score, ROC AUC를 평가합니다.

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

이 피싱 탐지 예제에서 logistic regression은 각 웹사이트가 피싱 사이트일 확률을 계산합니다. 정확도, 정밀도, 재현율, F1을 평가하면 모델의 성능을 파악할 수 있습니다. 예를 들어 재현율이 높으면 대부분의 피싱 사이트를 탐지한다는 뜻입니다(놓치는 공격을 최소화하는 데 중요). 정밀도가 높으면 오탐이 적다는 뜻입니다(분석가의 피로를 방지하는 데 중요). ROC AUC(ROC 곡선 아래 면적)는 임계값에 영향을 받지 않는 성능 지표입니다(1.0이 이상적이며, 0.5는 무작위 추측보다 나을 게 없습니다). logistic regression은 이러한 작업에서 대체로 좋은 성능을 보이지만, 피싱 사이트와 정상 사이트 사이의 결정 경계가 복잡하면 더 강력한 비선형 모델이 필요할 수 있습니다.

</details>

### Decision Trees

의사결정 트리는 분류와 회귀 작업 모두에 사용할 수 있는 다목적 **supervised learning algorithm**입니다. 데이터의 feature를 바탕으로 계층적인 트리 형태의 의사결정 모델을 학습합니다. 트리의 각 내부 노드는 특정 feature에 대한 테스트를 나타내고, 각 가지는 해당 테스트의 결과를 나타내며, 각 리프 노드는 예측 클래스(분류의 경우) 또는 값(회귀의 경우)을 나타냅니다.<sup>[[5]](#references)</sup>

트리를 만들 때 CART(Classification and Regression Tree)와 같은 알고리즘은 **Gini impurity** 또는 **information gain (entropy)** 등의 지표를 사용해 각 단계에서 데이터를 나눌 최적의 feature와 임계값을 선택합니다. 각 분할의 목표는 결과로 만들어진 하위 집합에서 대상 변수의 동질성을 높이도록 데이터를 나누는 것입니다(분류의 경우 각 노드가 가능한 한 순수해지도록, 즉 주로 하나의 클래스만 포함하도록 합니다).

의사결정 트리는 **해석하기 매우 쉽습니다**. 예측의 근거를 파악하려면 루트에서 리프까지의 경로를 따라가면 됩니다(예: *"`service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3`이면 공격으로 분류"*). 이는 특정 alert가 발생한 이유를 설명하는 데 유용하므로 사이버 보안에서 가치가 있습니다. 트리는 숫자형 데이터와 범주형 데이터를 모두 자연스럽게 처리할 수 있으며, 전처리도 거의 필요하지 않습니다(예: feature scaling이 필요하지 않음).

그러나 단일 의사결정 트리는 학습 데이터에 쉽게 overfit될 수 있으며, 트리가 깊을수록(분할이 많을수록) 특히 그렇습니다. 과적합을 방지하기 위해 가지치기(트리 깊이를 제한하거나 리프당 최소 샘플 수를 지정하는 방식)와 같은 기법을 자주 사용합니다.

의사결정 트리의 주요 구성 요소는 3가지입니다.
- **Root Node**: 트리의 최상위 노드로, 전체 데이터 세트를 나타냅니다.
- **Internal Nodes**: feature와 해당 feature를 바탕으로 한 의사결정을 나타내는 노드입니다.
- **Leaf Nodes**: 최종 결과 또는 예측을 나타내는 노드입니다.

트리는 다음과 같은 형태가 될 수 있습니다.

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *사이버 보안에서의 사용 사례:* 결정 트리는 공격을 식별하는 **규칙**을 도출하기 위해 침입 탐지 시스템에서 사용되어 왔습니다. 예를 들어, ID3/C4.5 기반의 초기 IDS는 정상 트래픽과 악성 트래픽을 구분하는 사람이 읽을 수 있는 규칙을 생성했습니다. 또한 악성코드 분석에서 파일의 속성(파일 크기, 섹션 엔트로피, API 호출 등)을 기반으로 파일이 악성인지 판단하는 데도 사용됩니다. 결정 트리는 명확하기 때문에 투명성이 필요한 경우 유용합니다. 분석가는 트리를 살펴 탐지 로직을 검증할 수 있습니다.

#### **결정 트리의 주요 특징:**

-   **문제 유형:** 분류와 회귀 모두에 사용됩니다. 공격과 정상 트래픽을 구분하는 분류 등에 흔히 사용됩니다.

-   **해석 가능성:** 매우 높음 -- 모델의 결정을 시각화하고 일련의 if-then 규칙으로 이해할 수 있습니다. 보안 분야에서는 모델 동작을 신뢰하고 검증하는 데 큰 이점이 됩니다.

-   **장점:** 특성 간 비선형 관계와 상호작용을 포착할 수 있습니다(각 분할은 상호작용으로 볼 수 있습니다). 특성을 스케일링하거나 범주형 변수를 원-핫 인코딩할 필요가 없습니다. 트리가 이를 기본적으로 처리하기 때문입니다. 추론이 빠릅니다(예측은 트리에서 경로를 따라가기만 하면 됩니다).

-   **한계:** 제어하지 않으면 과적합되기 쉽습니다(깊은 트리는 학습 세트를 암기할 수 있습니다). 불안정할 수 있습니다. 데이터가 조금만 바뀌어도 트리 구조가 달라질 수 있습니다. 단일 모델로 사용할 경우 정확도가 더 발전된 방법에 미치지 못할 수 있습니다(랜덤 포레스트 같은 앙상블은 일반적으로 분산을 줄여 더 나은 성능을 냅니다).

-   **최적의 분할 찾기:**
  - **지니 불순도**: 노드의 불순도를 측정합니다. 지니 불순도가 낮을수록 더 나은 분할을 의미합니다. 공식은 다음과 같습니다:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  여기서 `p_i`는 클래스 `i`에 속하는 인스턴스의 비율입니다.
  
  - **엔트로피(Entropy)**: 데이터셋의 불확실성을 측정합니다. 엔트로피가 낮을수록 더 나은 분할을 나타냅니다. 공식은 다음과 같습니다:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  여기서 `p_i`는 클래스 `i`에 속하는 인스턴스의 비율입니다.
  
  - **Information Gain**: 분할 후 엔트로피 또는 Gini 불순도가 감소한 정도입니다. 정보 이득이 높을수록 분할이 더 좋습니다. 다음과 같이 계산합니다:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

또한 트리는 다음과 같은 경우 종료됩니다.
- 노드의 모든 인스턴스가 동일한 클래스에 속합니다. 이로 인해 과적합이 발생할 수 있습니다.
- 트리의 최대 깊이(하드코딩된 값)에 도달합니다. 이는 과적합을 방지하는 방법입니다.
- 노드의 인스턴스 수가 특정 임계값보다 적습니다. 이 또한 과적합을 방지하는 방법입니다.
- 추가 분할로 얻는 정보 이득이 특정 임계값보다 낮습니다. 이 또한 과적합을 방지하는 방법입니다.

<details>
<summary>예제 -- 침입 탐지를 위한 Decision Tree:</summary>
NSL-KDD 데이터셋으로 Decision Tree를 학습시켜 네트워크 연결을 *정상* 또는 *공격*으로 분류해 보겠습니다. NSL-KDD는 프로토콜 유형, 서비스, 지속 시간, 로그인 실패 횟수 등의 특성과 공격 유형 또는 "정상"을 나타내는 레이블을 포함하는 클래식 KDD Cup 1999 데이터셋의 개선된 버전입니다. 모든 공격 유형을 "이상" 클래스로 매핑합니다(이진 분류: 정상 대 이상). 학습 후에는 테스트 세트에서 트리의 성능을 평가합니다.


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

이 decision tree 예제에서는 과적합이 심해지는 것을 방지하기 위해 트리 깊이를 10으로 제한했습니다(`max_depth=10` parameter). 지표는 트리가 정상 트래픽과 공격 트래픽을 얼마나 잘 구분하는지 보여줍니다. 높은 recall은 대부분의 공격을 탐지한다는 뜻이며(IDS에 중요), 높은 precision은 오탐이 적다는 뜻입니다. Decision tree는 구조화된 데이터에서 꽤 좋은 accuracy를 내는 경우가 많지만, 단일 트리로는 최상의 성능에 도달하지 못할 수 있습니다. 그럼에도 모델의 *해석 가능성*은 큰 장점입니다. 트리의 분할을 살펴보면 어떤 feature(예: `service`, `src_bytes` 등)가 연결을 악성으로 판정하는 데 가장 큰 영향을 미치는지 확인할 수 있습니다.

</details>

### Random Forests

Random Forest는 decision tree를 기반으로 성능을 향상하는 **ensemble learning** 방법입니다. random forest는 여러 decision tree를 학습시키고(그래서 "forest"라고 부릅니다), 이들의 출력을 결합해 최종 예측을 만듭니다(classification에서는 일반적으로 다수결 방식). random forest의 두 가지 핵심 아이디어는 **bagging**(bootstrap aggregating)과 **feature randomness**입니다.

-   **Bagging:** 각 tree는 학습 데이터에서 무작위 bootstrap sample을 뽑아 학습합니다(복원 추출). 이를 통해 tree마다 차이를 만듭니다.

-   **Feature Randomness:** tree에서 각 split을 수행할 때 모든 feature를 사용하는 대신, 무작위로 선택한 feature의 일부만 분할 후보로 고려합니다. 이를 통해 tree 간 상관성을 더욱 낮춥니다.

여러 tree의 결과를 평균하면 random forest는 단일 decision tree가 가질 수 있는 variance를 줄입니다. 간단히 말해, 개별 tree는 과적합하거나 예측이 불안정할 수 있지만, 다양성을 갖춘 많은 tree가 함께 투표하면 이러한 오류가 완화됩니다. 그 결과, 단일 decision tree보다 **높은 accuracy**와 더 나은 일반화 성능을 보이는 경우가 많습니다. 또한 random forest는 각 feature의 분할이 평균적으로 impurity를 얼마나 줄이는지 살펴 feature importance를 추정할 수 있습니다.

Random forest는 intrusion detection, malware classification, spam detection 등의 작업에서 **사이버 보안의 핵심 도구**로 자리 잡았습니다. 최소한의 tuning만으로도 좋은 성능을 내는 경우가 많고, 대규모 feature set도 처리할 수 있습니다. 예를 들어 intrusion detection에서 random forest는 개별 decision tree보다 미묘한 공격 패턴을 더 많이 탐지하고 false positive를 줄여 더 나은 성능을 보일 수 있습니다. 연구에 따르면 NSL-KDD 및 UNSW-NB15와 같은 데이터셋에서 공격을 분류할 때 random forest는 다른 알고리즘과 비교해 좋은 성능을 보였습니다.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Random Forests의 주요 특징:**

-   **문제 유형:** 주로 classification에 사용됩니다(regression에도 사용). 보안 로그에서 흔히 볼 수 있는 고차원 구조화 데이터에 매우 적합합니다.

-   **해석 가능성:** 단일 decision tree보다 낮습니다. 수백 개의 tree를 한 번에 시각화하거나 설명하기는 어렵습니다. 하지만 feature importance 점수를 통해 어떤 속성이 가장 큰 영향을 미치는지 어느 정도 파악할 수 있습니다.

-   **장점:** ensemble 효과 덕분에 단일 tree 모델보다 accuracy가 높은 편입니다. 과적합에 강합니다. 개별 tree가 과적합하더라도 ensemble은 더 잘 일반화합니다. 수치형 및 범주형 feature를 모두 처리할 수 있으며, 어느 정도 결측 데이터도 다룰 수 있습니다. 이상치에도 비교적 강합니다.

-   **한계:** 모델 크기가 커질 수 있습니다(tree가 많고 각각 깊을 수 있음). 여러 tree의 결과를 집계해야 하므로 단일 tree보다 예측 속도가 느립니다. 해석 가능성이 낮습니다. 중요한 feature는 알 수 있지만, 정확한 로직을 단순한 규칙처럼 추적하기는 어렵습니다. 데이터셋이 매우 고차원이고 희소한 경우, 매우 큰 forest를 학습하는 데 계산 비용이 많이 들 수 있습니다.

-   **학습 과정:**
  1. **Bootstrap Sampling**: 학습 데이터에서 복원 추출로 무작위 표본을 뽑아 여러 개의 부분 집합(bootstrap sample)을 만듭니다.
  2. **Tree Construction**: 각 bootstrap sample에 대해, 각 split마다 무작위로 선택한 feature 일부를 사용해 decision tree를 만듭니다. 이를 통해 tree마다 차이를 만듭니다.
  3. **Aggregation**: classification 작업에서는 모든 tree의 예측 중 다수결로 최종 예측을 결정합니다. regression 작업에서는 모든 tree 예측의 평균을 최종 예측으로 사용합니다.

<details>
<summary>예제 -- intrusion detection용 Random Forest (NSL-KDD):</summary>
같은 NSL-KDD 데이터셋(정상 또는 이상으로 이진 레이블 지정)을 사용해 Random Forest classifier를 학습합니다. ensemble 평균화가 variance를 줄여 주므로 random forest가 단일 decision tree만큼 또는 그보다 더 나은 성능을 낼 것으로 예상합니다. 동일한 지표로 평가합니다.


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

Random forest는 일반적으로 이 침입 탐지 작업에서 우수한 결과를 얻습니다. 데이터에 따라 단일 decision tree와 비교해 F1이나 AUC 같은 지표, 특히 recall 또는 precision이 향상되는 것을 볼 수 있습니다. 이는 *"Random Forest (RF)는 ensemble classifier이며, 효과적인 공격 분류에서 다른 기존 classifier보다 우수한 성능을 보인다."*라는 이해와 일치합니다.<sup>[[6]](#references)</sup> 보안 운영 환경에서 random forest 모델은 여러 decision rule의 평균을 사용하므로, 오탐을 줄이면서 공격을 더 안정적으로 탐지할 수 있습니다. Forest의 feature importance를 통해 어떤 네트워크 feature가 공격을 가장 잘 나타내는지(예: 특정 네트워크 서비스 또는 비정상적인 패킷 수)를 파악할 수 있습니다.

</details>

### Support Vector Machines (SVM)

Support Vector Machines는 주로 classification에 사용되는 강력한 supervised learning 모델입니다(SVR로 regression에도 사용됨). SVM은 두 클래스 사이의 margin을 최대화하는 **최적 분리 hyperplane**을 찾습니다. 학습 데이터 포인트 중 일부("support vector", 경계에 가장 가까운 포인트)만 이 hyperplane의 위치를 결정합니다. Margin(support vector와 hyperplane 사이의 거리)을 최대화하면 SVM은 일반적으로 우수한 일반화 성능을 얻습니다.<sup>[[8]](#references)</sup>

SVM의 강력한 기능은 **kernel function**을 사용해 비선형 관계를 처리하는 것입니다. 데이터는 선형 분리자가 존재할 수 있는 더 높은 차원의 feature space로 암묵적으로 변환될 수 있습니다. 일반적인 kernel에는 polynomial, radial basis function (RBF), sigmoid가 있습니다. 예를 들어, 네트워크 트래픽 클래스가 원래 feature space에서 선형 분리되지 않는 경우, RBF kernel은 데이터를 더 높은 차원으로 매핑해 SVM이 선형 분할을 찾도록 할 수 있습니다(이는 원래 space에서 비선형 경계에 해당함). kernel을 선택할 수 있는 유연성 덕분에 SVM은 다양한 문제를 다룰 수 있습니다.

SVM은 고차원 feature space(예: 텍스트 데이터 또는 malware opcode 시퀀스)에서, 그리고 feature 수가 샘플 수에 비해 많은 경우에 우수한 성능을 보이는 것으로 알려져 있습니다. 2000년대에는 malware classification 및 anomaly-based intrusion detection과 같은 초기 cybersecurity 애플리케이션에서 널리 사용되었으며, 높은 정확도를 보이는 경우가 많았습니다.

그러나 SVM은 매우 큰 데이터셋으로 쉽게 확장되지 않습니다(학습 복잡도는 샘플 수에 대해 초선형이며, 많은 support vector를 저장해야 할 수 있어 메모리 사용량이 클 수 있음). 실제로 수백만 개의 레코드가 있는 네트워크 intrusion detection 작업에서는 신중하게 subsampling하거나 근사 방법을 사용하지 않으면 SVM이 너무 느릴 수 있습니다.

#### **SVM의 주요 특징:**

-   **문제 유형:** Classification(일대일/일대다 방식의 binary 또는 multiclass) 및 regression 변형. 명확한 margin 분리가 가능한 binary classification에 자주 사용됩니다.

-   **해석 가능성:** 보통 -- SVM은 decision tree나 logistic regression만큼 해석하기 쉽지 않습니다. 어떤 데이터 포인트가 support vector인지 확인하고(선형 kernel의 경우 weights를 통해) 영향력이 있을 수 있는 feature를 파악할 수는 있지만, 실제로 SVM, 특히 비선형 kernel을 사용하는 경우에는 black-box classifier로 취급됩니다.

-   **장점:** 고차원 공간에서 효과적이며, kernel trick으로 복잡한 decision boundary를 모델링할 수 있고, margin을 최대화하면(특히 적절한 regularization parameter C를 사용하면) overfitting에 강합니다. 클래스 간 거리가 크지 않아도 잘 작동하며, 최선의 절충 경계를 찾습니다.

-   **한계:** 대규모 데이터셋에서 **계산 비용이 큽니다**(데이터가 증가할수록 학습과 예측 모두 성능이 저하됨). kernel 및 regularization parameter(C, kernel type, RBF의 gamma 등)를 신중하게 조정해야 합니다. 확률 출력을 직접 제공하지 않습니다(다만 Platt scaling을 사용해 확률을 얻을 수 있음). 또한 SVM은 kernel parameter 선택에 민감할 수 있습니다 --- 잘못 선택하면 underfit 또는 overfit이 발생할 수 있습니다.

*사이버 보안 활용 사례:* SVM은 **malware detection**(예: 추출한 feature나 opcode 시퀀스를 기반으로 파일 분류), **network anomaly detection**(트래픽을 정상 또는 악성으로 분류), **phishing detection**(URL feature 사용)에 활용되어 왔습니다. 예를 들어 SVM은 이메일의 feature(특정 키워드 수, 발신자 평판 점수 등)를 입력받아 phishing 또는 정상으로 분류할 수 있습니다. KDD와 같은 feature set을 사용한 **intrusion detection**에도 적용되었으며, 계산 비용이 높은 대신 높은 정확도를 달성하는 경우가 많았습니다.

<details>
<summary>예제 -- Malware Classification을 위한 SVM:</summary>
이번에는 SVM을 사용해 phishing website 데이터셋을 다시 살펴보겠습니다. SVM은 느릴 수 있으므로 필요한 경우 학습에 데이터 일부만 사용하겠습니다(데이터셋은 약 11k개의 인스턴스로, SVM이 무리 없이 처리할 수 있는 규모입니다). 비선형 데이터에 일반적으로 사용되는 RBF kernel을 적용하고, ROC AUC를 계산할 수 있도록 probability estimate 기능을 활성화하겠습니다.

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

SVM 모델은 동일한 작업에서 로지스틱 회귀와 비교할 수 있는 지표를 출력합니다. 데이터가 특성에 따라 잘 분리된다면 SVM의 accuracy와 AUC가 높게 나올 수 있습니다. 반면 데이터셋에 노이즈가 많거나 클래스가 겹친다면 SVM이 로지스틱 회귀보다 크게 나은 성능을 보이지 않을 수도 있습니다. 실제로 특성과 클래스 사이에 복잡한 비선형 관계가 있을 때 SVM은 성능을 높일 수 있습니다. RBF 커널은 로지스틱 회귀로는 포착하기 어려운 곡선 형태의 결정 경계를 학습할 수 있습니다. 다른 모든 모델과 마찬가지로 편향과 분산의 균형을 맞추려면 `C`(정규화)와 커널 매개변수(RBF의 `gamma` 등)를 세심하게 조정해야 합니다.

</details>

#### 로지스틱 회귀와 SVM의 차이점

| 측면 | **로지스틱 회귀** | **Support Vector Machines** |
|---|---|---|
| **목적 함수** | **log-loss**(교차 엔트로피)를 최소화합니다. | **hinge-loss**를 최소화하면서 **마진**을 최대화합니다. |
| **결정 경계** | _P(y\|x)_를 모델링하는 **최적 적합 초평면**을 찾습니다. | **최대 마진 초평면**(가장 가까운 점들과의 간격이 가장 큰 초평면)을 찾습니다. |
| **출력** | **확률적** – σ(w·x + b)를 통해 보정된 클래스 확률을 제공합니다. | **결정론적** – 클래스 레이블을 반환하며, 확률을 얻으려면 추가 작업(예: Platt scaling)이 필요합니다. |
| **정규화** | L2(기본값) 또는 L1을 사용해 과소 적합과 과적합 사이의 균형을 직접 맞춥니다. | C 매개변수로 마진 너비와 오분류 사이의 균형을 조정하며, 커널 매개변수는 복잡도를 높입니다. |
| **커널 / 비선형성** | 기본 형태는 **선형**이며, 특성 공학으로 비선형성을 추가합니다. | 내장된 **커널 트릭**(RBF, poly 등)을 통해 고차원 공간에서 복잡한 경계를 모델링합니다. |
| **확장성** | **O(nd)**의 볼록 최적화 문제를 풀며, 매우 큰 n도 잘 처리합니다. | 특수 솔버가 없다면 학습에 **O(n²–n³)**의 메모리/시간이 들 수 있어, 매우 큰 n에는 적합하지 않습니다. |
| **해석 가능성** | **높음** – 가중치로 특성의 영향을 확인할 수 있으며, 오즈비도 직관적입니다. | 비선형 커널에서는 **낮음** – 서포트 벡터는 희소하지만 설명하기 쉽지 않습니다. |
| **이상치 민감도** | 매끄러운 log-loss를 사용하므로 민감도가 낮습니다. | 하드 마진의 hinge-loss는 **민감할 수 있으며**, 소프트 마진(C)으로 완화할 수 있습니다. |
| **일반적인 사용 사례** | 신용 평가, 의료 위험도 평가, A/B 테스트 등 **확률과 설명 가능성**이 중요한 경우 | 이미지/텍스트 분류, 생물정보학 등 **복잡한 경계**와 **고차원 데이터**가 중요한 경우 |

* 보정된 확률, 해석 가능성 또는 대규모 데이터셋 처리가 필요하다면 **로지스틱 회귀를 선택하세요.**
* 수동으로 특성을 공학적으로 설계하지 않고도 비선형 관계를 포착할 수 있는 유연한 모델이 필요하다면 **SVM(커널 사용)을 선택하세요.**
* 두 모델 모두 볼록 목적 함수를 최적화하므로 **전역 최솟값이 보장**됩니다. 하지만 SVM의 커널은 하이퍼파라미터와 계산 비용을 늘립니다.

### Naive Bayes

Naive Bayes는 특성 간 강한 독립성 가정을 적용하는 Bayes' Theorem 기반의 **확률적 분류기** 계열입니다. 이 "naive" 가정에도 불구하고 Naive Bayes는 스팸 탐지처럼 텍스트나 범주형 데이터를 다루는 특정 응용 분야에서 놀라울 정도로 잘 작동하는 경우가 많습니다.<sup>[[9]](#references)</sup>


#### Bayes' Theorem

Bayes' theorem은 Naive Bayes 분류기의 기반입니다. 이 정리는 확률 사건의 조건부 확률과 주변 확률 사이의 관계를 설명합니다. 공식은 다음과 같습니다:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Where:
- `P(A|B)`는 특성 `B`가 주어졌을 때 클래스 `A`일 사후 확률입니다.
- `P(B|A)`는 클래스 `A`가 주어졌을 때 특성 `B`일 가능도입니다.
- `P(A)`는 클래스 `A`의 사전 확률입니다.
- `P(B)`는 특성 `B`의 사전 확률입니다.

예를 들어 텍스트가 어린이와 성인 중 누구에 의해 작성되었는지 분류하려면 텍스트에 포함된 단어를 특성으로 사용할 수 있습니다. 초기 데이터에 기반해 Naive Bayes classifier는 각 단어가 가능한 각 클래스(어린이 또는 성인)에 속할 확률을 미리 계산합니다. 새 텍스트가 입력되면 텍스트에 포함된 단어를 바탕으로 가능한 각 클래스일 확률을 계산하고, 확률이 가장 높은 클래스를 선택합니다.

이 예에서 볼 수 있듯이 Naive Bayes classifier는 매우 간단하고 빠르지만, 특성들이 서로 독립적이라고 가정합니다. 실제 데이터에서는 항상 그렇지는 않습니다.


#### Naive Bayes Classifier의 유형

데이터 유형과 특성의 분포에 따라 여러 유형의 Naive Bayes classifier가 있습니다:
- **Gaussian Naive Bayes**: 특성이 Gaussian(정규) 분포를 따른다고 가정합니다. 연속형 데이터에 적합합니다.
- **Multinomial Naive Bayes**: 특성이 다항 분포를 따른다고 가정합니다. 텍스트 분류의 단어 수와 같은 이산형 데이터에 적합합니다.
- **Bernoulli Naive Bayes**: 특성이 이진값(0 또는 1)이라고 가정합니다. 텍스트 분류에서 단어의 존재 여부와 같은 이진 데이터에 적합합니다.
- **Categorical Naive Bayes**: 특성이 범주형 변수라고 가정합니다. 색상과 모양을 기준으로 과일을 분류하는 것과 같은 범주형 데이터에 적합합니다.


#### **Naive Bayes의 주요 특징:**

-   **문제 유형:** 분류(이진 또는 다중 클래스). 사이버 보안의 텍스트 분류 작업(스팸, phishing 등)에 흔히 사용됩니다.

-   **해석 가능성:** 보통 -- decision tree만큼 직접적으로 해석하기 쉽지는 않지만, 학습된 확률을 살펴볼 수 있습니다(예: 스팸 이메일과 정상 이메일에서 어떤 단어가 가장 자주 나타나는지). 필요한 경우 모델의 형식(클래스별 특성 확률)을 이해할 수 있습니다.

-   **장점:** 대규모 데이터셋에서도 학습과 예측이 **매우 빠릅니다**(인스턴스 수 * 특성 수에 선형 비례). 적절한 smoothing을 적용하면 확률을 안정적으로 추정하는 데 비교적 적은 데이터만 필요합니다. 특성들이 클래스에 대한 증거로 서로 독립적으로 기여하는 경우, 기본 모델로 사용해도 종종 놀라울 만큼 정확합니다. 고차원 데이터(예: 텍스트에서 추출한 수천 개의 특성)에서도 잘 작동합니다. smoothing 매개변수를 설정하는 것 외에는 복잡한 튜닝이 필요하지 않습니다.

-   **한계:** 특성의 독립성 가정은 특성 간 상관관계가 높을 때 정확도를 제한할 수 있습니다. 예를 들어 네트워크 데이터에서는 `src_bytes`와 `dst_bytes` 같은 특성이 상관관계가 있을 수 있지만, Naive Bayes는 이러한 상호작용을 포착하지 못합니다. 데이터가 매우 커지면 특성 간 종속성을 학습할 수 있는 더 표현력 높은 모델(예: 앙상블 또는 neural net)이 NB보다 나은 성능을 낼 수 있습니다. 또한 공격을 식별하는 데 특정 특성 조합이 필요하고 각 특성만으로는 충분하지 않다면 NB는 제대로 동작하기 어렵습니다.

> [!TIP]
> *사이버 보안에서의 사용 사례:* 대표적인 용도는 **스팸 탐지**입니다 -- Naive Bayes는 초기 스팸 필터의 핵심이었으며, 특정 토큰(단어, 구문, IP 주소)의 빈도를 사용해 이메일이 스팸일 확률을 계산했습니다. **phishing 이메일 탐지**와 **URL 분류**에도 사용되며, 특정 키워드나 특성(URL의 "login.php" 또는 URL 경로의 `@` 등)의 존재 여부가 phishing 확률을 높이는 요소로 작용합니다. 악성코드 분석에서는 특정 API 호출이나 소프트웨어 권한의 존재 여부를 사용해 악성코드인지 예측하는 Naive Bayes classifier를 생각해 볼 수 있습니다. 더 발전된 알고리즘이 더 나은 성능을 내는 경우가 많지만, Naive Bayes는 속도와 단순성 덕분에 여전히 좋은 기본 모델입니다.

<details>
<summary>예시 -- phishing 탐지를 위한 Naive Bayes:</summary>
Naive Bayes를 시연하기 위해 NSL-KDD 침입 데이터셋(이진 레이블 사용)에 Gaussian Naive Bayes를 적용합니다. Gaussian NB는 각 클래스에서 각 특성이 정규 분포를 따른다고 간주합니다. 많은 네트워크 특성이 이산형이거나 왜도가 높으므로 적절한 선택은 아니지만, 연속형 특성 데이터에 NB를 적용하는 방법을 보여줍니다. 트리거된 알림 집합과 같은 이진 특성 데이터셋에 Bernoulli NB를 선택할 수도 있지만, 여기서는 앞 내용과의 일관성을 위해 NSL-KDD를 사용하겠습니다.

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

이 코드는 공격을 탐지하기 위해 Naive Bayes classifier를 학습합니다. Naive Bayes는 training data를 바탕으로 `P(service=http | Attack)` 및 `P(Service=http | Normal)` 같은 확률을 계산하며, feature 간 독립성을 가정합니다. 그런 다음 관측된 feature를 기준으로 새 연결을 정상 또는 공격으로 분류합니다. feature 독립성 가정이 성립하지 않으므로 NSL-KDD에서 NB의 성능은 더 발전된 모델만큼 높지 않을 수 있지만, 대체로 괜찮은 성능을 보이며 속도가 매우 빠르다는 이점이 있습니다. 실시간 이메일 필터링이나 URL의 초기 분류 같은 상황에서 Naive Bayes 모델은 적은 리소스로 명백한 악성 사례를 빠르게 표시할 수 있습니다.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors는 가장 단순한 machine learning 알고리즘 중 하나입니다. **비모수적이고 instance-based**인 방법으로, training set의 예시와 얼마나 유사한지를 바탕으로 예측합니다. 분류의 원리는 다음과 같습니다. 새 데이터 포인트를 분류하려면 training data에서 가장 가까운 **k**개의 포인트("nearest neighbors")를 찾고, 해당 이웃들의 다수 class를 부여합니다. "가까움"은 거리 metric으로 정의하며, 숫자 데이터에는 일반적으로 Euclidean distance를 사용합니다(다른 유형의 feature나 문제에는 다른 거리를 사용할 수 있습니다).<sup>[[10]](#references)</sup>

K-NN은 *명시적인 training이 필요하지 않습니다* -- "training" 단계에서는 dataset을 저장하기만 합니다. 모든 작업은 query(예측) 중에 이루어집니다. 알고리즘은 가장 가까운 포인트를 찾기 위해 query 포인트와 모든 training 포인트 간의 거리를 계산해야 합니다. 따라서 예측 시간은 **training sample 수에 선형 비례**하며, 대규모 dataset에서는 비용이 많이 들 수 있습니다. 이 때문에 k-NN은 소규모 dataset이나 단순성을 위해 메모리와 속도를 희생할 수 있는 상황에 가장 적합합니다.

단순하지만 k-NN은 매우 복잡한 decision boundary를 모델링할 수 있습니다(실제로 decision boundary의 모양은 예시의 분포에 따라 어떤 형태든 될 수 있습니다). decision boundary가 매우 불규칙하고 데이터가 많을 때 잘 작동하는 경향이 있습니다 -- 사실상 데이터가 "스스로 말하게" 하는 방식입니다. 하지만 고차원에서는 거리 metric의 의미가 약해질 수 있으며(curse of dimensionality), sample 수가 매우 많지 않으면 성능이 저하될 수 있습니다.

*사이버 보안 활용 사례:* k-NN은 anomaly detection에 적용되어 왔습니다. 예를 들어, intrusion detection system은 가장 가까운 이웃(이전 이벤트) 대부분이 악성이었다면 네트워크 이벤트를 악성으로 표시할 수 있습니다. 정상 트래픽이 cluster를 형성하고 공격이 outlier라면, K-NN 방식(k=1 또는 작은 k 사용)은 사실상 **nearest-neighbor anomaly detection**을 수행합니다. K-NN은 binary feature vector를 사용해 malware family를 분류하는 데도 사용되어 왔습니다. 새 파일은 feature space에서 특정 malware family의 알려진 사례와 매우 가까우면 해당 malware family로 분류될 수 있습니다. 실제로 k-NN은 확장성이 더 좋은 알고리즘만큼 흔하게 사용되지는 않지만, 개념적으로 이해하기 쉽고 baseline이나 소규모 문제에 쓰이기도 합니다.

#### **k-NN의 주요 특성:**

-   **문제 유형:** Classification(및 regression 변형도 존재). *lazy learning* 방식으로, 명시적인 model fitting을 하지 않습니다.

-   **해석 가능성:** 낮음에서 중간 정도 -- 전역 model이나 간결한 설명은 없지만, 결정에 영향을 준 nearest neighbor를 살펴보면 결과를 해석할 수 있습니다(예: "이 네트워크 flow는 알려진 악성 flow 3개와 유사해서 악성으로 분류되었습니다"). 따라서 설명은 예시 기반으로 제공할 수 있습니다.

-   **장점:** 구현하고 이해하기 매우 쉽습니다. 데이터 분포에 대한 가정이 없습니다(비모수적). 자연스럽게 multi-class 문제를 처리할 수 있습니다. 데이터 분포에 따라 decision boundary가 매우 복잡한 형태를 띨 수 있다는 점에서 **적응적**입니다.

-   **제한 사항:** 대규모 dataset에서는 예측이 느릴 수 있습니다(많은 거리를 계산해야 함). 모든 training data를 저장하므로 메모리를 많이 사용합니다. 고차원 feature space에서는 모든 포인트가 거의 같은 거리에 놓이는 경향이 있어("가장 가까운" 포인트의 의미가 약해짐) 성능이 저하됩니다. 적절한 *k*(이웃 수)를 선택해야 합니다 -- k가 너무 작으면 noise에 취약하고, 너무 크면 다른 class의 관련 없는 포인트까지 포함할 수 있습니다. 또한 거리 계산은 scale에 민감하므로 feature를 적절히 scaling해야 합니다.

<details>
<summary>예제 -- k-NN을 이용한 Phishing 탐지:</summary>

이번에도 NSL-KDD(binary classification)를 사용합니다. k-NN은 계산량이 많으므로, 이 예제에서는 처리 가능한 수준으로 유지하기 위해 training data의 일부를 사용하겠습니다. 전체 125k개 중 training sample 20,000개 정도를 선택하고, 이웃 수 k=5를 사용합니다. 학습 후(실제로는 데이터를 저장하기만 함) test set으로 평가합니다. 또한 거리 계산 시 특정 feature 하나가 scale 때문에 지나치게 큰 영향을 주지 않도록 feature를 scaling합니다.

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

k-NN 모델은 학습 세트의 부분집합에서 가장 가까운 연결 5개를 살펴 연결을 분류합니다. 예를 들어 이웃 중 4개가 공격(이상 징후)이고 1개가 정상이라면, 새 연결은 공격으로 분류됩니다. 성능은 괜찮을 수 있지만, 같은 데이터에서 잘 튜닝된 Random Forest나 SVM만큼 높지는 않은 경우가 많습니다. 하지만 클래스 분포가 매우 불규칙하고 복잡한 경우, k-NN은 메모리 기반 조회 방식으로 작동해 좋은 성능을 보이기도 합니다. 사이버 보안에서 k-NN(k=1 또는 작은 k)은 예시를 바탕으로 알려진 공격 패턴을 탐지하거나, 더 복잡한 시스템의 구성 요소(예: 클러스터링한 다음 클러스터 소속을 기준으로 분류)에 활용할 수 있습니다.
</details>

### Gradient Boosting Machines (e.g., XGBoost)

Gradient Boosting Machines는 구조화된 데이터에 가장 강력한 알고리즘 중 하나입니다. **gradient boosting**은 약한 학습기(주로 decision tree)를 순차적으로 결합하는 앙상블 기법으로, 새 모델이 이전 앙상블의 오류를 보정합니다. 트리를 병렬로 만들고 평균을 구하는 bagging(Random Forests)과 달리, boosting은 트리를 *하나씩* 만들며 각 트리는 이전 트리들이 잘못 예측한 인스턴스에 더 집중합니다.<sup>[[11]](#references)</sup>

최근 가장 널리 쓰이는 구현으로는 **XGBoost**, **LightGBM**, **CatBoost**가 있으며, 모두 gradient boosting decision tree(GBDT) 라이브러리입니다. 이들은 머신러닝 경진대회와 실제 애플리케이션에서 매우 성공적이었으며, **테이블 형식 데이터셋에서 최첨단 성능을 달성하는** 경우가 많습니다. 사이버 보안에서는 파일이나 런타임 동작에서 추출한 특징을 이용한 **malware detection**, **network intrusion detection** 등의 작업에 gradient boosted tree가 사용되어 왔습니다. 예를 들어, gradient boosting 모델은 "SYN 패킷이 많고 특이한 포트가 있으면 스캔일 가능성이 높음"과 같은 약한 규칙(트리)을 많이 결합해 미묘한 여러 패턴을 고려하는 강력한 복합 탐지기를 만들 수 있습니다.

Boosted tree가 효과적인 이유는 무엇일까요? 순차적으로 추가되는 각 트리는 현재 앙상블 예측의 *잔차 오류*(gradient)를 바탕으로 학습합니다. 이 방식으로 모델은 약한 부분을 점차 **"boost"**합니다. 기본 학습기로 decision tree를 사용하면 최종 모델이 복잡한 상호작용과 비선형 관계를 포착할 수 있습니다. 또한 boosting에는 내재된 정규화 기능도 있습니다. 여러 개의 작은 트리를 추가하고 learning rate로 각 트리의 기여도를 조정하면, 적절한 매개변수를 선택했을 때 과적합이 심하지 않으면서도 일반화 성능이 좋은 경우가 많습니다.

#### **Key characteristics of Gradient Boosting:**

-   **문제 유형:** 주로 분류와 회귀에 사용됩니다. 보안에서는 보통 분류(예: 연결이나 파일을 이진 분류)에 쓰입니다. 이진 및 다중 클래스 문제(적절한 loss 사용)는 물론 순위 지정 문제도 처리합니다.

-   **해석 가능성:** 낮음에서 중간 정도입니다. 단일 boosted tree는 작지만, 전체 모델은 수백 개의 트리로 구성될 수 있어 전체적으로 사람이 해석하기 어렵습니다. 하지만 Random Forest와 마찬가지로 특징 중요도 점수를 제공할 수 있으며, SHAP (SHapley Additive exPlanations) 같은 도구를 사용하면 개별 예측을 어느 정도 해석할 수 있습니다.

-   **장점:** 구조화된/테이블 형식 데이터에서 **성능이 가장 좋은** 알고리즘인 경우가 많습니다. 복잡한 패턴과 상호작용을 탐지할 수 있습니다. 트리 개수, 트리 깊이, learning rate, 정규화 항 등 조정할 수 있는 매개변수가 많아 모델 복잡도를 맞추고 과적합을 방지할 수 있습니다. 최신 구현은 속도에 최적화되어 있습니다(예: XGBoost는 2차 gradient 정보와 효율적인 데이터 구조를 사용). 적절한 loss function을 적용하거나 샘플 가중치를 조정하면 불균형 데이터도 더 잘 처리하는 경향이 있습니다.

-   **한계:** 단순한 모델보다 튜닝이 복잡합니다. 트리가 깊거나 트리 개수가 많으면 학습이 느릴 수 있습니다(그래도 같은 데이터로 비슷한 규모의 deep neural network를 학습하는 것보다 대체로 빠릅니다). 튜닝하지 않으면 모델이 과적합될 수 있습니다(예: 정규화가 부족한 상태에서 깊은 트리를 너무 많이 사용하는 경우). Hyperparameter가 많으므로 gradient boosting을 효과적으로 사용하려면 더 많은 전문 지식이나 실험이 필요할 수 있습니다. 또한 tree 기반 방법과 마찬가지로, 선형 모델이나 Naive Bayes만큼 희소한 고차원 데이터를 효율적으로 처리하지는 못합니다(텍스트 분류 등에도 적용할 수 있지만, 특징 엔지니어링 없이는 최선의 선택이 아닐 수 있습니다).

> [!TIP]
> *사이버 보안에서의 활용 사례:* decision tree나 random forest를 사용할 수 있는 거의 모든 곳에서 gradient boosting 모델은 더 높은 정확도를 낼 수 있습니다. 예를 들어 **Microsoft의 malware detection** 경진대회에서는 바이너리 파일에서 추출한 특징에 XGBoost를 폭넓게 사용해 왔습니다. **Network intrusion detection** 연구에서도 GBDT가 최고 수준의 결과를 내는 경우가 많습니다(예: CIC-IDS2017 또는 UNSW-NB15 데이터셋에 적용한 XGBoost). 이 모델은 다양한 특징(프로토콜 유형, 특정 이벤트의 빈도, 트래픽 통계 특징 등)을 활용해 위협을 탐지할 수 있습니다. 피싱 탐지에서는 URL의 어휘적 특징, 도메인 평판 특징, 페이지 콘텐츠 특징을 gradient boosting으로 결합해 매우 높은 정확도를 달성할 수 있습니다. 앙상블 방식은 데이터의 다양한 예외 상황과 미묘한 차이를 포착하는 데 도움이 됩니다.

<details>
<summary>예시 -- 피싱 탐지를 위한 XGBoost:</summary>
피싱 데이터셋에 gradient boosting classifier를 사용하겠습니다. 예제를 간단하고 독립적으로 실행할 수 있도록 `sklearn.ensemble.GradientBoostingClassifier`를 사용합니다(속도는 느리지만 간결하게 구현된 모델입니다). 일반적으로는 더 나은 성능과 추가 기능을 위해 `xgboost` 또는 `lightgbm` 라이브러리를 사용할 수 있습니다. 앞서와 비슷한 방식으로 모델을 학습하고 평가하겠습니다.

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

Gradient boosting 모델은 이 phishing 데이터셋에서 매우 높은 accuracy와 AUC를 달성할 가능성이 높습니다(문헌에서 볼 수 있듯이, 이러한 데이터에서는 적절히 튜닝하면 이런 모델의 accuracy가 95%를 넘는 경우가 많습니다). 이는 GBDT가 *"표 형식 데이터셋을 위한 최첨단 모델"*로 여겨지는 이유를 보여 줍니다. 복잡한 패턴을 포착해 더 단순한 알고리즘보다 성능이 뛰어난 경우가 많기 때문입니다.<sup>[[11]](#references)</sup> 사이버 보안 분야에서는 놓치는 경우를 줄이면서 더 많은 phishing 사이트나 공격을 탐지할 수 있다는 뜻입니다. 물론 overfitting에 주의해야 합니다. 일반적으로 배포용 모델을 개발할 때는 cross-validation 같은 기법을 사용하고 validation set에서 성능을 모니터링합니다.

</details>

### 모델 결합: Ensemble Learning 및 Stacking

Ensemble learning은 전체 성능을 높이기 위해 **여러 모델을 결합하는** 전략입니다. 앞서 구체적인 ensemble 기법인 Random Forest(bagging을 통한 트리 앙상블)와 Gradient Boosting(순차적 boosting을 통한 트리 앙상블)을 살펴봤습니다. 하지만 **voting ensemble**이나 **stacked generalization (stacking)** 등 다른 방식으로도 ensemble을 구성할 수 있습니다. 핵심은 모델마다 포착하는 패턴이나 약점이 다를 수 있다는 점입니다. 여러 모델을 결합하면 **다른 모델의 강점으로 각 모델의 오류를 보완**할 수 있습니다.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** 간단한 voting classifier에서는 다양한 모델(예: logistic regression, decision tree, SVM)을 여러 개 학습시키고, 최종 예측에 투표하도록 합니다(classification에서는 다수결). 투표에 가중치를 적용하면(예: 더 정확한 모델에 더 높은 가중치 부여) weighted voting 방식이 됩니다. 개별 모델의 성능이 충분히 좋고 서로 독립적이라면 일반적으로 성능이 향상됩니다. 다른 모델이 오류를 바로잡을 수 있어 ensemble이 개별 모델의 실수 위험을 줄여 주기 때문입니다. 한 사람의 의견에 의존하는 대신 전문가 패널의 의견을 듣는 것과 같습니다.

-   **Stacking (Stacked Ensemble):** Stacking은 한 단계 더 나아갑니다. 단순히 투표하는 대신 **기반 모델의 예측을 가장 잘 결합하는 방법을 학습하는** **meta-model**을 학습시킵니다. 예를 들어, 서로 다른 classifier 3개(base learner)를 학습시킨 다음, 이들의 출력(또는 확률)을 feature로 meta-classifier(대개 logistic regression 같은 간단한 모델)에 입력해 최적의 결합 방법을 학습시킵니다. Overfitting을 방지하기 위해 meta-model은 validation set 또는 cross-validation을 통해 학습합니다. Stacking은 *어떤 상황에서 어떤 모델을 더 신뢰해야 하는지* 학습하므로 단순 voting보다 성능이 뛰어난 경우가 많습니다. 사이버 보안 분야에서 한 모델은 network scan 탐지에, 다른 모델은 malware beaconing 탐지에 더 강할 수 있습니다. Stacking 모델은 각 모델을 적절한 상황에 맞게 활용하는 방법을 학습할 수 있습니다.

Voting이나 stacking을 사용하는 ensemble은 대체로 **accuracy**와 안정성을 높입니다. 단점은 복잡성이 커지고 해석 가능성이 낮아질 수 있다는 점입니다(다만 decision tree의 평균 같은 일부 ensemble 방식은 feature importance와 같이 어느 정도 통찰을 제공할 수 있습니다). 실제로 운영상의 제약이 허용된다면 ensemble을 사용해 탐지율을 높일 수 있습니다. 사이버 보안 challenge의 우승 솔루션과 Kaggle 대회의 일반적인 우승 솔루션 중 상당수는 마지막까지 성능을 끌어올리기 위해 ensemble 기법을 사용합니다.

<details>
<summary>예시 -- phishing 탐지를 위한 Voting Ensemble:</summary>
모델 stacking을 설명하기 위해 phishing 데이터셋에서 지금까지 살펴본 모델 몇 가지를 결합해 보겠습니다. logistic regression, decision tree, k-NN을 base learner로 사용하고, Random Forest를 meta-learner로 사용해 예측을 통합합니다. Meta-learner는 base learner의 출력값을 바탕으로 학습됩니다(training set에 cross-validation 적용). Stacked 모델은 개별 모델만큼, 또는 그보다 약간 더 나은 성능을 보일 것으로 예상됩니다.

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
stacked ensemble은 base model의 상호 보완적인 강점을 활용합니다. 예를 들어 logistic regression은 데이터의 선형적인 측면을 처리하고, decision tree는 특정한 규칙 형태의 상호작용을 포착하며, k-NN은 feature space의 국소 영역에서 뛰어난 성능을 보일 수 있습니다. meta-model(여기서는 random forest)은 이러한 입력에 가중치를 부여하는 방법을 학습할 수 있습니다. 결과 지표는 대개 개별 모델의 지표보다(약간이라도) 개선됩니다. phishing 예제에서 logistic 단독의 F1이 0.95이고 tree의 F1이 0.94라면, stack은 각 모델이 실수하는 부분을 보완해 0.96을 달성할 수 있습니다.

이러한 ensemble 기법은 *"여러 모델을 결합하면 일반적으로 더 나은 generalization으로 이어진다"*는 원리를 보여 줍니다.<sup>[[12]](#references)</sup> 사이버 보안에서는 여러 detection engine(하나는 rule-based, 하나는 machine learning 기반, 하나는 anomaly-based일 수 있음)을 두고, 이들의 alert를 통합하는 계층을 추가하는 방식으로 구현할 수 있습니다. 이는 사실상 ensemble의 한 형태이며, 더 높은 신뢰도로 최종 결정을 내리게 합니다. 이러한 시스템을 배포할 때는 복잡성이 증가한다는 점을 고려하고, ensemble이 관리하거나 설명하기에 지나치게 어려워지지 않도록 해야 합니다. 하지만 정확도 측면에서 ensemble과 stacking은 모델 성능을 높이는 강력한 도구입니다.

</details>

[deep-learning 페이지](AI-Deep-Learning.md)에서 설명한 neural-network 접근법은 데이터셋과 compute budget이 추가적인 복잡성을 감당할 만한 경우 침입 탐지를 위한 기존 모델을 보완할 수 있습니다.<sup>[[13]](#references)</sup>

## References

- [1] [사이버 보안에서의 AI와 Machine Learning - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Linear Regression 설명 - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Machine Learning과 여러 데이터셋을 이용한 phishing 공격 및 웹사이트 분류(비교 분석)"](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Information Gain을 활용한 Random Forest Classifier 기반 Denial of Services 공격 탐지"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Gini Impurity 기반 Weighted Random Forest (GIWRF) feature selection 기법을 사용한 침입 탐지 시스템용 machine learning 모델의 성능 분석"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machine이란? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayes 스팸 필터링 - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors (KNN)이란? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT 쉽게 이해하기: LightGBM, XGBoost, CatBoost의 작동 방식 - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: 강점을 결합해 모델 성능 높이기 - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Deep Learning이 침입 탐지 시스템을 향상하는 방법](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
