# Supervised Learning Algorithms

{{#include ../banners/hacktricks-training.md}}

## Basic Information

Supervised learning में labeled data का उपयोग करके ऐसे models को train किया जाता है, जो नए और पहले न देखे गए inputs पर predictions कर सकें। Cybersecurity में supervised machine learning का व्यापक रूप से intrusion detection (network traffic को *normal* या *attack* के रूप में वर्गीकृत करना), malware detection (malicious software को benign software से अलग करना), phishing detection (धोखाधड़ी वाली websites या emails की पहचान करना) और spam filtering जैसे कार्यों में उपयोग किया जाता है।<sup>[[1]](#references)</sup> हर algorithm की अपनी खूबियाँ होती हैं और वह अलग-अलग प्रकार की समस्याओं (classification या regression) के लिए उपयुक्त होता है। नीचे हम प्रमुख supervised learning algorithms की समीक्षा करते हैं, बताते हैं कि वे कैसे काम करते हैं और वास्तविक cybersecurity datasets पर उनका उपयोग दिखाते हैं। हम यह भी चर्चा करते हैं कि models को मिलाकर (ensemble learning) अक्सर predictive performance को कैसे बेहतर बनाया जा सकता है।

## Algorithms

-   **Linear Regression:** Numeric outcomes का अनुमान लगाने के लिए data पर linear equation fit करने वाला एक बुनियादी regression algorithm।

-   **Logistic Regression:** अपने नाम के बावजूद, यह एक classification algorithm है, जो binary outcome की probability को model करने के लिए logistic function का उपयोग करता है।

-   **Decision Trees:** Tree-structured models, जो predictions करने के लिए features के आधार पर data को विभाजित करते हैं; अक्सर इनकी व्याख्या करना आसान होने के कारण उपयोग किए जाते हैं।

-   **Random Forests:** Decision trees का एक ensemble (bagging के ज़रिए), जो accuracy बढ़ाता है और overfitting कम करता है।

-   **Support Vector Machines (SVM):** Max-margin classifiers, जो सबसे उपयुक्त separating hyperplane खोजते हैं; non-linear data के लिए kernels का उपयोग कर सकते हैं।

-   **Naive Bayes:** Bayes' theorem पर आधारित एक probabilistic classifier, जो features की independence मानता है और spam filtering में विशेष रूप से उपयोग किया जाता है।

-   **k-Nearest Neighbors (k-NN):** एक सरल "instance-based" classifier, जो किसी sample को उसके सबसे निकटवर्ती neighbors की majority class के आधार पर label करता है।

-   **Gradient Boosting Machines:** Ensemble models (जैसे, XGBoost, LightGBM), जो क्रमशः कमज़ोर learners (आमतौर पर decision trees) जोड़कर एक मज़बूत predictor बनाते हैं।

नीचे दिया गया हर section algorithm का बेहतर विवरण और `pandas` तथा `scikit-learn` जैसी libraries (और neural network के उदाहरण के लिए `PyTorch`) का उपयोग करने वाला **Python code example** देता है। उदाहरणों में सार्वजनिक रूप से उपलब्ध cybersecurity datasets (जैसे intrusion detection के लिए NSL-KDD और Phishing Websites dataset) का उपयोग किया गया है और एक समान संरचना अपनाई गई है:

1.  **Dataset load करें** (उपलब्ध होने पर URL के ज़रिए download करें)।

2.  **Data preprocess करें** (जैसे categorical features encode करना, values scale करना और train/test sets में बाँटना)।

3.  **Training data पर model train करें**।

4.  **Test set पर मूल्यांकन करें**, इन metrics का उपयोग करके: classification के लिए accuracy, precision, recall, F1-score और ROC AUC (और regression के लिए mean squared error)।

आइए, हर algorithm को विस्तार से देखें:

### Linear Regression

Linear regression एक **regression** algorithm है, जिसका उपयोग लगातार बदलने वाली numeric values का अनुमान लगाने के लिए किया जाता है। यह मानता है कि input features (independent variables) और output (dependent variable) के बीच linear relationship होता है। Model एक सीधी रेखा (या अधिक dimensions में hyperplane) fit करने की कोशिश करता है, जो features और target के बीच के संबंध को सबसे अच्छी तरह दर्शाती है। आमतौर पर यह predicted और actual values के बीच squared errors के योग को न्यूनतम करके किया जाता है (Ordinary Least Squares method)।<sup>[[2]](#references)</sup>

Linear regression को दर्शाने का सबसे सरल तरीका एक रेखा है:

```plaintext
y = mx + b
```

जहाँ:

- `y` अनुमानित मान (आउटपुट) है
- `m` रेखा की ढलान (गुणांक) है
- `x` इनपुट फ़ीचर है
- `b` y-अवरोध है

Linear regression का लक्ष्य ऐसी सबसे उपयुक्त रेखा ढूँढ़ना है जो डेटासेट में अनुमानित मानों और वास्तविक मानों के बीच के अंतर को न्यूनतम करे। बेशक, यह बहुत सरल है—यह 2 श्रेणियों को अलग करने वाली एक सीधी रेखा होगी। लेकिन अगर और आयाम जोड़े जाएँ, तो रेखा अधिक जटिल हो जाती है:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *साइबर सुरक्षा में उपयोग:* Linear regression का मुख्य सुरक्षा कार्यों में कम उपयोग होता है (क्योंकि वे अक्सर classification से जुड़े होते हैं), लेकिन इसका उपयोग संख्यात्मक परिणामों का अनुमान लगाने के लिए किया जा सकता है। उदाहरण के लिए, ऐतिहासिक डेटा के आधार पर **network traffic की मात्रा का अनुमान लगाने** या **किसी समयावधि में होने वाले हमलों की संख्या का आकलन करने** के लिए linear regression का उपयोग किया जा सकता है। कुछ system metrics के आधार पर यह risk score या किसी हमले का पता चलने तक के अपेक्षित समय का अनुमान भी लगा सकता है। व्यवहार में, intrusion या malware का पता लगाने के लिए classification algorithms (जैसे logistic regression या trees) का अधिक उपयोग होता है, लेकिन linear regression आधार के रूप में काम करता है और regression-आधारित विश्लेषणों में उपयोगी है।

#### **Linear Regression की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Regression (निरंतर मानों का अनुमान लगाना)। आउटपुट पर threshold लागू किए बिना यह सीधे classification के लिए उपयुक्त नहीं है।

-   **व्याख्या करने की क्षमता:** उच्च -- coefficients को समझना आसान है और वे प्रत्येक feature के linear प्रभाव को दिखाते हैं।

-   **लाभ:** सरल और तेज़; regression कार्यों के लिए एक अच्छा baseline; जब वास्तविक संबंध लगभग linear हो, तब अच्छी तरह काम करता है।

-   **सीमाएँ:** (manual feature engineering के बिना) जटिल या non-linear संबंधों को नहीं पकड़ सकता; संबंध non-linear होने पर underfitting का खतरा रहता है; outliers के प्रति संवेदनशील है, जो परिणामों को विकृत कर सकते हैं।

-   **सबसे अच्छा fit खोजना:** संभावित श्रेणियों को अलग करने वाली सबसे अच्छी fit line खोजने के लिए, हम **Ordinary Least Squares (OLS)** नामक विधि का उपयोग करते हैं। यह विधि देखे गए मानों और linear model द्वारा अनुमानित मानों के बीच के squared differences के योग को न्यूनतम करती है।

<details>
<summary>उदाहरण -- Intrusion Dataset में Connection Duration का अनुमान लगाना (Regression)
</summary>
नीचे हम NSL-KDD cybersecurity dataset का उपयोग करके linear regression का प्रदर्शन करते हैं। हम अन्य features के आधार पर network connections के `duration` का अनुमान लगाकर इसे regression समस्या मानेंगे। (वास्तव में, `duration`, NSL-KDD का एक feature है; यहाँ हम इसका उपयोग केवल regression समझाने के लिए कर रहे हैं।) हम dataset लोड करते हैं, इसे preprocess करते हैं (categorical features को encode करते हैं), linear regression model को train करते हैं और test set पर Mean Squared Error (MSE) तथा R² score का मूल्यांकन करते हैं।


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

इस उदाहरण में, linear regression model अन्य network features से connection `duration` का अनुमान लगाने की कोशिश करता है। हम प्रदर्शन को Mean Squared Error (MSE) और R² से मापते हैं। 1.0 के करीब R² का मतलब होगा कि model, `duration` में मौजूद अधिकांश variance को समझाता है, जबकि कम या ऋणात्मक R² खराब fit का संकेत देता है। (अगर यहाँ R² कम हो, तो हैरान न हों — दिए गए features से `duration` का अनुमान लगाना मुश्किल हो सकता है, और linear regression जटिल patterns को नहीं पकड़ सकता।)
</details>

### Logistic Regression

Logistic regression एक **classification** algorithm है, जो इस संभावना का model बनाता है कि कोई instance किसी खास class (आमतौर पर "positive" class) से संबंधित है। नाम में regression होने के बावजूद, *logistic* regression का उपयोग discrete outcomes के लिए होता है (linear regression के विपरीत, जिसका उपयोग continuous outcomes के लिए होता है)। इसका उपयोग खास तौर पर **binary classification** (दो classes, जैसे malicious बनाम benign) के लिए किया जाता है, लेकिन इसे multi-class समस्याओं के लिए भी बढ़ाया जा सकता है (softmax या one-vs-rest तरीकों का उपयोग करके)।<sup>[[3]](#references)</sup>

Logistic regression, अनुमानित मानों को probabilities में बदलने के लिए logistic function (जिसे sigmoid function भी कहते हैं) का उपयोग करता है। ध्यान दें कि sigmoid function के मान 0 और 1 के बीच होते हैं और classification की जरूरत के अनुसार S-आकार के curve में बढ़ते हैं, जो binary classification tasks के लिए उपयोगी है। इसलिए, प्रत्येक input के हर feature को उसके निर्धारित weight से गुणा किया जाता है, और परिणाम को probability प्राप्त करने के लिए sigmoid function से गुज़ारा जाता है:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

जहाँ:

- `p(y=1|x)` इनपुट `x` दिए जाने पर आउटपुट `y` के 1 होने की प्रायिकता है
- `e` प्राकृतिक लघुगणक का आधार है
- `z` इनपुट फीचर्स का एक रैखिक संयोजन है, जिसे आम तौर पर `z = w1*x1 + w2*x2 + ... + wn*xn + b` के रूप में दर्शाया जाता है। ध्यान दें कि इसके सबसे सरल रूप में यह एक सीधी रेखा होती है, लेकिन अधिक जटिल मामलों में यह कई आयामों वाला हाइपरप्लेन बन जाता है (प्रत्येक फीचर के लिए एक आयाम)।

> [!TIP]
> *साइबर सुरक्षा में उपयोग के मामले:* चूँकि सुरक्षा से जुड़ी कई समस्याएँ मूलतः हाँ/नहीं वाले निर्णय होती हैं, इसलिए लॉजिस्टिक रिग्रेशन का व्यापक रूप से उपयोग किया जाता है। उदाहरण के लिए, कोई intrusion detection system किसी नेटवर्क कनेक्शन के फीचर्स के आधार पर यह तय करने के लिए लॉजिस्टिक रिग्रेशन का उपयोग कर सकता है कि वह कनेक्शन हमला है या नहीं। फ़िशिंग का पता लगाने में, लॉजिस्टिक रिग्रेशन किसी वेबसाइट के फीचर्स (URL की लंबाई, "@" चिह्न की मौजूदगी आदि) को मिलाकर फ़िशिंग होने की प्रायिकता निकाल सकता है। इसका उपयोग शुरुआती पीढ़ी के spam filters में किया गया है और यह आज भी कई classification tasks के लिए एक मज़बूत आधाररेखा है।

#### गैर-बाइनरी classification के लिए लॉजिस्टिक रिग्रेशन

लॉजिस्टिक रिग्रेशन को बाइनरी classification के लिए बनाया गया है, लेकिन **one-vs-rest** (OvR) या **softmax regression** जैसी तकनीकों का उपयोग करके इसे multi-class समस्याओं के लिए भी बढ़ाया जा सकता है। OvR में, प्रत्येक class के लिए एक अलग लॉजिस्टिक रिग्रेशन मॉडल को प्रशिक्षित किया जाता है, जिसमें उस class को सकारात्मक class और बाकी सभी को अन्य classes माना जाता है। जिस class की अनुमानित प्रायिकता सबसे अधिक होती है, उसे अंतिम prediction के रूप में चुना जाता है। Softmax regression आउटपुट लेयर पर softmax फ़ंक्शन लागू करके लॉजिस्टिक रिग्रेशन को कई classes के लिए सामान्यीकृत करता है, जिससे सभी classes पर प्रायिकता का वितरण मिलता है।

#### **लॉजिस्टिक रिग्रेशन की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Classification (आमतौर पर बाइनरी)। यह सकारात्मक class की प्रायिकता का अनुमान लगाता है।

-   **व्याख्येयता:** उच्च -- linear regression की तरह, फीचर coefficients यह बता सकते हैं कि प्रत्येक फीचर परिणाम के log-odds को कैसे प्रभावित करता है। सुरक्षा में यह पारदर्शिता अक्सर यह समझने के लिए उपयोगी होती है कि किन कारकों से alert आया।

-   **फ़ायदे:** प्रशिक्षित करने में सरल और तेज़; तब अच्छी तरह काम करता है जब फीचर्स और परिणाम के log-odds के बीच संबंध रैखिक हो। यह प्रायिकताएँ देता है, जिससे risk scoring संभव होती है। उचित regularization के साथ, यह अच्छी तरह सामान्यीकृत होता है और साधारण linear regression की तुलना में multicollinearity को बेहतर ढंग से संभाल सकता है।

-   **सीमाएँ:** यह feature space में रैखिक decision boundary मानता है (यदि वास्तविक boundary जटिल/गैर-रैखिक हो, तो यह विफल हो सकता है)। जिन समस्याओं में interactions या गैर-रैखिक प्रभाव महत्वपूर्ण हों, उनमें यह कमज़ोर प्रदर्शन कर सकता है, जब तक कि आप मैन्युअल रूप से polynomial या interaction फीचर्स न जोड़ें। साथ ही, यदि classes को फीचर्स के रैखिक संयोजन से आसानी से अलग नहीं किया जा सकता, तो लॉजिस्टिक रिग्रेशन कम प्रभावी होता है।


<details>
<summary>उदाहरण -- लॉजिस्टिक रिग्रेशन से फ़िशिंग वेबसाइट का पता लगाना:</summary>

हम **Phishing Websites Dataset** (UCI repository से) का उपयोग करेंगे, जिसमें वेबसाइटों से निकाले गए फीचर्स (जैसे URL में IP address है या नहीं, domain की उम्र, HTML में संदिग्ध तत्वों की मौजूदगी आदि) और यह बताने वाला एक label शामिल है कि साइट फ़िशिंग है या वैध।<sup>[[4]](#references)</sup> हम वेबसाइटों का वर्गीकरण करने के लिए लॉजिस्टिक रिग्रेशन मॉडल को प्रशिक्षित करेंगे और फिर एक test split पर उसकी accuracy, precision, recall, F1-score और ROC AUC का मूल्यांकन करेंगे।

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

इस phishing detection उदाहरण में, logistic regression प्रत्येक website के phishing होने की probability देता है। accuracy, precision, recall और F1 का मूल्यांकन करके हमें model के प्रदर्शन का अंदाज़ा मिलता है। उदाहरण के लिए, अधिक recall का अर्थ है कि model अधिकांश phishing sites पकड़ लेता है (छूट जाने वाले attacks कम रखने के लिए सुरक्षा में यह महत्वपूर्ण है), जबकि अधिक precision का अर्थ है कि false alarms कम होते हैं (analyst fatigue से बचने के लिए यह महत्वपूर्ण है)। ROC AUC (ROC Curve के नीचे का क्षेत्रफल) प्रदर्शन का ऐसा माप देता है जो threshold पर निर्भर नहीं करता (1.0 आदर्श है, 0.5 संयोग से बेहतर नहीं है)। Logistic regression अक्सर ऐसे कार्यों में अच्छा प्रदर्शन करता है, लेकिन अगर phishing और वैध sites के बीच decision boundary जटिल हो, तो अधिक शक्तिशाली non-linear models की ज़रूरत पड़ सकती है।

</details>

### निर्णय वृक्ष

निर्णय वृक्ष एक बहुमुखी **supervised learning algorithm** है, जिसका उपयोग classification और regression, दोनों कार्यों के लिए किया जा सकता है। यह data की features के आधार पर निर्णयों का एक पदानुक्रमित, वृक्ष-जैसा model सीखता है। वृक्ष का प्रत्येक आंतरिक node किसी विशेष feature पर एक परीक्षण दर्शाता है, प्रत्येक branch उस परीक्षण का परिणाम दर्शाती है, और प्रत्येक leaf node अनुमानित class (classification के लिए) या value (regression के लिए) दर्शाता है।<sup>[[5]](#references)</sup>

वृक्ष बनाने के लिए, CART (Classification and Regression Tree) जैसे algorithms हर चरण में data को विभाजित करने के लिए सर्वोत्तम feature और threshold चुनने हेतु **Gini impurity** या **information gain (entropy)** जैसे मापों का उपयोग करते हैं। हर विभाजन का लक्ष्य data को इस तरह बाँटना है कि परिणामी subsets में target variable की समरूपता बढ़े (classification में, हर node को यथासंभव शुद्ध रखने का लक्ष्य होता है, यानी उसमें मुख्य रूप से एक ही class हो)।

निर्णय वृक्ष **आसानी से समझे जा सकते हैं** -- अनुमान के पीछे का तर्क समझने के लिए root से leaf तक का रास्ता देखा जा सकता है (जैसे, *"यदि `service = telnet` और `src_bytes > 1000` और `failed_logins > 3` हैं, तो इसे attack के रूप में classify करें"*). यह cybersecurity में यह समझाने के लिए उपयोगी है कि कोई विशेष alert क्यों जारी किया गया। वृक्ष numerical और categorical, दोनों तरह के data को स्वाभाविक रूप से संभाल सकते हैं और इनके लिए बहुत कम preprocessing की आवश्यकता होती है (जैसे, feature scaling की ज़रूरत नहीं होती)।

हालाँकि, एक अकेला निर्णय वृक्ष training data पर आसानी से overfit कर सकता है, खासकर जब उसे बहुत गहरा (कई विभाजनों वाला) बनाया जाए। Overfitting रोकने के लिए अक्सर pruning जैसी तकनीकों का उपयोग किया जाता है (वृक्ष की गहराई सीमित करना या हर leaf के लिए samples की न्यूनतम संख्या तय करना)।

निर्णय वृक्ष के 3 मुख्य घटक हैं:
- **Root Node**: वृक्ष का सबसे ऊपर का node, जो पूरे dataset को दर्शाता है।
- **Internal Nodes**: वे nodes जो features और उन features पर आधारित निर्णय दर्शाते हैं।
- **Leaf Nodes**: वे nodes जो अंतिम परिणाम या अनुमान दर्शाते हैं।

वृक्ष कुछ इस तरह दिख सकता है:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *साइबर सुरक्षा में उपयोग के मामले:* Decision trees का उपयोग intrusion detection systems में हमलों की पहचान के लिए **नियम** बनाने में किया गया है। उदाहरण के लिए, ID3/C4.5 पर आधारित शुरुआती IDS सामान्य और दुर्भावनापूर्ण ट्रैफ़िक में अंतर करने के लिए ऐसे नियम बनाते थे जिन्हें इंसान आसानी से समझ सके। इनका उपयोग malware analysis में भी किया जाता है, ताकि फ़ाइल की विशेषताओं (फ़ाइल का आकार, सेक्शन की एंट्रॉपी, API calls आदि) के आधार पर तय किया जा सके कि वह दुर्भावनापूर्ण है या नहीं। Decision trees की स्पष्टता उन्हें उन स्थितियों में उपयोगी बनाती है जहाँ पारदर्शिता ज़रूरी हो -- विश्लेषक detection logic को सत्यापित करने के लिए tree की जाँच कर सकता है।

#### **Decision Trees की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Classification और regression, दोनों। आमतौर पर हमलों और सामान्य ट्रैफ़िक आदि के classification के लिए उपयोग किए जाते हैं।

-   **व्याख्येयता:** बहुत अधिक -- मॉडल के निर्णयों को दृश्य रूप में दिखाया जा सकता है और if-then नियमों के समूह के रूप में समझा जा सकता है। सुरक्षा में मॉडल के व्यवहार पर भरोसे और उसके सत्यापन के लिए यह एक बड़ा लाभ है।

-   **लाभ:** Features के बीच गैर-रैखिक संबंधों और अंतःक्रियाओं को पकड़ सकते हैं (हर split को एक अंतःक्रिया के रूप में देखा जा सकता है)। Features को scale करने या categorical variables को one-hot encode करने की ज़रूरत नहीं होती -- trees इन्हें सीधे संभालते हैं। तेज़ inference (prediction के लिए बस tree में एक पथ का अनुसरण करना होता है)।

-   **सीमाएँ:** नियंत्रण न किए जाने पर overfitting की आशंका रहती है (एक गहरा tree training set को याद कर सकता है)। ये अस्थिर हो सकते हैं -- डेटा में छोटे बदलावों से tree की संरचना बदल सकती है। अकेले मॉडल के रूप में, इनकी सटीकता अधिक उन्नत तरीकों से कम हो सकती है (Random Forests जैसे ensembles आमतौर पर variance कम करके बेहतर प्रदर्शन करते हैं)।

-   **सबसे अच्छा Split ढूँढना:**
  - **Gini Impurity**: किसी node की अशुद्धता को मापता है। कम Gini impurity बेहतर split दर्शाती है। इसका सूत्र है:】【。
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  जहाँ `p_i` class `i` में instances का अनुपात है।
  
  - **Entropy**: Dataset में अनिश्चितता को मापता है। कम entropy बेहतर split को दर्शाती है। इसका सूत्र है:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  जहाँ `p_i`, class `i` में instances का अनुपात है।
  
  - **Information Gain**: विभाजन के बाद entropy या Gini impurity में होने वाली कमी। Information Gain जितना अधिक होगा, विभाजन उतना ही बेहतर होगा। इसकी गणना इस प्रकार की जाती है:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

इसके अलावा, किसी वृक्ष का निर्माण तब रुक जाता है जब:
- किसी नोड के सभी instances एक ही class के हों। इससे overfitting हो सकती है।
- वृक्ष की अधिकतम गहराई (hardcoded) तक पहुँच जाए। यह overfitting रोकने का एक तरीका है।
- किसी नोड में instances की संख्या एक निश्चित सीमा से कम हो। यह भी overfitting रोकने का एक तरीका है।
- आगे विभाजन करने से मिलने वाला सूचना लाभ एक निश्चित सीमा से कम हो। यह भी overfitting रोकने का एक तरीका है।

<details>
<summary>उदाहरण -- घुसपैठ पहचान के लिए निर्णय वृक्ष:</summary>
हम NSL-KDD dataset पर एक decision tree को train करेंगे, ताकि नेटवर्क कनेक्शनों को *normal* या *attack* के रूप में वर्गीकृत किया जा सके। NSL-KDD, क्लासिक KDD Cup 1999 dataset का बेहतर संस्करण है। इसमें protocol type, service, duration, failed logins की संख्या जैसी सुविधाएँ और एक label होता है, जो attack type या "normal" बताता है। हम सभी attack types को "anomaly" class में मैप करेंगे (binary classification: normal बनाम anomaly)। Training के बाद, हम test set पर वृक्ष के प्रदर्शन का मूल्यांकन करेंगे।</final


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

इस decision tree उदाहरण में, अत्यधिक overfitting से बचने के लिए हमने tree की गहराई 10 तक सीमित रखी (`max_depth=10` पैरामीटर)। Metrics बताते हैं कि tree सामान्य और attack traffic में कितना अच्छा अंतर करता है। उच्च recall का अर्थ होगा कि यह अधिकांश attacks पकड़ता है (जो IDS के लिए महत्वपूर्ण है), जबकि उच्च precision का अर्थ है कि false alarms कम हैं। Decision trees अक्सर structured data पर अच्छी accuracy प्राप्त करते हैं, लेकिन संभव है कि कोई एक tree सर्वोत्तम प्रदर्शन न दे पाए। फिर भी, मॉडल की *interpretability* एक बड़ा लाभ है -- हम tree के splits देखकर यह जान सकते हैं कि कौन-से features (जैसे `service`, `src_bytes` आदि) किसी connection को malicious के रूप में चिह्नित करने में सबसे अधिक प्रभावशाली हैं।

</details>

### Random Forests

Random Forest एक **ensemble learning** विधि है, जो प्रदर्शन बेहतर बनाने के लिए decision trees पर आधारित होती है। Random forest कई decision trees को train करता है (इसीलिए इसे "forest" कहा जाता है) और अंतिम prediction करने के लिए उनके outputs को जोड़ता है (classification के लिए आमतौर पर majority vote से)। Random forest के दो मुख्य विचार हैं: **bagging** (bootstrap aggregating) और **feature randomness**:

-   **Bagging:** हर tree को training data के एक random bootstrap sample पर train किया जाता है (replacement के साथ sample लिया जाता है)। इससे trees में विविधता आती है।

-   **Feature Randomness:** tree के हर split पर, splitting के लिए सभी features के बजाय random features का एक subset चुना जाता है। इससे trees के बीच correlation और कम होता है।

कई trees के परिणामों का औसत लेकर, random forest उस variance को कम करता है जो किसी एक decision tree में हो सकता है। सरल शब्दों में, अलग-अलग trees overfit हो सकते हैं या उनके परिणाम noisy हो सकते हैं, लेकिन विविध trees की बड़ी संख्या जब मिलकर vote करती है, तो इन त्रुटियों का प्रभाव कम हो जाता है। परिणामस्वरूप, अक्सर एक ऐसा मॉडल मिलता है जिसकी **accuracy अधिक** होती है और जो किसी एक decision tree की तुलना में बेहतर generalization करता है। इसके अलावा, random forests feature importance का अनुमान दे सकते हैं (यह देखकर कि हर feature का split औसतन impurity को कितना कम करता है)।

Random forests, intrusion detection, malware classification और spam detection जैसे कार्यों के लिए **cybersecurity में एक प्रमुख साधन** बन गए हैं। वे अक्सर कम tuning के साथ ही अच्छा प्रदर्शन करते हैं और बड़े feature sets को संभाल सकते हैं। उदाहरण के लिए, intrusion detection में random forest किसी individual decision tree से बेहतर प्रदर्शन कर सकता है, क्योंकि वह कम false positives के साथ attacks के अधिक सूक्ष्म patterns पकड़ सकता है। शोध से पता चला है कि NSL-KDD और UNSW-NB15 जैसे datasets में attacks को classify करने में random forests अन्य algorithms की तुलना में बेहतर प्रदर्शन करते हैं।<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Random Forests की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** मुख्य रूप से classification (regression के लिए भी उपयोग किया जाता है)। Security logs में आम high-dimensional structured data के लिए बहुत उपयुक्त।

-   **Interpretability:** किसी एक decision tree से कम -- सैकड़ों trees को एक साथ आसानी से visualize या explain नहीं किया जा सकता। हालांकि, feature importance scores से यह कुछ जानकारी मिलती है कि कौन-से attributes सबसे अधिक प्रभावशाली हैं।

-   **लाभ:** Ensemble प्रभाव के कारण आमतौर पर single-tree models से अधिक accuracy। Overfitting के प्रति मज़बूत -- अलग-अलग trees overfit होने पर भी ensemble बेहतर generalization करता है। Numerical और categorical दोनों तरह के features संभालता है और कुछ हद तक missing data को भी प्रबंधित कर सकता है। यह outliers के प्रति भी अपेक्षाकृत मज़बूत है।

-   **सीमाएँ:** Model का आकार बड़ा हो सकता है (कई trees, जिनमें से हर एक संभावित रूप से गहरा हो सकता है)। Predictions, single tree की तुलना में धीमी होती हैं (क्योंकि कई trees के परिणामों को जोड़ना पड़ता है)। Interpretability कम होती है -- महत्वपूर्ण features का पता तो चलता है, लेकिन सटीक logic को किसी सरल rule की तरह आसानी से समझा नहीं जा सकता। यदि dataset अत्यधिक high-dimensional और sparse हो, तो बहुत बड़े forest को train करना computationally भारी हो सकता है।

-   **Training Process:**
  1. **Bootstrap Sampling**: Training data से replacement के साथ random samples लेकर कई subsets (bootstrap samples) बनाएँ।
  2. **Tree Construction**: हर bootstrap sample के लिए, प्रत्येक split पर random features के एक subset का उपयोग करके decision tree बनाएँ। इससे trees में विविधता आती है।
  3. **Aggregation**: Classification tasks के लिए, सभी trees की predictions में majority vote लेकर अंतिम prediction किया जाता है। Regression tasks के लिए, सभी trees की predictions का औसत लेकर अंतिम prediction किया जाता है।

<details>
<summary>उदाहरण -- Intrusion Detection के लिए Random Forest (NSL-KDD):</summary>
हम वही NSL-KDD dataset (जिसमें labels binary हैं: normal या anomaly) इस्तेमाल करेंगे और Random Forest classifier train करेंगे। हमें उम्मीद है कि ensemble averaging से variance कम होने के कारण random forest, single decision tree जितना या उससे बेहतर प्रदर्शन करेगा। हम इसका मूल्यांकन उन्हीं metrics से करेंगे।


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

रैंडम फ़ॉरेस्ट आमतौर पर इस intrusion detection कार्य में अच्छे परिणाम देता है। डेटा के आधार पर, single decision tree की तुलना में F1 या AUC जैसे metrics में, खासकर recall या precision में, सुधार दिखाई दे सकता है। यह इस समझ के अनुरूप है कि *"Random Forest (RF) एक ensemble classifier है और हमलों के प्रभावी classification के लिए अन्य पारंपरिक classifiers की तुलना में अच्छा प्रदर्शन करता है।" *<sup>[[6]](#references)</sup> सुरक्षा संचालन के संदर्भ में, कई decision rules का औसत लेने के कारण, random forest model false alarms कम करते हुए हमलों को अधिक विश्वसनीय ढंग से flag कर सकता है। Forest से मिलने वाली feature importance यह बता सकती है कि कौन-से network features हमलों के सबसे अच्छे संकेतक हैं (जैसे, कुछ network services या packets की असामान्य संख्या)।

</details>

### Support Vector Machines (SVM)

Support Vector Machines शक्तिशाली supervised learning models हैं, जिनका उपयोग मुख्य रूप से classification (और SVR के रूप में regression के लिए भी) में किया जाता है। SVM ऐसा **optimal separating hyperplane** खोजने की कोशिश करता है जो दो classes के बीच margin को अधिकतम करे। Training points का केवल एक subset ("support vectors", जो boundary के सबसे करीब होते हैं) इस hyperplane की स्थिति तय करता है। Margin (support vectors और hyperplane के बीच की दूरी) को अधिकतम करके, SVMs आमतौर पर अच्छा generalization हासिल करते हैं।<sup>[[8]](#references)</sup>

SVM की ताकत का मुख्य आधार **kernel functions** का उपयोग करके non-linear संबंधों को संभालने की इसकी क्षमता है। डेटा को अप्रत्यक्ष रूप से higher-dimensional feature space में रूपांतरित किया जा सकता है, जहाँ linear separator मौजूद हो सकता है। सामान्य kernels में polynomial, radial basis function (RBF), और sigmoid शामिल हैं। उदाहरण के लिए, यदि network traffic classes raw feature space में linearly separable नहीं हैं, तो RBF kernel उन्हें higher dimension में map कर सकता है, जहाँ SVM एक linear split खोजता है (जो मूल space में non-linear boundary के अनुरूप होता है)। Kernels चुनने की यह सुविधा SVMs को कई तरह की समस्याएँ हल करने में सक्षम बनाती है।

SVMs high-dimensional feature spaces (जैसे text data या malware opcode sequences) वाली स्थितियों में और उन मामलों में अच्छा प्रदर्शन करने के लिए जाने जाते हैं जहाँ samples की संख्या की तुलना में features की संख्या अधिक होती है। 2000 के दशक में malware classification और anomaly-based intrusion detection जैसे कई शुरुआती cybersecurity अनुप्रयोगों में ये लोकप्रिय थे और अक्सर उच्च accuracy दिखाते थे।

हालाँकि, SVMs बहुत बड़े datasets पर आसानी से scale नहीं होते (training complexity, samples की संख्या के साथ super-linear होती है, और memory usage अधिक हो सकता है क्योंकि कई support vectors को store करना पड़ सकता है)। व्यवहार में, लाखों records वाले network intrusion detection जैसे कार्यों के लिए, सावधानीपूर्वक subsampling या approximate methods के उपयोग के बिना SVM बहुत धीमा हो सकता है।

#### **SVM की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Classification (binary या one-vs-one/one-vs-rest के ज़रिए multiclass) और regression variants। अक्सर स्पष्ट margin separation वाले binary classification में उपयोग किया जाता है।

-   **व्याख्येयता:** मध्यम -- SVMs, decision trees या logistic regression जितने interpretable नहीं होते। आप यह पहचान सकते हैं कि कौन-से data points support vectors हैं और यह कुछ हद तक समझ सकते हैं कि कौन-से features प्रभावशाली हो सकते हैं (linear kernel के मामले में weights के माध्यम से), लेकिन व्यवहार में SVMs (खासकर non-linear kernels वाले) को black-box classifiers माना जाता है।

-   **लाभ:** High-dimensional spaces में प्रभावी; kernel trick से जटिल decision boundaries model कर सकता है; margin को अधिकतम किए जाने पर overfitting के प्रति मज़बूत (खासकर उचित regularization parameter C के साथ); classes के बीच बड़ी दूरी न होने पर भी अच्छा काम करता है (सबसे उपयुक्त compromise boundary खोजता है)।

-   **सीमाएँ:** बड़े datasets के लिए **computationally intensive** (डेटा बढ़ने के साथ training और prediction, दोनों का प्रदर्शन खराब होता है)। Kernel और regularization parameters (C, kernel type, RBF के लिए gamma आदि) को सावधानी से tune करना पड़ता है। सीधे probabilistic outputs नहीं देता (हालाँकि probabilities पाने के लिए Platt scaling का उपयोग किया जा सकता है)। SVMs kernel parameters के चयन के प्रति संवेदनशील भी हो सकते हैं --- गलत चयन से underfit या overfit हो सकता है।

*Cybersecurity में उपयोग के मामले:* SVMs का उपयोग **malware detection** (जैसे, निकाले गए features या opcode sequences के आधार पर files का classification), **network anomaly detection** (traffic को normal या malicious के रूप में classify करना), और **phishing detection** (URLs के features का उपयोग करना) में किया गया है। उदाहरण के लिए, SVM किसी email के features (कुछ keywords की संख्या, sender reputation scores आदि) लेकर उसे phishing या legitimate के रूप में classify कर सकता है। इन्हें KDD जैसे feature sets पर **intrusion detection** के लिए भी लागू किया गया है, जहाँ computation की लागत पर अक्सर उच्च accuracy हासिल हुई है।

<details>
<summary>उदाहरण -- Malware Classification के लिए SVM:</summary>
हम फिर से phishing website dataset का उपयोग करेंगे, इस बार SVM के साथ। SVMs धीमे हो सकते हैं, इसलिए ज़रूरत पड़ने पर training के लिए डेटा का एक subset लेंगे (dataset में लगभग 11k instances हैं, जिन्हें SVM उचित रूप से संभाल सकता है)। हम non-linear data के लिए आम विकल्प RBF kernel का उपयोग करेंगे और ROC AUC की गणना के लिए probability estimates सक्षम करेंगे।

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

SVM model ऐसे metrics देगा जिनकी तुलना हम उसी task पर logistic regression से कर सकते हैं। अगर features के आधार पर data अच्छी तरह अलग-अलग समूहों में बँटा हो, तो हमें SVM से high accuracy और AUC मिल सकते हैं। दूसरी ओर, अगर dataset में बहुत noise हो या classes एक-दूसरे से overlap करती हों, तो SVM शायद logistic regression से खास बेहतर प्रदर्शन न करे। व्यवहार में, features और class के बीच complex, non-linear relations होने पर SVM बेहतर नतीजे दे सकता है — RBF kernel ऐसे घुमावदार decision boundaries को पकड़ सकता है जिन्हें logistic regression नहीं पकड़ पाएगा। सभी models की तरह, bias और variance के बीच संतुलन बनाने के लिए `C` (regularization) और kernel parameters (जैसे RBF के लिए `gamma`) को सावधानी से tune करना ज़रूरी है।

</details>

#### Logistic Regression और SVM के बीच अंतर

| पहलू | **Logistic Regression** | **Support Vector Machines** |
|---|---|---|
| **Objective function** | **log-loss** (cross-entropy) को कम करता है। | **margin** को अधिकतम करते हुए **hinge-loss** को कम करता है। |
| **Decision boundary** | _P(y\|x)_ को model करने वाला **best-fit hyperplane** खोजता है। | **maximum-margin hyperplane** खोजता है (निकटतम points तक की सबसे बड़ी दूरी)। |
| **Output** | **Probabilistic** – σ(w·x + b) के ज़रिए calibrated class probabilities देता है। | **Deterministic** – class labels लौटाता है; probabilities के लिए अतिरिक्त काम (जैसे Platt scaling) करना पड़ता है। |
| **Regularisation** | L2 (default) या L1, सीधे under/over-fitting के बीच संतुलन बनाते हैं। | C parameter, margin width और mis-classifications के बीच संतुलन बनाता है; kernel parameters complexity बढ़ाते हैं। |
| **Kernels / Non-linear** | मूल रूप **linear** है; feature engineering से non-linearity जोड़ी जाती है। | built-in **kernel trick** (RBF, poly, आदि) इसे high-dim. space में complex boundaries model करने देता है। |
| **Scalability** | **O(nd)** में convex optimisation हल करता है; बहुत बड़े n को अच्छी तरह संभालता है। | विशेष solvers के बिना training में **O(n²–n³)** memory/time लग सकता है; बहुत बड़े n के लिए कम उपयुक्त है। |
| **Interpretability** | **High** – weights feature के प्रभाव को दिखाते हैं; odds ratio सहजता से समझा जा सकता है। | non-linear kernels के लिए **Low**; support vectors sparse होते हैं, लेकिन उन्हें समझाना आसान नहीं होता। |
| **Outliers के प्रति संवेदनशीलता** | smooth log-loss का उपयोग करता है → कम संवेदनशील। | hard margin के साथ hinge-loss **संवेदनशील** हो सकता है; soft-margin (C) इसे कम करता है। |
| **आम उपयोग के मामले** | Credit scoring, medical risk, A/B testing – जहाँ **probabilities और explainability** महत्वपूर्ण हैं। | Image/text classification, bio-informatics – जहाँ **complex boundaries** और **high-dimensional data** महत्वपूर्ण हैं। |

* **अगर आपको calibrated probabilities, interpretability चाहिए या बहुत बड़े datasets पर काम करना है — तो Logistic Regression चुनें।**
* **अगर आपको ऐसा flexible model चाहिए जो manual feature engineering के बिना non-linear relations पकड़ सके — तो SVM (with kernels) चुनें।**
* दोनों convex objectives को optimise करते हैं, इसलिए **global minima की गारंटी होती है**, लेकिन SVM के kernels से hyper-parameters और computational cost बढ़ते हैं।

### Naive Bayes

Naive Bayes, **probabilistic classifiers** का एक परिवार है, जो features के बीच independence की एक मज़बूत धारणा के साथ Bayes' Theorem लागू करता है। इस "naive" धारणा के बावजूद, Naive Bayes अक्सर कुछ applications में आश्चर्यजनक रूप से अच्छा काम करता है, विशेषकर text या categorical data वाले applications में, जैसे spam detection।<sup>[[9]](#references)</sup>


#### Bayes' Theorem

Bayes' theorem, Naive Bayes classifiers का आधार है। यह random events की conditional और marginal probabilities के बीच संबंध बताता है। इसका formula है:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

जहाँ:
- `P(A|B)` class `A` की posterior probability है, feature `B` दिए जाने पर।
- `P(B|A)` class `A` दिए जाने पर feature `B` की likelihood है।
- `P(A)` class `A` की prior probability है।
- `P(B)` feature `B` की prior probability है।

उदाहरण के लिए, अगर हम यह classify करना चाहते हैं कि कोई text बच्चे ने लिखा है या किसी वयस्क ने, तो हम text के शब्दों को features के रूप में इस्तेमाल कर सकते हैं। कुछ शुरुआती data के आधार पर, Naive Bayes classifier पहले ही हर संभावित class (बच्चा या वयस्क) में प्रत्येक शब्द के होने की probabilities की गणना कर लेगा। जब कोई नया text दिया जाएगा, तो वह text के शब्दों के आधार पर हर संभावित class की probability की गणना करेगा और सबसे अधिक probability वाली class चुनेगा।

जैसा कि आप इस उदाहरण में देख सकते हैं, Naive Bayes classifier बहुत सरल और तेज़ है, लेकिन यह मानता है कि features स्वतंत्र हैं, जो वास्तविक दुनिया के data में हमेशा सच नहीं होता।


#### Naive Bayes Classifiers के प्रकार

Data के प्रकार और features के distribution के आधार पर Naive Bayes classifiers के कई प्रकार होते हैं:
- **Gaussian Naive Bayes**: यह मानता है कि features Gaussian (normal) distribution का पालन करते हैं। यह continuous data के लिए उपयुक्त है।
- **Multinomial Naive Bayes**: यह मानता है कि features multinomial distribution का पालन करते हैं। यह discrete data के लिए उपयुक्त है, जैसे text classification में शब्दों की गिनती।
- **Bernoulli Naive Bayes**: यह मानता है कि features binary (0 या 1) हैं। यह binary data के लिए उपयुक्त है, जैसे text classification में शब्दों की मौजूदगी या अनुपस्थिति।
- **Categorical Naive Bayes**: यह मानता है कि features categorical variables हैं। यह categorical data के लिए उपयुक्त है, जैसे फलों को उनके रंग और आकार के आधार पर classify करना।


#### **Naive Bayes की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Classification (binary या multi-class)। इसका आमतौर पर cybersecurity में text classification के कामों (spam, phishing आदि) के लिए उपयोग किया जाता है।

-   **व्याख्येयता:** मध्यम -- यह decision tree जितना सीधे तौर पर व्याख्येय नहीं है, लेकिन सीखी गई probabilities की जाँच की जा सकती है (उदाहरण के लिए, spam बनाम ham emails में कौन-से शब्द सबसे अधिक संभावित हैं)। ज़रूरत पड़ने पर model के स्वरूप (class दिए जाने पर प्रत्येक feature की probabilities) को समझा जा सकता है।

-   **फायदे:** बड़े datasets पर भी **बहुत तेज़** training और prediction (instances की संख्या * features की संख्या के अनुपात में)। Probabilities का विश्वसनीय अनुमान लगाने के लिए अपेक्षाकृत कम data चाहिए, खासकर उचित smoothing के साथ। Baseline के रूप में यह अक्सर आश्चर्यजनक रूप से सटीक होता है, खासकर तब जब features स्वतंत्र रूप से class के पक्ष में प्रमाण देते हों। High-dimensional data (जैसे text से मिले हज़ारों features) के साथ अच्छा काम करता है। Smoothing parameter सेट करने के अलावा किसी जटिल tuning की ज़रूरत नहीं होती।

-   **सीमाएँ:** यदि features में बहुत अधिक correlation हो, तो independence की धारणा accuracy को सीमित कर सकती है। उदाहरण के लिए, network data में `src_bytes` और `dst_bytes` जैसे features correlated हो सकते हैं; Naive Bayes इस interaction को नहीं समझ पाएगा। Data का आकार बहुत बड़ा होने पर, अधिक expressive models (जैसे ensembles या neural nets) feature dependencies सीखकर NB से बेहतर प्रदर्शन कर सकते हैं। साथ ही, अगर किसी attack की पहचान के लिए features के किसी विशेष combination की ज़रूरत हो (न कि केवल स्वतंत्र रूप से लिए गए अलग-अलग features की), तो NB को कठिनाई होगी।

> [!TIP]
> *cybersecurity में उपयोग के उदाहरण:* इसका पारंपरिक उपयोग **spam detection** है -- शुरुआती spam filters का मुख्य आधार Naive Bayes था। वे किसी email के spam होने की probability की गणना करने के लिए कुछ tokens (शब्दों, phrases, IP addresses) की आवृत्ति का इस्तेमाल करते थे। इसका उपयोग **phishing email detection** और **URL classification** में भी होता है, जहाँ कुछ keywords या विशेषताओं की मौजूदगी (जैसे URL में "login.php", या URL path में `@`) phishing की probability में योगदान देती है। Malware analysis में, ऐसा Naive Bayes classifier बनाया जा सकता है जो software में कुछ API calls या permissions की मौजूदगी का उपयोग करके अनुमान लगाए कि वह malware है या नहीं। अधिक उन्नत algorithms अक्सर बेहतर प्रदर्शन करते हैं, फिर भी अपनी गति और सरलता के कारण Naive Bayes एक अच्छा baseline बना रहता है।

<details>
<summary>उदाहरण -- Phishing Detection के लिए Naive Bayes:</summary>
Naive Bayes को समझाने के लिए, हम NSL-KDD intrusion dataset (binary labels के साथ) पर Gaussian Naive Bayes का उपयोग करेंगे। Gaussian NB यह मानेगा कि प्रत्येक class में हर feature normal distribution का पालन करता है। यह एक मोटा-मोटा विकल्प है, क्योंकि network के कई features discrete या बहुत अधिक skewed होते हैं, लेकिन इससे पता चलता है कि continuous feature data पर NB कैसे लागू किया जा सकता है। हम binary features वाले dataset (जैसे triggered alerts का एक set) पर Bernoulli NB भी चुन सकते थे, लेकिन निरंतरता बनाए रखने के लिए यहाँ NSL-KDD का ही उपयोग करेंगे।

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

यह code attacks का पता लगाने के लिए Naive Bayes classifier को train करता है। Naive Bayes training data के आधार पर `P(service=http | Attack)` और `P(Service=http | Normal)` जैसी probabilities की गणना करेगा और features के बीच independence मानकर चलेगा। फिर यह देखे गए features के आधार पर नए connections को normal या attack के रूप में classify करने के लिए इन probabilities का उपयोग करेगा। NSL-KDD पर NB का प्रदर्शन अधिक उन्नत models जितना अच्छा नहीं हो सकता (क्योंकि feature independence की धारणा सही नहीं है), लेकिन अक्सर यह अच्छा प्रदर्शन करता है और इसकी गति बहुत तेज़ होती है। Real-time email filtering या URLs की प्रारंभिक triage जैसे scenarios में, Naive Bayes model कम resources का उपयोग करके स्पष्ट रूप से malicious मामलों को तुरंत flag कर सकता है।

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors सबसे सरल machine learning algorithms में से एक है। यह एक **non-parametric, instance-based** method है, जो training set के examples से समानता के आधार पर predictions करता है। Classification का विचार यह है: किसी नए data point को classify करने के लिए, training data में उसके सबसे करीब के **k** points ("nearest neighbors") खोजें और उन neighbors में बहुमत वाली class assign करें। "निकटता" को एक distance metric से परिभाषित किया जाता है। Numeric data के लिए आमतौर पर Euclidean distance का उपयोग होता है (दूसरे प्रकार के features या समस्याओं के लिए अन्य distances का उपयोग किया जा सकता है)।<sup>[[10]](#references)</sup>

K-NN के लिए *कोई स्पष्ट training आवश्यक नहीं* है -- "training" चरण में केवल dataset को संग्रहित किया जाता है। सारा काम query (prediction) के दौरान होता है: nearest points खोजने के लिए algorithm को query point से सभी training points तक की distances की गणना करनी पड़ती है। इससे prediction का समय **training samples की संख्या के अनुपात में linear** हो जाता है, जो बड़े datasets के लिए महँगा पड़ सकता है। इस कारण, k-NN छोटे datasets या ऐसे scenarios के लिए सबसे उपयुक्त है जहाँ सरलता के बदले memory और speed का समझौता किया जा सकता है।

सरल होने के बावजूद, k-NN बहुत जटिल decision boundaries को model कर सकता है (क्योंकि प्रभावी रूप से decision boundary examples के distribution से निर्धारित कोई भी आकार ले सकती है)। जब decision boundary बहुत अनियमित हो और आपके पास बहुत सारा data हो, तो यह अच्छा प्रदर्शन करता है -- मूलतः data को "खुद बोलने" देता है। हालाँकि, high dimensions में distance metrics का अर्थ कम स्पष्ट हो सकता है (curse of dimensionality), और बहुत बड़ी संख्या में samples न होने पर method को कठिनाई हो सकती है।

*Cybersecurity में उपयोग के मामले:* k-NN को anomaly detection में लागू किया गया है -- उदाहरण के लिए, intrusion detection system किसी network event को malicious label कर सकता है, अगर उसके अधिकांश nearest neighbors (पिछले events) malicious थे। यदि normal traffic clusters बनाता है और attacks outliers हैं, तो K-NN approach (k=1 या छोटे k के साथ) प्रभावी रूप से **nearest-neighbor anomaly detection** करती है। K-NN का उपयोग binary feature vectors के आधार पर malware families को classify करने के लिए भी किया गया है: किसी नई file को malware family का सदस्य classify किया जा सकता है, यदि वह उस family के ज्ञात instances के बहुत करीब हो (feature space में)। व्यवहार में, k-NN अधिक scalable algorithms जितना आम नहीं है, लेकिन यह अवधारणात्मक रूप से सीधा है और कभी-कभी baseline या छोटे स्तर की समस्याओं के लिए उपयोग किया जाता है।

#### **k-NN की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** Classification (और regression के variants भी मौजूद हैं)। यह *lazy learning* method है -- इसमें कोई स्पष्ट model fitting नहीं होती।

-   **व्याख्येयता:** कम से मध्यम -- कोई global model या संक्षिप्त explanation नहीं होता, लेकिन निर्णय को प्रभावित करने वाले nearest neighbors देखकर परिणामों को समझा जा सकता है (उदाहरण के लिए, "इस network flow को malicious classify किया गया क्योंकि यह इन 3 ज्ञात malicious flows के समान है")। इसलिए, explanations examples पर आधारित हो सकते हैं।

-   **फायदे:** लागू करना और समझना बहुत सरल है। Data distribution के बारे में कोई धारणा नहीं बनाता (non-parametric)। Multi-class समस्याओं को स्वाभाविक रूप से संभाल सकता है। यह इस अर्थ में **adaptive** है कि decision boundaries बहुत जटिल हो सकती हैं और data distribution से आकार लेती हैं।

-   **सीमाएँ:** बड़े datasets के लिए prediction धीमा हो सकता है (कई distances की गणना करनी पड़ती है)। Memory-intensive -- यह सारा training data संग्रहित करता है। High-dimensional feature spaces में प्रदर्शन घटता है, क्योंकि सभी points लगभग समान दूरी पर होने लगते हैं (जिससे "nearest" की अवधारणा कम अर्थपूर्ण हो जाती है)। *k* (neighbors की संख्या) को उचित रूप से चुनना ज़रूरी है -- बहुत छोटा k noisy हो सकता है, जबकि बहुत बड़ा k अन्य classes के अप्रासंगिक points को शामिल कर सकता है। साथ ही, features को उचित रूप से scale करना चाहिए, क्योंकि distance calculations scale के प्रति संवेदनशील होती हैं।

<details>
<summary>उदाहरण -- Phishing Detection के लिए k-NN:</summary>

हम फिर से NSL-KDD (binary classification) का उपयोग करेंगे। चूँकि k-NN computational रूप से महँगा है, इसलिए इस demonstration को संभालने योग्य बनाए रखने के लिए हम training data का एक subset उपयोग करेंगे। उदाहरण के लिए, पूरे 125k में से 20,000 training samples चुनेंगे और k=5 neighbors का उपयोग करेंगे। Training के बाद (वास्तव में केवल data संग्रहित करने के बाद), हम test set पर मूल्यांकन करेंगे। Distance calculation के लिए हम features को scale भी करेंगे, ताकि scale के कारण कोई एक feature हावी न हो।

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

The k-NN model, training set के subset में 5 सबसे निकट connections को देखकर किसी connection को classify करेगा। उदाहरण के लिए, अगर उन पड़ोसियों में से 4 attacks (anomalies) हैं और 1 normal है, तो नए connection को attack के रूप में classify किया जाएगा। इसका performance उचित हो सकता है, हालांकि अक्सर उसी data पर अच्छी तरह tuned Random Forest या SVM जितना अच्छा नहीं होता। हालांकि, जब class distributions बहुत अनियमित और जटिल हों, तब k-NN कभी-कभी अच्छा प्रदर्शन कर सकता है -- यह प्रभावी रूप से memory-based lookup का उपयोग करता है। Cybersecurity में, k-NN (k=1 या छोटे k के साथ) का उपयोग उदाहरणों के आधार पर ज्ञात attack patterns का पता लगाने के लिए किया जा सकता है, या अधिक जटिल systems के एक component के रूप में किया जा सकता है (उदाहरण के लिए, clustering के लिए और फिर cluster membership के आधार पर classification के लिए)।
</details>

### Gradient Boosting Machines (e.g., XGBoost)

Gradient Boosting Machines, structured data के लिए सबसे शक्तिशाली algorithms में से हैं। **Gradient boosting** एक ऐसी technique है जिसमें weak learners (अक्सर decision trees) का ensemble क्रमिक रूप से बनाया जाता है, जहाँ हर नया model पिछले ensemble की गलतियों को सुधारता है। Bagging (Random Forests) के विपरीत, जिसमें trees समानांतर रूप से बनाए जाते हैं और उनका औसत निकाला जाता है, boosting trees को *एक-एक करके* बनाता है; हर tree उन instances पर अधिक ध्यान देता है जिन्हें पिछले trees ने गलत predict किया था।<sup>[[11]](#references)</sup>

हाल के वर्षों में सबसे लोकप्रिय implementations **XGBoost**, **LightGBM**, और **CatBoost** हैं; ये सभी gradient boosting decision tree (GBDT) libraries हैं। Machine learning competitions और applications में ये बेहद सफल रहे हैं और अक्सर **tabular datasets पर अत्याधुनिक performance हासिल करते हैं**। Cybersecurity में, researchers और practitioners ने gradient boosted trees का उपयोग **malware detection** (files या runtime behavior से निकाले गए features का उपयोग करके) और **network intrusion detection** जैसे कार्यों के लिए किया है। उदाहरण के लिए, gradient boosting model कई weak rules (trees) को जोड़ सकता है, जैसे "अगर बहुत सारे SYN packets और असामान्य port हों -> संभवतः scan", और इस तरह एक शक्तिशाली composite detector बना सकता है जो कई सूक्ष्म patterns को ध्यान में रखता है।

Boosted trees इतने प्रभावी क्यों हैं? Sequence में हर tree को मौजूदा ensemble की predictions की *residual errors* (gradients) पर train किया जाता है। इस तरह, model उन क्षेत्रों में धीरे-धीरे **"boost"** करता है जहाँ वह कमजोर है। Base learners के रूप में decision trees का उपयोग करने से final model जटिल interactions और non-linear relations को पकड़ सकता है। इसके अलावा, boosting में regularization का एक built-in रूप होता है: कई छोटे trees जोड़कर (और उनके योगदान को scale करने के लिए learning rate का उपयोग करके), सही parameters चुने जाने पर यह आमतौर पर बहुत अधिक overfitting के बिना अच्छी तरह generalize करता है।

#### **Gradient Boosting की मुख्य विशेषताएँ:**

-   **समस्या का प्रकार:** मुख्य रूप से classification और regression। Security में, आमतौर पर classification (उदाहरण के लिए, किसी connection या file को binary रूप से classify करना)। यह binary, multi-class (उपयुक्त loss के साथ), और ranking problems तक संभालता है।

-   **व्याख्येयता:** कम से मध्यम। एक boosted tree छोटा हो सकता है, लेकिन पूरे model में सैकड़ों trees हो सकते हैं, इसलिए इसे समग्र रूप से इंसान द्वारा समझना मुश्किल है। हालांकि, Random Forest की तरह, यह feature importance scores दे सकता है; और SHAP (SHapley Additive exPlanations) जैसे tools का उपयोग कुछ हद तक individual predictions को समझने के लिए किया जा सकता है।

-   **फायदे:** Structured/tabular data के लिए अक्सर **सबसे अच्छा प्रदर्शन करने वाला** algorithm। जटिल patterns और interactions का पता लगा सकता है। Model की complexity तय करने और overfitting रोकने के लिए इसमें tuning के कई विकल्प होते हैं (trees की संख्या, trees की depth, learning rate, regularization terms)। आधुनिक implementations speed के लिए optimized हैं (उदाहरण के लिए, XGBoost second-order gradient info और कुशल data structures का उपयोग करता है)। उपयुक्त loss functions के साथ या sample weights को adjust करके, यह imbalanced data को बेहतर ढंग से संभालता है।

-   **सीमाएँ:** सरल models की तुलना में इसे tune करना अधिक जटिल है; अगर trees गहरे हों या उनकी संख्या अधिक हो, तो training धीमी हो सकती है (हालांकि उसी data पर comparable deep neural network को train करने की तुलना में आमतौर पर फिर भी तेज़ होती है)। अगर model को tune न किया जाए, तो यह overfit हो सकता है (उदाहरण के लिए, पर्याप्त regularization के बिना बहुत सारे गहरे trees)। कई hyperparameters होने के कारण, gradient boosting का प्रभावी ढंग से उपयोग करने के लिए अधिक विशेषज्ञता या प्रयोग की आवश्यकता हो सकती है। साथ ही, tree-based methods की तरह, यह बहुत sparse high-dimensional data को linear models या Naive Bayes जितनी कुशलता से स्वाभाविक रूप से नहीं संभालता (हालांकि इसका उपयोग फिर भी किया जा सकता है, जैसे text classification में, लेकिन feature engineering के बिना यह पहली पसंद नहीं हो सकता)।

> [!TIP]
> *Cybersecurity में उपयोग के मामले:* लगभग हर उस जगह, जहाँ decision tree या random forest का उपयोग किया जा सकता है, gradient boosting model बेहतर accuracy हासिल कर सकता है। उदाहरण के लिए, **Microsoft के malware detection** competitions में binary files से तैयार किए गए features पर XGBoost का व्यापक उपयोग हुआ है। **Network intrusion detection** research में अक्सर GBDTs (उदाहरण के लिए, CIC-IDS2017 या UNSW-NB15 datasets पर XGBoost) के साथ शीर्ष परिणाम मिलते हैं। ये models कई तरह के features (protocol types, कुछ घटनाओं की frequency, traffic के statistical features आदि) ले सकते हैं और threats का पता लगाने के लिए उन्हें जोड़ सकते हैं। Phishing detection में, gradient boosting URLs के lexical features, domain reputation features, और page content features को जोड़कर बहुत उच्च accuracy हासिल कर सकता है। Ensemble approach data में कई corner cases और सूक्ष्मताओं को संभालने में मदद करता है।

<details>
<summary>उदाहरण -- XGBoost से Phishing Detection:</summary>
हम phishing dataset पर gradient boosting classifier का उपयोग करेंगे। चीज़ों को सरल और self-contained रखने के लिए, हम `sklearn.ensemble.GradientBoostingClassifier` का उपयोग करेंगे (यह धीमा, लेकिन सीधा implementation है)। बेहतर performance और अतिरिक्त features के लिए आमतौर पर `xgboost` या `lightgbm` libraries का उपयोग किया जा सकता है। हम model को train करेंगे और पहले की तरह ही evaluate करेंगे।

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

Gradient boosting model इस phishing dataset पर संभवतः बहुत अधिक accuracy और AUC हासिल करेगा (ऐसे data पर उचित tuning के साथ ये models अक्सर 95% से अधिक accuracy हासिल कर सकते हैं, जैसा कि literature में देखा गया है)। यह दिखाता है कि GBDTs को *"tabular dataset के लिए अत्याधुनिक model"* क्यों माना जाता है -- जटिल patterns को पहचानकर ये अक्सर सरल algorithms से बेहतर प्रदर्शन करते हैं।<sup>[[11]](#references)</sup> Cybersecurity के संदर्भ में, इसका अर्थ हो सकता है कि कम चूक के साथ अधिक phishing sites या attacks पकड़े जा सकें। बेशक, overfitting के प्रति सावधान रहना चाहिए -- deployment के लिए ऐसा model विकसित करते समय हम आम तौर पर cross-validation जैसी techniques का उपयोग करेंगे और validation set पर performance की निगरानी करेंगे।

</details>

### Models को मिलाना: Ensemble Learning और Stacking

Ensemble learning, overall performance बेहतर करने के लिए **कई models को मिलाने** की रणनीति है। हम पहले ही कुछ खास ensemble methods देख चुके हैं: Random Forest (bagging के ज़रिए trees का ensemble) और Gradient Boosting (sequential boosting के ज़रिए trees का ensemble)। लेकिन ensembles दूसरे तरीकों से भी बनाए जा सकते हैं, जैसे **voting ensembles** या **stacked generalization (stacking)**। मुख्य विचार यह है कि अलग-अलग models अलग patterns पहचान सकते हैं या उनकी कमज़ोरियाँ अलग हो सकती हैं; उन्हें मिलाकर हम **एक model की गलतियों की भरपाई दूसरे model की खूबियों से** कर सकते हैं।<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** एक साधारण voting classifier में, हम कई विविध models (जैसे logistic regression, decision tree और SVM) को train करते हैं और उनसे अंतिम prediction पर vote करवाते हैं (classification के लिए majority vote)। अगर हम votes को weight देते हैं (जैसे अधिक accurate models को ज़्यादा weight), तो इसे weighted voting scheme कहते हैं। जब individual models ठीक-ठाक और स्वतंत्र हों, तो इससे आम तौर पर performance बेहतर होती है -- ensemble, किसी एक model की गलती का जोखिम घटाता है, क्योंकि दूसरे models उसे सुधार सकते हैं। यह एक अकेली राय के बजाय experts के panel जैसा है।

-   **Stacking (Stacked Ensemble):** Stacking इससे एक कदम आगे जाता है। साधारण vote के बजाय, यह एक **meta-model** को train करता है, ताकि वह **सीख सके कि base models की predictions को सबसे अच्छे तरीके से कैसे मिलाना है**। उदाहरण के लिए, आप 3 अलग-अलग classifiers (base learners) को train करते हैं, फिर उनके outputs (या probabilities) को features के रूप में meta-classifier में देते हैं (अक्सर logistic regression जैसा सरल model), जो उन्हें मिलाने का सबसे अच्छा तरीका सीखता है। Overfitting से बचने के लिए meta-model को validation set पर या cross-validation के ज़रिए train किया जाता है। Stacking अक्सर साधारण voting से बेहतर प्रदर्शन कर सकता है, क्योंकि यह सीखता है कि *किस परिस्थिति में किन models पर ज़्यादा भरोसा करना है*। Cybersecurity में, एक model network scans पकड़ने में बेहतर हो सकता है, जबकि दूसरा malware beaconing पकड़ने में; stacking model हर एक पर सही तरीके से निर्भर करना सीख सकता है।

Voting या stacking के ज़रिए बनाए गए ensembles, आम तौर पर **accuracy** और robustness बढ़ाते हैं। इनकी कमी यह है कि इनसे complexity बढ़ती है और कभी-कभी interpretability घटती है (हालाँकि कुछ ensemble approaches, जैसे decision trees का average, फिर भी कुछ जानकारी दे सकते हैं, जैसे feature importance)। व्यवहार में, अगर operational constraints अनुमति दें, तो ensemble का उपयोग detection rates बढ़ा सकता है। Cybersecurity challenges (और सामान्य तौर पर Kaggle competitions) में जीतने वाले कई solutions, performance का आखिरी थोड़ा-सा सुधार हासिल करने के लिए ensemble techniques का उपयोग करते हैं।

<details>
<summary>उदाहरण -- Phishing Detection के लिए Voting Ensemble:</summary>
Model stacking समझाने के लिए, आइए phishing dataset पर चर्चा किए गए कुछ models को मिलाएँ। हम base learners के रूप में logistic regression, decision tree और k-NN का उपयोग करेंगे, और उनकी predictions को एकत्रित करने के लिए meta-learner के रूप में Random Forest का उपयोग करेंगे। Meta-learner को base learners के outputs पर (training set पर cross-validation का उपयोग करके) train किया जाएगा। हमें उम्मीद है कि stacked model individual models जितना अच्छा या उनसे थोड़ा बेहतर प्रदर्शन करेगा।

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
stacked ensemble base models की पूरक खूबियों का लाभ उठाता है। उदाहरण के लिए, logistic regression डेटा के linear पहलुओं को संभाल सकता है, decision tree विशिष्ट rule-जैसी अंतःक्रियाओं को पकड़ सकता है, और k-NN feature space के स्थानीय पड़ोसों में अच्छा प्रदर्शन कर सकता है। meta-model (यहाँ random forest) सीख सकता है कि इन इनपुट को कितना महत्व देना है। परिणामी metrics में अक्सर किसी एक मॉडल के metrics की तुलना में सुधार दिखता है (भले ही थोड़ा ही हो)। हमारे phishing उदाहरण में, यदि logistic का F1 0.95 और tree का 0.94 हो, तो stack उन जगहों पर बेहतर प्रदर्शन करके 0.96 प्राप्त कर सकता है जहाँ प्रत्येक मॉडल से त्रुटि होती है।

इस तरह के ensemble methods इस सिद्धांत को प्रदर्शित करते हैं कि *"कई मॉडलों को मिलाने से आम तौर पर बेहतर generalization होता है"*।<sup>[[12]](#references)</sup> साइबर सुरक्षा में, इसे कई detection engines (एक rule-based, दूसरा machine learning-आधारित और तीसरा anomaly-based हो सकता है) और फिर उनके alerts को एकत्र करने वाली एक परत के माध्यम से लागू किया जा सकता है -- यह प्रभावी रूप से ensemble का एक रूप है -- ताकि अधिक भरोसे के साथ अंतिम निर्णय लिया जा सके। ऐसी प्रणालियाँ deploy करते समय, बढ़ी हुई जटिलता पर विचार करना चाहिए और यह सुनिश्चित करना चाहिए कि ensemble को प्रबंधित करना या समझाना बहुत कठिन न हो जाए। लेकिन accuracy के दृष्टिकोण से, ensembles और stacking मॉडल के प्रदर्शन को बेहतर बनाने के शक्तिशाली साधन हैं।

</details>

[deep-learning page](AI-Deep-Learning.md) में बताए गए neural-network तरीके, intrusion detection के लिए इन पारंपरिक मॉडलों के पूरक हो सकते हैं, जब dataset और compute budget अतिरिक्त जटिलता को उचित ठहराते हों।<sup>[[13]](#references)</sup>

## References

- [1] [साइबर सुरक्षा में AI और Machine Learning - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Linear Regression, समझाया गया - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Machine Learning और Multiple Datasets का उपयोग करके Phishing Attacks और Websites का वर्गीकरण (एक तुलनात्मक विश्लेषण)"](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Information Gain के साथ Random Forest Classifier का उपयोग करके Denial of Services Attack का पता लगाना"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Gini Impurity-आधारित Weighted Random Forest (GIWRF) feature selection technique का उपयोग करके intrusion detection system के लिए machine learning मॉडलों का प्रदर्शन विश्लेषण"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machine क्या है? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayes spam filtering - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors (KNN) क्या है? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT का रहस्योद्घाटन: LightGBM, XGBoost और CatBoost कैसे काम करते हैं - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: खूबियों को मिलाकर मॉडल के प्रदर्शन को बेहतर बनाना - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Deep Learning, Intrusion Detection Systems को कैसे बेहतर बनाता है](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
