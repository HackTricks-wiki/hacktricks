# Supervised Learning Algorithms

{{#include ../banners/hacktricks-training.md}}

## Taarifa za Msingi

Supervised learning hutumia data yenye lebo kufunza modeli zinazoweza kufanya utabiri kuhusu ingizo jipya ambalo halijaonekana. Katika cybersecurity, machine learning inayosimamiwa hutumika sana kwa kazi kama vile kugundua uvamizi (kuainisha trafiki ya mtandao kuwa *ya kawaida* au *ya shambulio*), kugundua malware (kutofautisha programu hasidi na programu zisizo hasidi), kugundua phishing (kutambua tovuti au barua pepe za ulaghai), na kuchuja spam, miongoni mwa mengine.<sup>[[1]](#references)</sup> Kila algorithm ina uwezo wake na inafaa kwa aina tofauti za matatizo (uainishaji au regression). Hapa chini tunapitia algorithms muhimu za supervised learning, tunaeleza jinsi zinavyofanya kazi, na tunaonyesha matumizi yake kwenye datasets halisi za cybersecurity. Pia tunajadili jinsi kuchanganya modeli (ensemble learning) kunavyoweza kuboresha utendaji wa utabiri.

## Algorithms

-   **Linear Regression:** Algorithm ya msingi ya regression inayotabiri matokeo ya nambari kwa kuoanisha data na mlinganyo wa mstari.

-   **Logistic Regression:** Algorithm ya uainishaji (licha ya jina lake) inayotumia logistic function kuiga uwezekano wa matokeo ya aina mbili.

-   **Decision Trees:** Modeli zenye muundo wa mti zinazogawanya data kulingana na sifa ili kufanya utabiri; mara nyingi hutumika kwa sababu ni rahisi kueleweka.

-   **Random Forests:** Mkusanyiko wa decision trees (kupitia bagging) unaoboresha usahihi na kupunguza overfitting.

-   **Support Vector Machines (SVM):** Vainishaji vya max-margin vinavyopata hyperplane bora zaidi ya kutenganisha data; vinaweza kutumia kernels kwa data isiyo ya mstari.

-   **Naive Bayes:** Kainishaji cha uwezekano kinachotegemea nadharia ya Bayes na dhana kwamba sifa hazitegemeani, kinachotumika sana katika kuchuja spam.

-   **k-Nearest Neighbors (k-NN):** Kainishaji rahisi cha "instance-based" kinachoweka lebo kwa sampuli kulingana na darasa linalowakilishwa na wengi kati ya majirani zake wa karibu.

-   **Gradient Boosting Machines:** Modeli za ensemble (kwa mfano, XGBoost, LightGBM) zinazounda kit预测aji chenye nguvu kwa kuongeza learners dhaifu mmoja baada ya mwingine (kwa kawaida decision trees).

Kila sehemu hapa chini inatoa maelezo yaliyoboreshwa ya algorithm na **mfano wa msimbo wa Python** unaotumia maktaba kama `pandas` na `scikit-learn` (na `PyTorch` kwa mfano wa neural network). Mifano hii hutumia datasets za cybersecurity zinazopatikana hadharani (kama NSL-KDD ya kugundua uvamizi na dataset ya Phishing Websites) na kufuata muundo mmoja:

1.  **Pakia dataset** (ipakue kupitia URL ikiwa inapatikana).

2.  **Fanyia data preprocessing** (kwa mfano, encode sifa za kategoria, scale thamani, gawa data katika seti za mafunzo/majaribio).

3.  **Funza modeli** kwa kutumia data ya mafunzo.

4.  **Tathmini** kwenye seti ya majaribio kwa kutumia metrics: accuracy, precision, recall, F1-score, na ROC AUC kwa uainishaji (na mean squared error kwa regression).

Tuchunguze kila algorithm:

### Linear Regression

Linear regression ni algorithm ya **regression** inayotumika kutabiri thamani za nambari endelevu. Inadhania kuwa kuna uhusiano wa mstari kati ya sifa za ingizo (vigeu huru) na matokeo (kigeu tegemezi). Modeli hujaribu kupata mstari ulionyooka (au hyperplane katika vipimo vya juu zaidi) unaoeleza vizuri zaidi uhusiano kati ya sifa na lengo. Kwa kawaida, hili hufanywa kwa kupunguza jumla ya miraba ya makosa kati ya thamani zilizotabiriwa na halisi (mbinu ya Ordinary Least Squares).<sup>[[2]](#references)</sup>

Njia rahisi zaidi ya kuwakilisha linear regression ni kutumia mstari:

```plaintext
y = mx + b
```

Ambapo:

- `y` ni thamani iliyotabiriwa (matokeo)
- `m` ni mteremko wa mstari (mgawo)
- `x` ni kipengele cha ingizo
- `b` ni sehemu ya kukatiza mhimili y

Lengo la regression ya mstari ni kupata mstari unaolingana vizuri zaidi na kupunguza tofauti kati ya thamani zilizotabiriwa na thamani halisi katika seti ya data. Bila shaka, hii ni rahisi sana: ungekuwa mstari ulionyooka unaotenganisha kategoria 2, lakini vipimo zaidi vikiongezwa, mstari huwa changamano zaidi:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Matumizi katika usalama wa mtandao:* Linear regression yenyewe haitumiki sana kwa kazi kuu za usalama (ambazo mara nyingi huhusu uainishaji), lakini inaweza kutumika kutabiri matokeo ya nambari. Kwa mfano, mtu anaweza kutumia linear regression **kutabiri kiasi cha trafiki ya mtandao** au **kukadiria idadi ya mashambulizi katika kipindi fulani** kwa kutumia data ya kihistoria. Inaweza pia kutabiri alama ya hatari au muda unaotarajiwa kabla ya shambulizi kugunduliwa, kwa kuzingatia vipimo fulani vya mfumo. Kwa vitendo, algoriti za uainishaji (kama vile logistic regression au miti) hutumiwa mara nyingi zaidi kutambua uvamizi au malware, lakini linear regression ni msingi muhimu na hufaa kwa uchanganuzi unaolenga regression.

#### **Sifa kuu za Linear Regression:**

-   **Aina ya Tatizo:** Regression (kutabiri thamani zinazoendelea). Haifai kwa uainishaji wa moja kwa moja isipokuwa kizingiti kitumike kwenye matokeo.

-   **Uwezo wa Kutafsiri:** Juu -- coefficients ni rahisi kutafsiri na huonyesha athari ya mstari ya kila kipengele.

-   **Faida:** Rahisi na ya haraka; ni msingi mzuri kwa kazi za regression; hufanya kazi vizuri pale uhusiano halisi unapokaribia kuwa wa mstari.

-   **Mapungufu:** Haiwezi kunasa uhusiano changamano au usio wa mstari (bila uhandisi wa vipengele unaofanywa kwa mikono); inaweza kusababisha underfitting ikiwa uhusiano si wa mstari; huathiriwa na outliers, ambazo zinaweza kupotosha matokeo.

-   **Kupata Mstari Unaolingana Zaidi:** Ili kupata mstari unaolingana zaidi unaotenganisha kategoria zinazowezekana, tunatumia mbinu inayoitwa **Ordinary Least Squares (OLS)**. Mbinu hii hupunguza jumla ya miraba ya tofauti kati ya thamani zilizozingatiwa na thamani zilizotabiriwa na modeli ya mstari.

<details>
<summary>Example -- Kutabiri Muda wa Muunganisho (Regression) katika Seti ya Data ya Uvamizi
</summary>
Hapa chini tunaonyesha matumizi ya linear regression kwa kutumia seti ya data ya usalama wa mtandao ya NSL-KDD. Tutachukulia hili kama tatizo la regression kwa kutabiri `duration` ya miunganisho ya mtandao kwa kutumia vipengele vingine. (Kwa uhalisia, `duration` ni kipengele kimoja cha NSL-KDD; tunakitumia hapa kwa ajili ya kuonyesha regression.) Tunapakia seti ya data, tunaitayarisha awali (kwa kusimba vipengele vya kategoria), tunafunza modeli ya linear regression, na kutathmini Mean Squared Error (MSE) na alama ya R² kwenye seti ya majaribio.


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

Katika mfano huu, modeli ya linear regression hujaribu kutabiri `duration` ya muunganisho kutokana na vipengele vingine vya mtandao. Tunapima utendaji kwa kutumia Mean Squared Error (MSE) na R². R² iliyo karibu na 1.0 ingeonyesha kuwa modeli inaeleza sehemu kubwa ya tofauti katika `duration`, ilhali R² ya chini au hasi huonyesha kuwa modeli haijaendana vizuri na data. (Usishangae ikiwa R² ni ya chini hapa -- kutabiri `duration` kwa kutumia vipengele vilivyotolewa kunaweza kuwa kugumu, na huenda linear regression isiweze kunasa mifumo hiyo ikiwa ni changamano.)
</details>

### Logistic Regression

Logistic regression ni algoriti ya **uainishaji** inayokadiria uwezekano wa tukio kuwa la kundi fulani (kwa kawaida kundi la "chanya"). Licha ya jina lake, *logistic* regression hutumika kwa matokeo bainifu (tofauti na linear regression, ambayo hutumika kwa matokeo endelevu). Hutumika hasa kwa **uainishaji wa jozi** (makundi mawili, kwa mfano, hasidi dhidi ya salama), lakini inaweza kupanuliwa kushughulikia matatizo ya makundi mengi (kwa kutumia mbinu za softmax au one-vs-rest).<sup>[[3]](#references)</sup>

Logistic regression hutumia logistic function (pia inajulikana kama sigmoid function) kubadilisha thamani zilizotabiriwa kuwa uwezekano. Kumbuka kuwa sigmoid function ina thamani kati ya 0 na 1 na hukua kwa mkunjo wenye umbo la S kulingana na mahitaji ya uainishaji, jambo linaloifanya ifae kwa kazi za uainishaji wa jozi. Kwa hiyo, kila kipengele cha kila ingizo huzidishwa kwa uzani wake uliokabidhiwa, kisha matokeo hupitishwa kwenye sigmoid function ili kutoa uwezekano:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Where:

- `p(y=1|x)` ni uwezekano kwamba matokeo `y` ni 1 kutokana na ingizo `x`
- `e` ni msingi wa logaritimu asilia
- `z` ni mchanganyiko wa mstari wa vipengele vya ingizo, ambao kwa kawaida huwakilishwa kama `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Zingatia kwamba katika umbo lake rahisi zaidi ni mstari ulionyooka, lakini katika hali changamano zaidi huwa hyperplane yenye vipimo kadhaa (kimoja kwa kila kipengele).

> [!TIP]
> *Matumizi katika cybersecurity:* Kwa kuwa matatizo mengi ya usalama kimsingi huhusisha maamuzi ya ndiyo/hapana, logistic regression hutumika sana. Kwa mfano, mfumo wa kutambua uvamizi unaweza kutumia logistic regression kubaini kama muunganisho wa mtandao ni shambulio, kwa kutegemea vipengele vya muunganisho huo. Katika utambuzi wa phishing, logistic regression inaweza kuchanganya vipengele vya tovuti (urefu wa URL, uwepo wa alama ya "@", n.k.) ili kupata uwezekano wa kuwa ni phishing. Imetumika katika vichujio vya awali vya spam na bado ni baseline imara kwa kazi nyingi za uainishaji.

#### Logistic Regression kwa uainishaji usio wa binary

Logistic regression imeundwa kwa ajili ya uainishaji wa binary, lakini inaweza kupanuliwa ili kushughulikia matatizo ya madarasa mengi kwa kutumia mbinu kama **one-vs-rest** (OvR) au **softmax regression**. Katika OvR, modeli tofauti ya logistic regression hufunzwa kwa kila darasa, ikilichukulia kuwa darasa chanya dhidi ya madarasa mengine yote. Darasa lenye uwezekano uliotabiriwa kuwa juu zaidi huchaguliwa kama utabiri wa mwisho. Softmax regression hujumlisha logistic regression kwa madarasa mengi kwa kutumia softmax function kwenye safu ya matokeo, na hivyo kutoa usambazaji wa uwezekano kwa madarasa yote.

#### **Sifa kuu za Logistic Regression:**

-   **Aina ya Tatizo:** Uainishaji (kwa kawaida wa binary). Hutabiri uwezekano wa darasa chanya.

-   **Urahisi wa Kutafsiri:** Juu -- kama ilivyo kwa linear regression, vigawo vya vipengele vinaweza kuonyesha jinsi kila kipengele kinavyoathiri log-odds za matokeo. Uwazi huu mara nyingi huthaminiwa katika usalama, kwa sababu husaidia kuelewa ni vipengele vipi vinavyochangia tahadhari.

-   **Faida:** Rahisi na ya haraka kufunza; hufanya kazi vizuri pale ambapo uhusiano kati ya vipengele na log-odds za matokeo ni wa mstari. Hutoa uwezekano, na hivyo kuwezesha ukadiriaji wa hatari. Kwa regularization inayofaa, hujumlisha vizuri na inaweza kushughulikia multicollinearity vizuri zaidi kuliko linear regression ya kawaida.

-   **Vikwazo:** Hudhani kuwa mpaka wa uamuzi katika nafasi ya vipengele ni wa mstari (hushindwa ikiwa mpaka halisi ni changamano/usio wa mstari). Inaweza kufanya vibaya zaidi kwenye matatizo ambapo mwingiliano au athari zisizo za mstari ni muhimu, isipokuwa uongeze mwenyewe vipengele vya polynomial au mwingiliano. Pia, logistic regression haina ufanisi mkubwa ikiwa madarasa hayatenganishwi kwa urahisi na mchanganyiko wa mstari wa vipengele.


<details>
<summary>Example -- Utambuzi wa Tovuti za Phishing kwa Logistic Regression:</summary>

Tutatumia **Phishing Websites Dataset** (kutoka hazina ya UCI), iliyo na vipengele vilivyotolewa kutoka kwenye tovuti (kama vile kama URL ina anwani ya IP, umri wa domain, uwepo wa vipengele vya kutiliwa shaka katika HTML, n.k.) na lebo inayoonyesha kama tovuti ni ya phishing au halali.<sup>[[4]](#references)</sup> Tunafunza modeli ya logistic regression ili kuainisha tovuti, kisha kutathmini usahihi wake, precision, recall, F1-score, na ROC AUC kwenye mgawanyo wa majaribio.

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

Katika mfano huu wa kutambua phishing, logistic regression hutoa uwezekano wa kila tovuti kuwa ya phishing. Kwa kutathmini accuracy, precision, recall, na F1, tunaweza kuelewa utendaji wa modeli. Kwa mfano, recall ya juu humaanisha kuwa modeli hutambua tovuti nyingi za phishing (jambo muhimu kwa usalama ili kupunguza mashambulizi yasiyotambuliwa), huku precision ya juu ikimaanisha kuwa kuna tahadhari chache za uongo (jambo muhimu ili kuepuka kuwachosha wachambuzi). ROC AUC (Area Under the ROC Curve) hutoa kipimo cha utendaji kisichotegemea threshold (1.0 ndiyo bora zaidi, 0.5 si bora kuliko kubahatisha). Logistic regression mara nyingi hufanya vizuri katika kazi kama hizi, lakini ikiwa mpaka wa maamuzi kati ya tovuti za phishing na halali ni changamano, huenda ikahitajika kutumia modeli zisizo za mstari zenye uwezo zaidi.

</details>

### Miti ya Uamuzi

Mti wa uamuzi ni **algoriti ya supervised learning** inayoweza kutumika kwa kazi za uainishaji na urejeleaji. Hujifunza modeli ya maamuzi yenye muundo wa mti wa ngazi kwa kutumia vipengele vya data. Kila nodi ya ndani ya mti huwakilisha jaribio kwenye kipengele fulani, kila tawi huwakilisha matokeo ya jaribio hilo, na kila nodi ya mwisho huwakilisha darasa lililotabiriwa (kwa uainishaji) au thamani (kwa urejeleaji).<sup>[[5]](#references)</sup>

Ili kujenga mti, algoriti kama CART (Classification and Regression Tree) hutumia vipimo kama **Gini impurity** au **information gain (entropy)** kuchagua kipengele na threshold bora zaidi za kugawa data katika kila hatua. Lengo la kila mgawanyo ni kugawa data ili kuongeza usawa wa kigezo lengwa katika vikundi vinavyotokana na mgawanyo huo (kwa uainishaji, kila nodi hulenga kuwa safi kadiri iwezekanavyo, ikiwa na darasa moja kuu).

Miti ya uamuzi **inaeleweka kwa urahisi sana** -- mtu anaweza kufuata njia kutoka kwenye mzizi hadi kwenye nodi ya mwisho ili kuelewa mantiki ya utabiri (k.m., *"IKIWA `service = telnet` NA `src_bytes > 1000` NA `failed_logins > 3` BASI ainisha kama shambulizi"*). Hili ni muhimu katika usalama wa mtandao kwa kueleza sababu ya tahadhari fulani kutolewa. Miti inaweza kushughulikia data za nambari na za kategoria moja kwa moja, na huhitaji maandalizi madogo (k.m., hakuna haja ya kusawazisha vipengele).

Hata hivyo, mti mmoja wa uamuzi unaweza kujifunza kupita kiasi kwa urahisi kutoka kwenye data za mafunzo, hasa ukikuzwa kwa kina (ukiwa na migawanyo mingi). Mbinu kama pruning (kupunguza kina cha mti au kuhitaji idadi ya chini ya sampuli kwa kila nodi ya mwisho) hutumiwa mara nyingi kuzuia kujifunza kupita kiasi.

Kuna vipengele 3 vikuu vya mti wa uamuzi:
- **Nodi ya Mzizi**: Nodi ya juu ya mti, inayowakilisha mkusanyiko mzima wa data.
- **Nodi za Ndani**: Nodi zinazowakilisha vipengele na maamuzi yanayotegemea vipengele hivyo.
- **Nodi za Mwisho**: Nodi zinazowakilisha matokeo au utabiri wa mwisho.

Mti unaweza kuishia kuonekana hivi:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Matumizi katika cybersecurity:* Decision trees zimetumika katika mifumo ya intrusion detection ili kupata **rules** za kutambua mashambulizi. Kwa mfano, mifumo ya awali ya IDS iliyotumia ID3/C4.5 ilizalisha rules zinazosomeka na binadamu za kutofautisha trafiki ya kawaida na trafiki hasidi. Pia hutumika katika uchanganuzi wa malware kuamua kama faili ni hasidi kulingana na sifa zake (ukubwa wa faili, section entropy, API calls, n.k.). Uwazi wa decision trees huzifanya kuwa muhimu panapohitajika uwazi -- mchambuzi anaweza kukagua tree ili kuthibitisha mantiki ya utambuzi.

#### **Sifa kuu za Decision Trees:**

-   **Aina ya Tatizo:** Classification na regression. Hutumika sana kuainisha mashambulizi dhidi ya trafiki ya kawaida, n.k.

-   **Urahisi wa Kutafsiri:** Juu sana -- maamuzi ya modeli yanaweza kuonyeshwa na kueleweka kama seti ya rules za if-then. Hii ni faida kubwa katika usalama kwa ajili ya kuamini na kuthibitisha tabia ya modeli.

-   **Faida:** Zinaweza kunasa uhusiano usio wa mstari na mwingiliano kati ya features (kila mgawanyo unaweza kuonekana kama mwingiliano). Hakuna haja ya kusawazisha features au kutumia one-hot encoding kwa vigeu vya kategoria -- trees hushughulikia hayo moja kwa moja. Utabiri wa haraka (prediction ni kufuata tu njia katika tree).

-   **Vizuizi:** Zina uwezekano wa kufanya overfitting zisipodhibitiwa (tree yenye kina kirefu inaweza kukariri seti ya mafunzo). Zinaweza kukosa uthabiti -- mabadiliko madogo katika data yanaweza kusababisha muundo tofauti wa tree. Zikitumika kama modeli moja, usahihi wake unaweza usilingane na mbinu za kisasa zaidi (ensembles kama Random Forests kwa kawaida hufanya vizuri zaidi kwa kupunguza variance).

-   **Kupata Mgawanyo Bora:**
  - **Gini Impurity**: Hupima kiwango cha uchafu wa node. Gini impurity ya chini huashiria mgawanyo bora zaidi. Fomula ni:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Ambapo `p_i` ni uwiano wa mifano katika darasa `i`.
  
  - **Entropia**: Hupima kiwango cha kutokuwa na uhakika katika seti ya data. Entropia ndogo huashiria mgawanyo bora zaidi. Fomula ni:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Ambapo `p_i` ni uwiano wa mifano iliyo katika darasa `i`.
  
  - **Faida ya Taarifa**: Kupungua kwa entropy au uchafuzi wa Gini baada ya mgawanyo. Kadiri faida ya taarifa inavyokuwa kubwa, ndivyo mgawanyo unavyokuwa bora. Hukokotolewa kama ifuatavyo:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Zaidi ya hayo, mti hukoma wakati:
- Mifano yote katika nodi ni ya darasa moja. Hii inaweza kusababisha kufitisha kupita kiasi.
- Kina cha juu zaidi cha mti (kilichowekwa moja kwa moja kwenye msimbo) kinafikiwa. Hii ni njia ya kuzuia kufitisha kupita kiasi.
- Idadi ya mifano katika nodi iko chini ya kiwango fulani. Hii pia ni njia ya kuzuia kufitisha kupita kiasi.
- Ongezeko la taarifa kutokana na migawanyo zaidi liko chini ya kiwango fulani. Hii pia ni njia ya kuzuia kufitisha kupita kiasi.

<details>
<summary>Mfano -- Mti wa Maamuzi wa Kugundua Uvamizi:</summary>
Tutafunza mti wa maamuzi kwa kutumia mkusanyiko wa data wa NSL-KDD ili kuainisha miunganisho ya mtandao kuwa *ya kawaida* au *uvamizi*. NSL-KDD ni toleo lililoboreshwa la mkusanyiko wa data wa zamani wa KDD Cup 1999, lenye vipengele kama aina ya itifaki, huduma, muda, idadi ya majaribio ya kuingia yaliyoshindwa, n.k., na lebo inayoonyesha aina ya uvamizi au "ya kawaida". Tutapanga aina zote za uvamizi katika darasa la "hitilafu" (uainishaji wa aina mbili: ya kawaida dhidi ya hitilafu). Baada ya mafunzo, tutatathmini utendaji wa mti kwa kutumia seti ya majaribio.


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

Katika mfano huu wa decision tree, tulipunguza kina cha tree hadi 10 ili kuepuka overfitting kupita kiasi (kigezo cha `max_depth=10`). Vipimo vinaonyesha jinsi tree inavyotofautisha trafiki ya kawaida na ya mashambulizi. Recall ya juu humaanisha kwamba inagundua mashambulizi mengi (jambo muhimu kwa IDS), ilhali precision ya juu humaanisha kuwa kuna tahadhari chache za uongo. Decision trees mara nyingi hupata accuracy nzuri kwenye data iliyopangwa, lakini tree moja huenda isifikie utendaji bora zaidi unaowezekana. Hata hivyo, *interpretability* ya modeli ni faida kubwa -- tunaweza kuchunguza migawanyo ya tree ili kuona, kwa mfano, ni vipengele vipi (k.m., `service`, `src_bytes`, n.k.) vinavyochangia zaidi kuashiria muunganisho kuwa hasidi.

</details>

### Random Forests

Random Forest ni mbinu ya **ensemble learning** inayojengwa juu ya decision trees ili kuboresha utendaji. Random forest hufunza decision trees nyingi (ndiyo maana huitwa "forest") na kuchanganya matokeo yake ili kutoa utabiri wa mwisho (kwa classification, kwa kawaida kwa kura ya wengi). Mawazo mawili makuu katika random forest ni **bagging** (bootstrap aggregating) na **feature randomness**:

-   **Bagging:** Kila tree hufunzwa kwa sampuli nasibu ya bootstrap kutoka kwenye data ya mafunzo (huchaguliwa kwa kurudisha sampuli zilizochaguliwa). Hii huleta utofauti kati ya trees.

-   **Feature Randomness:** Katika kila mgawanyo wa tree, sehemu ndogo nasibu ya features huzingatiwa kwa ajili ya mgawanyo (badala ya features zote). Hii hupunguza zaidi uhusiano kati ya trees.

Kwa kukokotoa wastani wa matokeo ya trees nyingi, random forest hupunguza variance ambayo decision tree moja inaweza kuwa nayo. Kwa maneno rahisi, trees za kibinafsi zinaweza kufanya overfit au kutoa matokeo yenye kelele, lakini kura ya trees nyingi tofauti hulainisha makosa hayo. Matokeo yake mara nyingi ni modeli yenye **accuracy ya juu zaidi** na uwezo bora wa kujumlisha matokeo kuliko decision tree moja. Aidha, random forests zinaweza kutoa makadirio ya umuhimu wa features (kwa kuangalia kwa wastani jinsi kila mgawanyo wa feature unavyopunguza impurity).

Random forests zimekuwa **zana kuu katika cybersecurity** kwa kazi kama intrusion detection, malware classification na spam detection. Mara nyingi hufanya vizuri bila marekebisho mengi na zinaweza kushughulikia seti kubwa za features. Kwa mfano, katika intrusion detection, random forest inaweza kufanya vizuri zaidi kuliko decision tree moja kwa kugundua mifumo fiche zaidi ya mashambulizi na kupunguza false positives. Utafiti umeonyesha kuwa random forests hufanya vizuri ikilinganishwa na algorithms nyingine katika kuainisha mashambulizi kwenye datasets kama NSL-KDD na UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Sifa kuu za Random Forests:**

-   **Aina ya Tatizo:** Hutumika hasa kwa classification (pia hutumika kwa regression). Inafaa sana kwa data iliyopangwa yenye vipimo vingi, ambayo hupatikana kwa kawaida kwenye security logs.

-   **Interpretability:** Ni ndogo kuliko ya decision tree moja -- huwezi kuibua au kueleza kwa urahisi trees mamia kwa wakati mmoja. Hata hivyo, alama za umuhimu wa features hutoa ufahamu fulani kuhusu sifa zinazochangia zaidi.

-   **Faida:** Kwa ujumla, accuracy yake ni ya juu kuliko ya modeli zinazotumia tree moja kutokana na athari ya ensemble. Haielekei sana kufanya overfit -- hata kama trees za kibinafsi zinafanya overfit, ensemble hujumlisha matokeo vizuri zaidi. Hushughulikia features za nambari na za kategoria, na inaweza kudhibiti data inayokosekana kwa kiwango fulani. Pia hustahimili outliers kwa kiasi.

-   **Mapungufu:** Ukubwa wa modeli unaweza kuwa mkubwa (trees nyingi, na kila moja inaweza kuwa na kina kikubwa). Utabiri ni wa polepole kuliko wa tree moja (kwa kuwa matokeo ya trees nyingi lazima yaunganishwe). Ina interpretability ndogo -- ingawa unajua features muhimu, mantiki halisi haiwezi kufuatiliwa kwa urahisi kama kanuni rahisi. Ikiwa dataset ina vipimo vingi sana na ni sparse, kufunza forest kubwa sana kunaweza kutumia rasilimali nyingi za kompyuta.

-   **Mchakato wa Mafunzo:**
  1. **Bootstrap Sampling**: Chagua data ya mafunzo nasibu kwa kurudisha sampuli zilizochaguliwa, ili kuunda sehemu ndogo nyingi (sampuli za bootstrap).
  2. **Tree Construction**: Kwa kila sampuli ya bootstrap, tengeneza decision tree kwa kutumia sehemu ndogo nasibu ya features katika kila mgawanyo. Hii huleta utofauti kati ya trees.
  3. **Aggregation**: Kwa kazi za classification, utabiri wa mwisho hutolewa kwa kura ya wengi kati ya utabiri wa trees zote. Kwa kazi za regression, utabiri wa mwisho ni wastani wa utabiri wa trees zote.

<details>
<summary>Example -- Random Forest for Intrusion Detection (NSL-KDD):</summary>
Tutatumia dataset ileile ya NSL-KDD (iliyo na lebo za binary za kawaida dhidi ya anomaly) na kufunza classifier ya Random Forest. Tunatarajia random forest itafanya vizuri sawa na au zaidi ya decision tree moja, kutokana na wastani wa ensemble unaopunguza variance. Tutaitathmini kwa kutumia vipimo vilevile.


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

Random forest kwa kawaida hupata matokeo mazuri katika kazi hii ya kugundua uvamizi. Tunaweza kuona maboresho katika vipimo kama F1 au AUC ikilinganishwa na decision tree moja, hasa katika recall au precision, kutegemea data. Hii inalingana na ufahamu kwamba *"Random Forest (RF) ni ensemble classifier na hufanya vizuri ikilinganishwa na classifiers nyingine za jadi katika uainishaji bora wa mashambulizi."*.<sup>[[6]](#references)</sup> Katika mazingira ya shughuli za usalama, modeli ya random forest inaweza kutambua mashambulizi kwa kutegemewa zaidi huku ikipunguza tahadhari za uongo, kutokana na wastani wa kanuni nyingi za maamuzi. Umuhimu wa vipengele kutoka kwenye forest unaweza kutuonyesha ni vipengele vipi vya mtandao vinavyoashiria zaidi mashambulizi (kwa mfano, huduma fulani za mtandao au hesabu zisizo za kawaida za pakiti).

</details>

### Support Vector Machines (SVM)

Support Vector Machines ni modeli zenye nguvu za supervised learning zinazotumika hasa kwa uainishaji (na pia regression kama SVR). SVM hujaribu kupata **optimal separating hyperplane** inayoongeza margin kati ya madarasa mawili. Ni sehemu ndogo tu ya pointi za mafunzo ("support vectors" zilizo karibu zaidi na mpaka) inayoamua nafasi ya hyperplane hii. Kwa kuongeza margin (umbali kati ya support vectors na hyperplane), SVM huwa na uwezo mzuri wa kufanya generalization.<sup>[[8]](#references)</sup>

Muhimu katika nguvu ya SVM ni uwezo wa kutumia **kernel functions** kushughulikia mahusiano yasiyo ya mstari. Data inaweza kubadilishwa kwa njia fiche na kupelekwa kwenye feature space yenye vipimo vya juu zaidi, ambamo huenda kukawa na kitenganishi cha mstari. Kernels za kawaida ni pamoja na polynomial, radial basis function (RBF), na sigmoid. Kwa mfano, ikiwa madarasa ya trafiki ya mtandao hayawezi kutenganishwa kwa mstari katika feature space ghafi, RBF kernel inaweza kuyaweka kwenye vipimo vya juu zaidi ambamo SVM hupata mgawanyo wa mstari (unaolingana na mpaka usio wa mstari katika space asilia). Uwezo wa kuchagua kernels huwezesha SVM kutatua aina mbalimbali za matatizo.

SVM zinajulikana kwa kufanya vizuri katika hali zenye feature spaces zenye vipimo vingi (kama data ya maandishi au mfuatano wa opcode za malware) na katika hali ambapo idadi ya features ni kubwa ikilinganishwa na idadi ya sampuli. Zilitumika sana katika programu nyingi za awali za cybersecurity, kama vile uainishaji wa malware na ugunduzi wa uvamizi unaotegemea anomaly katika miaka ya 2000, na mara nyingi zilionyesha usahihi wa juu.

Hata hivyo, SVM haziwezi kupanuliwa kwa urahisi ili kushughulikia datasets kubwa sana (ugumu wa mafunzo huongezeka zaidi ya uwiano wa moja kwa moja kulingana na idadi ya sampuli, na matumizi ya memory yanaweza kuwa makubwa kwa kuwa huenda ikahitaji kuhifadhi support vectors nyingi). Kwa vitendo, katika kazi kama kugundua uvamizi wa mtandao yenye mamilioni ya rekodi, SVM inaweza kuwa polepole mno bila kuchagua sampuli ndogo kwa uangalifu au kutumia mbinu za makadirio.

#### **Sifa kuu za SVM:**

-   **Aina ya Tatizo:** Uainishaji (binary au multiclass kupitia one-vs-one/one-vs-rest) na matoleo ya regression. Mara nyingi hutumika katika uainishaji wa binary wenye utenganisho wazi wa margin.

-   **Uwezo wa Kutafsiriwa:** Wastani -- SVM hazitafsirikiki kwa urahisi kama decision trees au logistic regression. Ingawa unaweza kutambua data points zipi ni support vectors na kupata mwanga fulani kuhusu features zipi zinaweza kuwa na ushawishi (kupitia weights katika hali ya linear kernel), kwa vitendo SVM (hasa zenye non-linear kernels) huchukuliwa kuwa classifiers zisizoelezeka kwa urahisi.

-   **Faida:** Hufanya kazi vizuri katika spaces zenye vipimo vingi; zinaweza kuunda mipaka changamano ya maamuzi kupitia kernel trick; hustahimili overfitting ikiwa margin imeongezwa (hasa kwa kutumia kigezo sahihi cha regularization C); hufanya kazi vizuri hata madarasa yasipotenganishwa kwa umbali mkubwa (hupata mpaka bora wa maelewano).

-   **Mapungufu:** **Hutumia rasilimali nyingi za kompyuta** kwa datasets kubwa (mafunzo na utabiri huwa hafifu kadiri data inavyoongezeka). Zinahitaji kurekebishwa kwa uangalifu kwa kernel na vigezo vya regularization (C, aina ya kernel, gamma ya RBF, n.k.). Hazitoi matokeo ya uwezekano moja kwa moja (ingawa Platt scaling inaweza kutumika kupata uwezekano). Pia, SVM zinaweza kuathiriwa na uchaguzi wa vigezo vya kernel --- uchaguzi usiofaa unaweza kusababisha underfit au overfit.

*Matumizi katika cybersecurity:* SVM zimetumika katika **ugunduzi wa malware** (kwa mfano, kuainisha faili kwa kutegemea features zilizotolewa au mfuatano wa opcode), **ugunduzi wa anomaly za mtandao** (kuainisha trafiki kuwa ya kawaida au hasidi), na **ugunduzi wa phishing** (kwa kutumia features za URL). Kwa mfano, SVM inaweza kutumia features za barua pepe (hesabu za maneno muhimu fulani, alama za sifa ya mtumaji, n.k.) na kuainisha barua hiyo kuwa ya phishing au halali. Pia zimetumika katika **ugunduzi wa uvamizi** kwenye seti za features kama KDD, na mara nyingi kufikia usahihi wa juu kwa gharama ya muda wa kompyuta.

<details>
<summary>Example -- SVM for Malware Classification:</summary>
Tutatumia tena dataset ya tovuti za phishing, safari hii kwa kutumia SVM. Kwa kuwa SVM zinaweza kuwa polepole, tutatumia sehemu ndogo ya data kwa mafunzo ikihitajika (dataset hii ina takribani instances 11k, ambayo SVM inaweza kushughulikia kwa urahisi kiasi). Tutatumia RBF kernel, ambayo ni chaguo la kawaida kwa data isiyo ya mstari, na kuwezesha makadirio ya uwezekano ili kukokotoa ROC AUC.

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

Muundo wa SVM utatoa vipimo tunavyoweza kulinganisha na logistic regression kwenye kazi hiyo hiyo. Tunaweza kugundua kuwa SVM ina usahihi wa juu na AUC ikiwa vipengele vinatenganisha data vizuri. Kwa upande mwingine, ikiwa dataset ina kelele nyingi au madarasa yanayopishana, SVM huenda isiwe bora zaidi kwa kiasi kikubwa kuliko logistic regression. Kwa vitendo, SVM zinaweza kutoa matokeo bora zaidi panapokuwa na uhusiano changamano usio wa mstari kati ya vipengele na darasa -- kernel ya RBF inaweza kunasa mipaka ya maamuzi iliyopinda ambayo logistic regression isingeweza kunasa. Kama ilivyo kwa miundo yote, tuning makini ya `C` (regularization) na vigezo vya kernel (kama `gamma` kwa RBF) inahitajika ili kusawazisha bias na variance.

</details>

#### Tofauti Kati ya Logistic Regression na SVM

| Kipengele | **Logistic Regression** | **Support Vector Machines** |
|---|---|---|
| **Lengo la utendaji** | Hupunguza **log‑loss** (cross-entropy). | Huongeza **margin** huku ikipunguza **hinge‑loss**. |
| **Mpaka wa maamuzi** | Hupata **hyperplane inayolingana vyema zaidi** ili kuiga _P(y\|x)_. | Hupata **hyperplane yenye margin kubwa zaidi** (nafasi kubwa zaidi kutoka kwa pointi zilizo karibu zaidi). |
| **Matokeo** | **Ya uwezekano** – hutoa uwezekano wa darasa uliokalibishwa kupitia σ(w·x + b). | **Ya moja kwa moja** – hurejesha lebo za madarasa; uwezekano unahitaji hatua za ziada (k.m. Platt scaling). |
| **Regularisation** | L2 (chaguo-msingi) au L1, husawazisha moja kwa moja underfitting na overfitting. | Kigezo cha C husawazisha upana wa margin dhidi ya uainishaji usio sahihi; vigezo vya kernel huongeza uchangamano. |
| **Kernels / Isiyo ya mstari** | Muundo wake wa asili ni **wa mstari**; kutokuwa kwa mstari huongezwa kupitia uhandisi wa vipengele. | **Kernel trick** iliyojengewa ndani (RBF, poly, n.k.) huiwezesha kuiga mipaka changamano katika nafasi ya dimensi nyingi. |
| **Uwezo wa kupanuka** | Hutatua uboreshaji wa convex katika **O(nd)**; hushughulikia n kubwa sana vizuri. | Mafunzo yanaweza kuwa na gharama ya kumbukumbu/muda ya **O(n²–n³)** bila solver maalum; haifai sana kwa n kubwa mno. |
| **Urahisi wa kufasiri** | **Juu** – uzani huonyesha mchango wa vipengele; uwiano wa odds ni rahisi kuelewa. | **Chini** kwa kernels zisizo za mstari; support vectors ni sparse lakini si rahisi kueleza. |
| **Unyeti kwa outliers** | Hutumia log‑loss laini → haina unyeti mkubwa. | Hinge‑loss yenye hard margin inaweza kuwa **nyeti**; soft-margin (C) hupunguza hali hiyo. |
| **Matumizi ya kawaida** | Uwekaji wa alama za mikopo, hatari za kiafya, majaribio ya A/B – pale ambapo **uwezekano na urahisi wa kueleza** ni muhimu. | Uainishaji wa picha/maandishi, bioinformatics – pale ambapo **mipaka changamano** na **data ya dimensi nyingi** ni muhimu. |

* **Ikiwa unahitaji uwezekano uliokalibishwa, urahisi wa kufasiri, au kufanya kazi na dataset kubwa sana — chagua Logistic Regression.**
* **Ikiwa unahitaji modeli inayoweza kubadilika na kunasa uhusiano usio wa mstari bila uhandisi wa vipengele wa mikono — chagua SVM (zenye kernels).**
* Zote huboresha malengo ya convex, kwa hiyo **minimum za kimataifa huhakikishwa**, lakini kernels za SVM huongeza vigezo vya ziada na gharama ya ukokotoaji.

### Naive Bayes

Naive Bayes ni familia ya **viainishaji vya uwezekano** inayotumia Nadharia ya Bayes kwa kudhani kwa nguvu kuwa vipengele havitegemeani. Licha ya dhana hii "naive", Naive Bayes mara nyingi hufanya kazi vizuri kwa kushangaza katika matumizi fulani, hasa yale yanayohusisha maandishi au data za kategoria, kama vile ugunduzi wa barua taka.<sup>[[9]](#references)</sup>


#### Nadharia ya Bayes

Nadharia ya Bayes ndiyo msingi wa viainishaji vya Naive Bayes. Inahusisha uwezekano wa masharti na uwezekano wa jumla wa matukio nasibu. Fomula ni:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Mahali ambapo:
- `P(A|B)` ni uwezekano wa posterior wa darasa `A` ikizingatiwa kipengele `B`.
- `P(B|A)` ni uwezekano wa kipengele `B` ikizingatiwa darasa `A`.
- `P(A)` ni uwezekano wa awali wa darasa `A`.
- `P(B)` ni uwezekano wa awali wa kipengele `B`.

Kwa mfano, tukitaka kubainisha kama maandishi yameandikwa na mtoto au mtu mzima, tunaweza kutumia maneno yaliyo kwenye maandishi kama vipengele. Kwa kutumia baadhi ya data ya awali, Naive Bayes classifier itahesabu mapema uwezekano wa kila neno kuwa kwenye kila darasa linalowezekana (mtoto au mtu mzima). Inapopewa maandishi mapya, itahesabu uwezekano wa kila darasa linalowezekana ikizingatia maneno yaliyo kwenye maandishi, kisha ichague darasa lenye uwezekano mkubwa zaidi.

Kama unavyoona kwenye mfano huu, Naive Bayes classifier ni rahisi sana na ya haraka, lakini hudhani kuwa vipengele havitegemeani, jambo ambalo si kweli kila wakati kwenye data halisi.


#### Aina za Naive Bayes Classifiers

Kuna aina kadhaa za Naive Bayes classifiers, kutegemea aina ya data na usambazaji wa vipengele:
- **Gaussian Naive Bayes**: Hudhani kuwa vipengele vinafuata usambazaji wa Gaussian (normal). Inafaa kwa data endelevu.
- **Multinomial Naive Bayes**: Hudhani kuwa vipengele vinafuata usambazaji wa multinomial. Inafaa kwa data bainifu, kama hesabu za maneno katika uainishaji wa maandishi.
- **Bernoulli Naive Bayes**: Hudhani kuwa vipengele ni vya mfumo wa jozi (0 au 1). Inafaa kwa data ya mfumo wa jozi, kama kuwepo au kutokuwepo kwa maneno katika uainishaji wa maandishi.
- **Categorical Naive Bayes**: Hudhani kuwa vipengele ni vigeu vya kategoria. Inafaa kwa data ya kategoria, kama kuainisha matunda kulingana na rangi na umbo lake.


#### **Sifa kuu za Naive Bayes:**

-   **Aina ya Tatizo:** Uainishaji (wa mfumo wa jozi au wa madarasa mengi). Hutumika sana kwa kazi za uainishaji wa maandishi katika cybersecurity (spam, phishing, n.k.).

-   **Uwezo wa kueleweka:** Wastani -- si rahisi kueleweka moja kwa moja kama decision tree, lakini mtu anaweza kukagua uwezekano uliojifunzwa (kwa mfano, ni maneno gani yanayowezekana zaidi kwenye barua pepe za spam dhidi ya ham). Muundo wa modeli (uwezekano wa kila kipengele ikizingatiwa darasa) unaweza kueleweka inapohitajika.

-   **Faida:** Mafunzo na utabiri **wa haraka sana**, hata kwenye seti kubwa za data (hukua kwa mstari kulingana na idadi ya mifano * idadi ya vipengele). Huhitaji data kiasi kidogo tu ili kukadiria uwezekano kwa uhakika, hasa kwa kutumia smoothing inayofaa. Mara nyingi huwa sahihi kwa kushangaza kama modeli ya msingi, hasa pale vipengele vinapotoa ushahidi wa darasa bila kutegemeana. Hufanya kazi vizuri na data yenye vipengele vingi (kwa mfano, maelfu ya vipengele kutoka kwenye maandishi). Haihitaji urekebishaji tata isipokuwa kuweka kigezo cha smoothing.

-   **Mapungufu:** Dhana ya kutotegemeana inaweza kupunguza usahihi ikiwa vipengele vinahusiana sana. Kwa mfano, kwenye data za mtandao, vipengele kama `src_bytes` na `dst_bytes` vinaweza kuhusiana; Naive Bayes haitanasa mwingiliano huo. Kadiri ukubwa wa data unavyoongezeka sana, modeli zenye uwezo mkubwa zaidi (kama ensembles au neural nets) zinaweza kuizidi NB kwa kujifunza utegemeano kati ya vipengele. Pia, ikiwa mchanganyiko fulani wa vipengele unahitajika ili kutambua shambulio (badala ya vipengele binafsi kutoa ushahidi bila kutegemeana), NB itapata ugumu.

> [!TIP]
> *Matumizi katika cybersecurity:* Matumizi ya kawaida ni **ugunduzi wa spam** -- Naive Bayes ilikuwa msingi wa vichujio vya awali vya spam, ikitumia marudio ya tokeni fulani (maneno, vifungu vya maneno, anwani za IP) kukokotoa uwezekano kwamba barua pepe ni spam. Pia hutumika katika **ugunduzi wa barua pepe za phishing** na **uainishaji wa URL**, ambapo kuwepo kwa maneno muhimu au sifa fulani (kama "login.php" kwenye URL, au `@` kwenye njia ya URL) huongeza uwezekano wa phishing. Katika uchanganuzi wa malware, mtu anaweza kufikiria Naive Bayes classifier inayotumia kuwepo kwa miito fulani ya API au ruhusa kwenye programu kutabiri kama ni malware. Ingawa algoriti za kisasa zaidi mara nyingi hufanya vizuri zaidi, Naive Bayes bado ni modeli nzuri ya msingi kwa sababu ya kasi na urahisi wake.

<details>
<summary>Mfano -- Naive Bayes kwa Ugunduzi wa Phishing:</summary>
Ili kuonyesha Naive Bayes, tutatumia Gaussian Naive Bayes kwenye seti ya data ya uvamizi ya NSL-KDD (yenye lebo za mfumo wa jozi). Gaussian NB itachukulia kuwa kila kipengele kinafuata usambazaji wa kawaida kwa kila darasa. Huu ni uchaguzi wa kukadiria tu kwa sababu vipengele vingi vya mtandao ni bainifu au vina mkengeuko mkubwa, lakini unaonyesha jinsi mtu anavyoweza kutumia NB kwenye data ya vipengele endelevu. Tunaweza pia kuchagua Bernoulli NB kwenye seti ya data yenye vipengele vya mfumo wa jozi (kama seti ya arifa zilizowashwa), lakini tutaendelea kutumia NSL-KDD hapa ili kudumisha mwendelezo.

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

Msimbo huu hufunza classifier ya Naive Bayes kutambua mashambulizi. Naive Bayes hukokotoa vitu kama `P(service=http | Attack)` na `P(Service=http | Normal)` kulingana na data ya mafunzo, huku ikichukulia kuwa vipengele havitegemeani. Kisha hutumia uwezekano huu kuainisha miunganisho mipya kuwa ya kawaida au ya shambulio, kulingana na vipengele vilivyoonekana. Utendaji wa NB kwenye NSL-KDD huenda usiwe wa juu kama wa modeli za kisasa zaidi (kwa kuwa dhana ya kutotegemeana kwa vipengele haizingatiwi), lakini mara nyingi huwa mzuri na una faida ya kasi ya juu sana. Katika hali kama vile kuchuja barua pepe kwa wakati halisi au kufanya uchunguzi wa awali wa URLs, modeli ya Naive Bayes inaweza kuripoti haraka visa vinavyoonekana wazi kuwa hasidi huku ikitumia rasilimali chache.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors ni mojawapo ya algoriti rahisi zaidi za machine learning. Ni mbinu **isiyo-parametriki, inayotegemea mifano** inayotoa utabiri kulingana na ufanano na mifano iliyo katika seti ya data ya mafunzo. Wazo la uainishaji ni: ili kuainisha sehemu mpya ya data, tafuta sehemu **k** zilizo karibu zaidi katika data ya mafunzo ("majirani wake wa karibu zaidi"), kisha uipe darasa lililo na wingi zaidi kati ya majirani hao. "Ukaribu" hufafanuliwa kwa kipimo cha umbali, kwa kawaida umbali wa Euclidean kwa data ya nambari (vipimo vingine vya umbali vinaweza kutumika kwa aina tofauti za vipengele au matatizo).<sup>[[10]](#references)</sup>

K-NN haihitaji *mafunzo rasmi* -- awamu ya "mafunzo" ni kuhifadhi tu seti ya data. Kazi yote hufanyika wakati wa hoja (utabiri): algoriti lazima ikokotoe umbali kutoka sehemu ya hoja hadi sehemu zote za mafunzo ili kupata zilizo karibu zaidi. Hii hufanya muda wa utabiri **uwiane moja kwa moja na idadi ya sampuli za mafunzo**, jambo linaloweza kuwa ghali kwa seti kubwa za data. Kwa sababu hii, k-NN inafaa zaidi kwa seti ndogo za data au hali ambapo unaweza kubadilishana kumbukumbu na kasi kwa urahisi.

Licha ya urahisi wake, k-NN inaweza kuunda mipaka changamano sana ya maamuzi (kwa kuwa, kimsingi, mpaka wa uamuzi unaweza kuwa na umbo lolote linaloamuliwa na mgawanyo wa mifano). Hufanya vizuri inapokuwa na mpaka wa uamuzi usio wa kawaida sana na una data nyingi -- kimsingi huruhusu data "ijieleze yenyewe". Hata hivyo, katika vipimo vingi, vipimo vya umbali vinaweza kupoteza maana (laana ya vipimo vingi), na mbinu hii inaweza kupata ugumu isipokuwa uwe na idadi kubwa sana ya sampuli.

*Matumizi katika usalama wa mtandao:* k-NN imetumika katika utambuzi wa hitilafu -- kwa mfano, mfumo wa kutambua uvamizi unaweza kuweka lebo ya tukio la mtandao kuwa hasidi ikiwa majirani wake wengi wa karibu zaidi (matukio ya awali) walikuwa hasidi. Ikiwa trafiki ya kawaida huunda makundi na mashambulizi ni vitu vilivyo nje ya makundi hayo, mbinu ya K-NN (yenye k=1 au k ndogo) kimsingi hufanya **utambuzi wa hitilafu kwa majirani wa karibu zaidi**. K-NN pia imetumika kuainisha familia za malware kwa kutumia vekta za vipengele vya binary: faili mpya inaweza kuainishwa kuwa ya familia fulani ya malware ikiwa iko karibu sana (katika nafasi ya vipengele) na mifano inayojulikana ya familia hiyo. Kwa vitendo, k-NN haitumiki sana kama algoriti zinazoweza kupanuka zaidi, lakini inaeleweka kwa urahisi kimawazo na wakati mwingine hutumika kama msingi wa kulinganisha au kwa matatizo madogo.

#### **Sifa kuu za k-NN:**

-   **Aina ya Tatizo:** Uainishaji (na matoleo ya regression pia yapo). Ni mbinu ya *lazy learning* -- hakuna uundaji rasmi wa modeli.

-   **Uwezo wa kueleweka:** Chini hadi wastani -- hakuna modeli ya jumla wala maelezo mafupi, lakini matokeo yanaweza kueleweka kwa kuangalia majirani wa karibu zaidi walioathiri uamuzi (k.m., "mtiririko huu wa mtandao uliainishwa kuwa hasidi kwa sababu unafanana na mitiririko hii 3 inayojulikana kuwa hasidi"). Kwa hiyo, maelezo yanaweza kutegemea mifano.

-   **Faida:** Rahisi sana kutekeleza na kuelewa. Haiweki dhana kuhusu mgawanyo wa data (isiyo-parametriki). Inaweza kushughulikia matatizo ya madarasa mengi moja kwa moja. Ni **inayobadilika kulingana na data** kwa maana kwamba mipaka ya uamuzi inaweza kuwa changamano sana na kuundwa na mgawanyo wa data.

-   **Mapungufu:** Utabiri unaweza kuwa wa polepole kwa seti kubwa za data (lazima ihesabu umbali mwingi). Hutumia kumbukumbu nyingi -- huhifadhi data yote ya mafunzo. Utendaji hushuka katika nafasi za vipengele zenye vipimo vingi kwa sababu pointi zote huwa karibu kuwa na umbali sawa (jambo linalopunguza maana ya dhana ya "karibu zaidi"). Ni lazima uchague *k* (idadi ya majirani) ipasavyo -- k ndogo mno inaweza kusababisha matokeo yenye kelele, na k kubwa mno inaweza kujumuisha pointi zisizohusika kutoka madarasa mengine. Pia, vipengele vinapaswa kusawazishwa ipasavyo kwa sababu hesabu za umbali huathiriwa na kiwango.

<details>
<summary>Example -- k-NN for Phishing Detection:</summary>

Tutatumia tena NSL-KDD (uainishaji wa binary). Kwa kuwa k-NN inahitaji hesabu nyingi, tutatumia sehemu ndogo ya data ya mafunzo ili mfano huu uweze kutekelezeka. Tuchague, kwa mfano, sampuli 20,000 za mafunzo kati ya 125k zote, na tutumie majirani k=5. Baada ya mafunzo (ambayo kwa kweli ni kuhifadhi tu data), tutatathmini modeli kwa kutumia seti ya majaribio. Pia tutasawazisha vipengele kwa ajili ya kukokotoa umbali ili kuhakikisha kuwa hakuna kipengele kimoja kinachotawala kwa sababu ya kiwango chake.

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

Modeli ya k-NN itaainisha muunganisho kwa kuangalia miunganisho 5 iliyo karibu zaidi katika sehemu ndogo ya seti ya mafunzo. Kwa mfano, ikiwa 4 kati ya majirani hao ni attacks (anomalies) na 1 ni wa kawaida, muunganisho mpya utaainishwa kuwa attack. Utendaji wake unaweza kuwa wa kuridhisha, ingawa mara nyingi si mzuri kama wa Random Forest au SVM iliyosanidiwa vizuri kwa data ileile. Hata hivyo, k-NN inaweza kufanya vizuri wakati mwingine pale ambapo usambazaji wa madarasa si wa kawaida sana na ni changamano -- kwa hakika, hutumia utafutaji unaotegemea kumbukumbu. Katika cybersecurity, k-NN (ikiwa na k=1 au k ndogo) inaweza kutumika kugundua mifumo ya attack inayojulikana kwa kutumia mifano, au kama sehemu ya mifumo changamano zaidi (kwa mfano, kwa clustering kisha kuainisha kulingana na uanachama wa kundi).
</details>

### Gradient Boosting Machines (e.g., XGBoost)

Gradient Boosting Machines ni miongoni mwa algoriti zenye nguvu zaidi kwa data iliyopangwa. **Gradient boosting** ni mbinu ya kujenga mkusanyiko wa learners dhaifu (mara nyingi miti ya maamuzi) kwa mfuatano, ambapo kila modeli mpya hurekebisha makosa ya mkusanyiko uliotangulia. Tofauti na bagging (Random Forests), ambayo hujenga miti kwa wakati mmoja na kuzikusanya kwa wastani, boosting hujenga miti *mmoja baada ya mwingine*, kila mmoja ukizingatia zaidi mifano ambayo miti iliyotangulia iliitabiri vibaya.<sup>[[11]](#references)</sup>

Utekelezaji maarufu zaidi katika miaka ya hivi karibuni ni **XGBoost**, **LightGBM**, na **CatBoost**; zote ni maktaba za gradient boosting decision tree (GBDT). Zimefanikiwa sana katika mashindano na matumizi ya machine learning, na mara nyingi **hupata utendaji wa kisasa zaidi kwenye seti za data za jedwali**. Katika cybersecurity, watafiti na watendaji wametumia miti ya gradient boosting kwa kazi kama **ugunduzi wa malware** (kwa kutumia vipengele vilivyotolewa kutoka kwenye faili au tabia wakati wa utekelezaji) na **ugunduzi wa uvamizi wa mtandao**. Kwa mfano, modeli ya gradient boosting inaweza kuchanganya sheria nyingi dhaifu (miti) kama vile "ikiwa kuna pakiti nyingi za SYN na port isiyo ya kawaida -> huenda ni uchanganuzi" na kuunda kigunduzi imara kinachozingatia mifumo mingi fiche.

Kwa nini miti ya boosted hufanya kazi vizuri sana? Kila mti katika mfuatano hufunzwa kwa kutumia *makosa yaliyobaki* (gradients) ya utabiri wa mkusanyiko wa sasa. Kwa njia hii, modeli huboresha hatua kwa hatua maeneo ambayo haifanyi vizuri. Matumizi ya miti ya maamuzi kama learners za msingi huwezesha modeli ya mwisho kunasa mwingiliano changamano na mahusiano yasiyo ya mstari. Pia, boosting ina aina ya regularization iliyojengewa ndani: kwa kuongeza miti mingi midogo (na kutumia learning rate kupima mchango wake), mara nyingi huweza kuj generalize vizuri bila overfitting kubwa, mradi vigezo sahihi vichaguliwe.

#### **Sifa kuu za Gradient Boosting:**

-   **Aina ya Tatizo:** Hasa classification na regression. Katika usalama, kwa kawaida ni classification (kwa mfano, kuainisha muunganisho au faili kama mojawapo ya madarasa mawili). Hushughulikia matatizo ya binary, ya madarasa mengi (kwa kutumia loss inayofaa), na hata matatizo ya ranking.

-   **Uwezo wa Kutafsiriwa:** Mdogo hadi wa wastani. Ingawa mti mmoja wa boosted ni mdogo, modeli kamili inaweza kuwa na mamia ya miti, hivyo haiwezi kutafsiriwa na binadamu kwa ujumla wake. Hata hivyo, kama Random Forest, inaweza kutoa alama za umuhimu wa vipengele, na zana kama SHAP (SHapley Additive exPlanations) zinaweza kutumika kutafsiri utabiri mahususi kwa kiwango fulani.

-   **Faida:** Mara nyingi ndiyo algoriti **inayofanya vizuri zaidi** kwa data iliyopangwa/ya jedwali. Inaweza kugundua mifumo na mwingiliano changamano. Ina vigezo vingi vya kurekebisha (idadi ya miti, kina cha miti, learning rate, masharti ya regularization) ili kurekebisha utata wa modeli na kuzuia overfitting. Utekelezaji wa kisasa umeboreshwa kwa kasi (kwa mfano, XGBoost hutumia taarifa za gradient za daraja la pili na miundo bora ya data). Huwa na uwezo bora zaidi wa kushughulikia data isiyosawazika inapotumiwa pamoja na loss functions zinazofaa au kwa kurekebisha uzito wa sampuli.

-   **Vikwazo:** Ni changamano zaidi kusanidi kuliko modeli rahisi; mafunzo yanaweza kuwa ya polepole ikiwa miti ni mirefu au idadi ya miti ni kubwa (ingawa kwa kawaida bado huwa ya haraka kuliko kufunza deep neural network inayolingana kwenye data ileile). Modeli inaweza kufanya overfit ikiwa haijasaniwa vizuri (kwa mfano, miti mirefu mingi bila regularization ya kutosha). Kwa sababu ya hyperparameters nyingi, kutumia gradient boosting kwa ufanisi kunaweza kuhitaji utaalamu zaidi au majaribio. Pia, kama mbinu zinazotegemea miti, haishughulikii moja kwa moja data yenye vipengele vingi na sparse kwa ufanisi sawa na modeli za linear au Naive Bayes (ingawa bado inaweza kutumika, kwa mfano, katika text classification, lakini huenda isiwe chaguo la kwanza bila feature engineering).

> [!TIP]
> *Matumizi katika cybersecurity:* Karibu popote ambapo decision tree au random forest inaweza kutumika, modeli ya gradient boosting inaweza kupata usahihi bora zaidi. Kwa mfano, mashindano ya **ugunduzi wa malware ya Microsoft** yametumia sana XGBoost kwenye vipengele vilivyobuniwa kutoka kwenye faili za binary. Utafiti wa **ugunduzi wa uvamizi wa mtandao** mara nyingi huripoti matokeo bora kwa kutumia GBDTs (kwa mfano, XGBoost kwenye seti za data za CIC-IDS2017 au UNSW-NB15). Modeli hizi zinaweza kutumia aina mbalimbali za vipengele (aina za protocol, marudio ya matukio fulani, vipengele vya takwimu za trafiki, n.k.) na kuvichanganya ili kugundua vitisho. Katika ugunduzi wa phishing, gradient boosting inaweza kuchanganya vipengele vya kiisimu vya URL, vipengele vya sifa ya domain, na vipengele vya maudhui ya ukurasa ili kupata usahihi wa juu sana. Mbinu ya ensemble husaidia kushughulikia hali nyingi za kipekee na mambo fiche katika data.

<details>
<summary>Mfano -- XGBoost kwa Ugunduzi wa Phishing:</summary>
Tutatumia classifier ya gradient boosting kwenye seti ya data ya phishing. Ili kurahisisha na kuweka mfano huu uweze kujitegemea, tutatumia `sklearn.ensemble.GradientBoostingClassifier` (ambayo ni utekelezaji rahisi lakini wa polepole zaidi). Kwa kawaida, mtu anaweza kutumia maktaba za `xgboost` au `lightgbm` kwa utendaji bora na vipengele vya ziada. Tutafunza modeli na kutathmini matokeo yake kwa njia inayofanana na hapo awali.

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

Modeli ya gradient boosting huenda ikapata usahihi na AUC ya juu sana kwenye seti hii ya data ya phishing (mara nyingi modeli hizi zinaweza kuzidi usahihi wa 95% zikitunzwa ipasavyo kwenye data kama hii, kama ilivyoonekana kwenye machapisho ya kitaaluma. Hii inaonyesha kwa nini GBDT huchukuliwa kuwa *"modeli bora zaidi kwa sasa kwa seti za data za jedwali"* -- mara nyingi hushinda algoriti rahisi kwa kutambua mifumo changamano.<sup>[[11]](#references)</sup> Katika muktadha wa usalama wa mtandao, hii inaweza kumaanisha kutambua tovuti au mashambulizi mengi zaidi ya phishing huku kukiwa na makosa machache ya kukosa. Bila shaka, ni lazima tuwe waangalifu dhidi ya overfitting -- kwa kawaida tungetumia mbinu kama cross-validation na kufuatilia utendaji kwenye seti ya uthibitishaji tunapotengeneza modeli kama hii kwa ajili ya matumizi.

</details>

### Kuchanganya Modeli: Ensemble Learning na Stacking

Ensemble learning ni mkakati wa **kuchanganya modeli nyingi** ili kuboresha utendaji kwa ujumla. Tayari tumeona mbinu mahususi za ensemble: Random Forest (mkusanyiko wa miti kwa kutumia bagging) na Gradient Boosting (mkusanyiko wa miti kwa kutumia sequential boosting). Lakini ensembles zinaweza kuundwa kwa njia nyingine pia, kama vile **voting ensembles** au **stacked generalization (stacking)**. Wazo kuu ni kwamba modeli tofauti zinaweza kutambua mifumo tofauti au kuwa na udhaifu tofauti; kwa kuzichanganya, tunaweza **kufidia makosa ya kila modeli kwa kutumia uwezo wa nyingine**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** Katika classifier rahisi ya voting, tunafunza modeli kadhaa tofauti (kwa mfano, logistic regression, decision tree, na SVM) na kuzipa kura kuhusu utabiri wa mwisho (kura nyingi zaidi kwa uainishaji). Tukipima uzito wa kura (kwa mfano, kuipa modeli sahihi zaidi uzito mkubwa), huu ni mpango wa voting wenye uzani. Hii kwa kawaida huboresha utendaji wakati modeli mahususi zina uwezo mzuri na zinajitegemea kwa kiasi; ensemble hupunguza hatari ya kosa la modeli moja kwa sababu nyingine zinaweza kulirekebisha. Ni kama kuwa na jopo la wataalamu badala ya kutegemea maoni ya mtu mmoja.

-   **Stacking (Stacked Ensemble):** Stacking huenda hatua moja zaidi. Badala ya kura rahisi, hufunza **meta-modeli** ili **ijifunze namna bora ya kuchanganya utabiri** wa modeli msingi. Kwa mfano, unafunza classifiers 3 tofauti (base learners), kisha unaingiza matokeo yao (au probabilities) kama features kwenye meta-classifier (mara nyingi modeli rahisi kama logistic regression) inayojifunza namna bora ya kuzichanganya. Meta-modeli hufunzwa kwa kutumia seti ya uthibitishaji au cross-validation ili kuepuka overfitting. Stacking mara nyingi inaweza kushinda voting rahisi kwa kujifunza *ni modeli zipi za kuamini zaidi katika hali zipi*. Katika usalama wa mtandao, modeli moja inaweza kuwa bora zaidi katika kutambua network scans huku nyingine ikiwa bora zaidi katika kutambua malware beaconing; modeli ya stacking inaweza kujifunza kutegemea kila modeli ipasavyo.

Ensembles, iwe kwa voting au stacking, kwa kawaida **huongeza usahihi** na uimara. Hasara yake ni kuongezeka kwa uchangamano na wakati mwingine kupungua kwa urahisi wa kufasirika (ingawa baadhi ya mbinu za ensemble, kama wastani wa decision trees, bado zinaweza kutoa maarifa fulani, kwa mfano kuhusu umuhimu wa features). Kwa vitendo, ikiwa vikwazo vya kiutendaji vinaruhusu, kutumia ensemble kunaweza kuongeza viwango vya utambuzi. Suluhisho nyingi zilizoshinda katika changamoto za usalama wa mtandao (na mashindano ya Kaggle kwa ujumla) hutumia mbinu za ensemble ili kuboresha utendaji hata zaidi.

<details>
<summary>Mfano -- Voting Ensemble ya Kugundua Phishing:</summary>
Ili kuonyesha model stacking, tuchanganye baadhi ya modeli tulizojadili kwenye seti ya data ya phishing. Tutatumia logistic regression, decision tree, na k-NN kama base learners, na kutumia Random Forest kama meta-learner ili kuunganisha utabiri wao. Meta-learner itafunzwa kwa matokeo ya base learners (kwa kutumia cross-validation kwenye seti ya mafunzo). Tunatarajia modeli ya stacking ifanye kazi vizuri sawa na, au vizuri kidogo kuliko, modeli mahususi.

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
Stacked ensemble hutumia uwezo unaokamilishana wa base models. Kwa mfano, logistic regression inaweza kushughulikia vipengele vya data vilivyo linear, decision tree inaweza kunasa mwingiliano mahususi unaofanana na sheria, na k-NN inaweza kufanya vizuri katika maeneo ya karibu ya feature space. Meta-model (random forest katika mfano huu) inaweza kujifunza jinsi ya kupima uzito wa ingizo hizi. Vipimo vinavyopatikana mara nyingi huonyesha uboreshaji (hata kama ni mdogo) dhidi ya vipimo vya model yoyote moja. Katika mfano wetu wa phishing, ikiwa logistic pekee ingekuwa na F1 ya, tuseme, 0.95 na tree 0.94, stack inaweza kupata 0.96 kwa kutambua makosa ambayo kila model nyingine hufanya.

Mbinu za ensemble kama hii zinaonyesha kanuni kwamba *"kuunganisha model nyingi kwa kawaida huboresha uwezo wa jumla wa kutumika kwa data mpya"*.<sup>[[12]](#references)</sup> Katika cybersecurity, hili linaweza kutekelezwa kwa kutumia injini nyingi za ugunduzi (moja inaweza kutegemea sheria, nyingine machine learning, na nyingine ugunduzi wa anomaly), kisha kuweka safu inayojumlisha tahadhari zake -- kwa ufanisi, hii ni aina ya ensemble -- ili kufanya uamuzi wa mwisho kwa uhakika zaidi. Wakati wa kusambaza mifumo kama hii, ni lazima kuzingatia ugumu unaoongezeka na kuhakikisha kuwa ensemble haiwi ngumu sana kusimamia au kueleza. Lakini kwa upande wa usahihi, ensemble na stacking ni zana madhubuti za kuboresha utendaji wa model.

</details>

Mbinu za neural network zilizoelezwa katika [ukurasa wa deep-learning](AI-Deep-Learning.md) zinaweza kukamilisha model hizi za kawaida katika ugunduzi wa intrusion pale ambapo dataset na bajeti ya compute vinafaa kwa ugumu wa ziada.<sup>[[13]](#references)</sup>

## References

- [1] [AI na Machine Learning katika Cybersecurity - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Linear Regression, Imefafanuliwa - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Mashambulizi ya Phishing na Uainishaji wa Tovuti kwa Kutumia Machine Learning na Datasets Nyingi (Uchanganuzi wa Kulinganisha)"](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Ugunduzi wa Mashambulizi ya Denial of Services kwa Kutumia Random Forest Classifier pamoja na Information Gain"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Uchanganuzi wa utendaji wa model za machine learning kwa mfumo wa ugunduzi wa intrusion kwa kutumia mbinu ya uteuzi wa vipengele ya Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machine ni nini? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Uchujaji wa spam kwa Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors (KNN) ni nini? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT Imefafanuliwa: Jinsi LightGBM, XGBoost na CatBoost Hufanya Kazi - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: Kuboresha Utendaji wa Model kwa Kuunganisha Nguvu Zake - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Jinsi Deep Learning Inavyoboresha Mifumo ya Ugunduzi wa Intrusion](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
