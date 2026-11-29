# Supervised Learning Algorithms

{{#include ../banners/hacktricks-training.md}}

## Temel Bilgiler

Supervised learning, yeni ve daha önce görülmemiş girdiler üzerinde tahmin yapabilen modelleri eğitmek için etiketli veriler kullanır. Siber güvenlikte supervised machine learning; izinsiz giriş tespiti (ağ trafiğini *normal* veya *saldırı* olarak sınıflandırma), malware tespiti (kötü amaçlı yazılımları zararsız yazılımlardan ayırma), phishing tespiti (sahte web sitelerini veya e-postaları belirleme) ve spam filtreleme gibi görevlerde yaygın olarak kullanılır.<sup>[[1]](#references)</sup> Her algoritmanın güçlü yönleri vardır ve farklı problem türlerine (classification veya regression) uygundur. Aşağıda, temel supervised learning algoritmalarını gözden geçiriyor, nasıl çalıştıklarını açıklıyor ve gerçek siber güvenlik veri kümeleri üzerinde kullanımlarını gösteriyoruz. Ayrıca, modelleri birleştirmenin (ensemble learning) tahmin performansını çoğu zaman nasıl artırabileceğini de ele alıyoruz.

## Algoritmalar

-   **Linear Regression:** Verilere doğrusal bir denklem uydurarak sayısal sonuçları tahmin eden temel bir regression algoritması.

-   **Logistic Regression:** (Adına rağmen) ikili bir sonucun olasılığını modellemek için lojistik işlev kullanan bir classification algoritması.

-   **Decision Trees:** Tahmin yapmak için verileri özelliklere göre bölümlere ayıran ağaç yapılı modeller; yorumlanabilirlikleri nedeniyle sıklıkla kullanılır.

-   **Random Forests:** Doğruluğu artıran ve overfitting'i azaltan bir decision tree topluluğu (bagging yoluyla).

-   **Support Vector Machines (SVM):** En uygun ayırıcı hiper düzlemi bulan maksimum marjlı sınıflandırıcılar; doğrusal olmayan veriler için kernel kullanabilir.

-   **Naive Bayes:** Özelliklerin bağımsız olduğu varsayımına dayanan, Bayes teoremini kullanan olasılıksal bir sınıflandırıcı; spam filtrelemede yaygın olarak kullanılır.

-   **k-Nearest Neighbors (k-NN):** Bir örneği, en yakın komşularının çoğunluk sınıfına göre etiketleyen basit, "örnek tabanlı" bir sınıflandırıcı.

-   **Gradient Boosting Machines:** Daha zayıf öğrenicileri (genellikle decision tree'leri) sırayla ekleyerek güçlü bir tahmin modeli oluşturan topluluk modelleri (ör. XGBoost, LightGBM).

Aşağıdaki her bölümde algoritmanın geliştirilmiş bir açıklaması ve `pandas`, `scikit-learn` gibi kütüphaneleri (ve neural network örneği için `PyTorch`'u) kullanan bir **Python kod örneği** yer alır. Örneklerde, herkesin erişebileceği siber güvenlik veri kümeleri (izinsiz giriş tespiti için NSL-KDD ve Phishing Websites veri kümesi gibi) kullanılır ve tutarlı bir yapı izlenir:

1.  **Veri kümesini yükleyin** (varsa URL üzerinden indirin).

2.  **Verileri ön işleyin** (ör. kategorik özellikleri kodlayın, değerleri ölçeklendirin, eğitim/test kümelerine ayırın).

3.  **Modeli eğitin** (eğitim verileriyle).

4.  **Değerlendirin:** Classification için doğruluk, precision, recall, F1-score ve ROC AUC; regression içinse mean squared error metriklerini kullanarak test kümesi üzerinde değerlendirin.

Her algoritmayı yakından inceleyelim:

### Linear Regression

Linear regression, sürekli sayısal değerleri tahmin etmek için kullanılan bir **regression** algoritmasıdır. Girdi özellikleri (bağımsız değişkenler) ile çıktı (bağımlı değişken) arasında doğrusal bir ilişki olduğunu varsayar. Model, özelliklerle hedef arasındaki ilişkiyi en iyi tanımlayan düz bir çizgiye (veya daha yüksek boyutlarda bir hiper düzleme) uymaya çalışır. Bu işlem genellikle tahmin edilen ve gerçek değerler arasındaki kareli hataların toplamı en aza indirilerek yapılır (Ordinary Least Squares yöntemi).<sup>[[2]](#references)</sup>

Linear regression'ı ifade etmenin en basit yolu bir doğrudur:

```plaintext
y = mx + b
```

Where:

- `y`, tahmin edilen değerdir (çıktı)
- `m`, doğrunun eğimidir (katsayı)
- `x`, girdi özelliğidir
- `b`, y-kesişimidir

Doğrusal regresyonun amacı, veri kümesindeki tahmin edilen değerlerle gerçek değerler arasındaki farkı en aza indiren en uygun doğruyu bulmaktır. Elbette bu çok basittir; iki kategoriyi ayıran düz bir çizgi olurdu, ancak daha fazla boyut eklendikçe çizgi daha karmaşık hâle gelir:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Siber güvenliğinde kullanım alanları:* Doğrusal regresyonun kendisi temel güvenlik görevlerinde (genellikle sınıflandırma gerektiren) daha az kullanılır, ancak sayısal sonuçları tahmin etmek için uygulanabilir. Örneğin, geçmiş verilere dayanarak **ağ trafiği hacmini tahmin etmek** veya **bir zaman aralığındaki saldırı sayısını kestirmek** için doğrusal regresyondan yararlanılabilir. Ayrıca belirli sistem metriklerine dayanarak bir risk puanını ya da bir saldırının tespit edilmesine kadar geçecek tahmini süreyi de öngörebilir. Uygulamada, izinsiz girişleri veya kötü amaçlı yazılımları tespit etmek için sınıflandırma algoritmaları (lojistik regresyon veya ağaçlar gibi) daha sık kullanılır; ancak doğrusal regresyon temel oluşturur ve regresyon odaklı analizlerde kullanışlıdır.

#### **Doğrusal Regresyonun Temel Özellikleri:**

-   **Problem Türü:** Regresyon (sürekli değerleri tahmin etme). Çıktıya bir eşik uygulanmadıkça doğrudan sınıflandırma için uygun değildir.

-   **Yorumlanabilirlik:** Yüksek -- katsayıları yorumlamak kolaydır ve her özelliğin doğrusal etkisini gösterir.

-   **Avantajları:** Basit ve hızlıdır; regresyon görevleri için iyi bir başlangıç noktasıdır; gerçek ilişki yaklaşık olarak doğrusal olduğunda iyi çalışır.

-   **Sınırlamaları:** Elle özellik mühendisliği yapılmadıkça karmaşık veya doğrusal olmayan ilişkileri yakalayamaz; ilişkiler doğrusal değilse yetersiz öğrenmeye yatkındır; sonuçları çarpıtabilecek aykırı değerlere duyarlıdır.

-   **En İyi Uyumu Bulma:** Olası kategorileri birbirinden ayıran en iyi uyum doğrusunu bulmak için **Ordinary Least Squares (OLS)** adı verilen bir yöntem kullanırız. Bu yöntem, gözlemlenen değerlerle doğrusal modelin tahmin ettiği değerler arasındaki farkların kareleri toplamını en aza indirir.

<details>
<summary>Örnek -- İzinsiz Giriş Veri Kümesinde Bağlantı Süresini Tahmin Etme (Regresyon)
</summary>
Aşağıda NSL-KDD siber güvenlik veri kümesini kullanarak doğrusal regresyonu gösteriyoruz. Diğer özelliklere dayanarak ağ bağlantılarının `duration` değerini tahmin ederek bunu bir regresyon problemi olarak ele alacağız. (Gerçekte `duration`, NSL-KDD'nin bir özelliğidir; burada yalnızca regresyonu açıklamak için kullanıyoruz.) Veri kümesini yüklüyor, ön işleme tabi tutuyor (kategorik özellikleri kodluyor), bir doğrusal regresyon modeli eğitiyor ve test kümesindeki Mean Squared Error (MSE) ile R² puanını değerlendiriyoruz.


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

Bu örnekte doğrusal regresyon modeli, diğer ağ özelliklerinden bağlantı `duration` değerini tahmin etmeye çalışır. Performansı Mean Squared Error (MSE) ve R² ile ölçeriz. 1.0'a yakın bir R², modelin `duration` değerindeki varyansın çoğunu açıkladığını gösterirken, düşük veya negatif bir R² modelin veriye iyi uymadığını gösterir. (Burada R² düşük çıkarsa şaşırmayın -- verilen özelliklerden `duration` değerini tahmin etmek zor olabilir ve doğrusal regresyon, karmaşık örüntüleri yakalayamayabilir.)
</details>

### Lojistik Regresyon

Lojistik regresyon, bir örneğin belirli bir sınıfa (genellikle "pozitif" sınıfa) ait olma olasılığını modelleyen bir **sınıflandırma** algoritmasıdır. Adına rağmen *lojistik* regresyon, ayrık sonuçlar için kullanılır (sürekli sonuçlar için kullanılan doğrusal regresyonun aksine). Özellikle **ikili sınıflandırma** (iki sınıf, ör. kötü amaçlı ve zararsız) için kullanılır; ancak çok sınıflı problemlere de genişletilebilir (softmax veya one-vs-rest yaklaşımları kullanılarak).<sup>[[3]](#references)</sup>

Lojistik regresyon, tahmin edilen değerleri olasılıklara dönüştürmek için lojistik fonksiyonu (sigmoid fonksiyonu olarak da bilinir) kullanır. Sigmoid fonksiyonunun, sınıflandırmanın gereksinimlerine göre S şeklinde bir eğriyle büyüyen ve değerleri 0 ile 1 arasında olan bir fonksiyon olduğunu unutmayın; bu, ikili sınıflandırma görevleri için kullanışlıdır. Bu nedenle, her girdinin her özelliği kendisine atanmış ağırlıkla çarpılır ve sonuç, bir olasılık üretmek için sigmoid fonksiyonundan geçirilir:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Nerede:

- `p(y=1|x)`, girdi `x` verildiğinde çıktı `y` değerinin 1 olma olasılığıdır
- `e`, doğal logaritmanın tabanıdır
- `z`, girdi özelliklerinin doğrusal birleşimidir; genellikle `z = w1*x1 + w2*x2 + ... + wn*xn + b` şeklinde gösterilir. En basit biçiminde yine düz bir çizgi olduğuna dikkat edin; ancak daha karmaşık durumlarda, birkaç boyuta (her özellik için bir boyut) sahip bir hiper düzleme dönüşür.

> [!TIP]
> *Siber güvenlikte kullanım alanları:* Birçok güvenlik problemi temelde evet/hayır kararlarından oluştuğu için logistic regression yaygın olarak kullanılır. Örneğin, bir saldırı tespit sistemi, bir ağ bağlantısının özelliklerine dayanarak bu bağlantının saldırı olup olmadığını belirlemek için logistic regression kullanabilir. Phishing tespitinde logistic regression, bir web sitesinin özelliklerini (URL uzunluğu, "@" sembolünün bulunması vb.) birleştirerek sitenin phishing olma olasılığını hesaplayabilir. İlk nesil spam filtrelerinde kullanılmıştır ve birçok sınıflandırma görevi için güçlü bir temel yöntem olmaya devam etmektedir.

#### İkili olmayan sınıflandırma için Logistic Regression

Logistic regression ikili sınıflandırma için tasarlanmıştır; ancak **one-vs-rest** (OvR) veya **softmax regression** gibi tekniklerle çok sınıflı problemleri ele alacak şekilde genişletilebilir. OvR'de, her sınıf için ayrı bir logistic regression modeli eğitilir ve ilgili sınıf pozitif sınıf, diğer tüm sınıflar ise negatif sınıf olarak ele alınır. Tahmin edilen olasılığı en yüksek olan sınıf, nihai tahmin olarak seçilir. Softmax regression, çıktı katmanına softmax fonksiyonunu uygulayarak logistic regression'ı birden çok sınıfa geneller ve tüm sınıflar üzerinde bir olasılık dağılımı üretir.

#### **Logistic Regression'ın temel özellikleri:**

-   **Problem Türü:** Sınıflandırma (genellikle ikili). Pozitif sınıfın olasılığını tahmin eder.

-   **Yorumlanabilirlik:** Yüksek -- linear regression'da olduğu gibi, özellik katsayıları her özelliğin sonucun log-odds değerini nasıl etkilediğini gösterebilir. Bu şeffaflık, bir uyarıya hangi faktörlerin katkıda bulunduğunu anlamak için güvenlik alanında sıklıkla önemsenir.

-   **Avantajları:** Eğitimi basit ve hızlıdır; özelliklerle sonucun log-odds değeri arasındaki ilişkinin doğrusal olduğu durumlarda iyi çalışır. Risk puanlamasına olanak tanıyan olasılıklar üretir. Uygun regularization ile iyi genelleme yapar ve multicollinearity sorununu, sıradan linear regression'dan daha iyi ele alabilir.

-   **Sınırlamaları:** Özellik uzayında doğrusal bir karar sınırı varsayar (gerçek sınır karmaşık/doğrusal değilse başarısız olur). Etkileşimlerin veya doğrusal olmayan etkilerin kritik olduğu problemlerde, polinom veya etkileşim özelliklerini elle eklemediğiniz sürece performansı düşük olabilir. Ayrıca, sınıflar özelliklerin doğrusal bir birleşimiyle kolayca ayrıştırılamıyorsa logistic regression daha az etkilidir.


<details>
<summary>Örnek -- Logistic Regression ile Phishing Web Sitesi Tespiti:</summary>

Web sitelerinin çıkarılmış özelliklerini (URL'nin IP adresi içerip içermediği, alan adının yaşı, HTML'de şüpheli öğelerin bulunup bulunmadığı vb.) ve sitenin phishing mi yoksa meşru mu olduğunu belirten bir etiketi içeren **Phishing Websites Dataset**'i (UCI deposundan) kullanacağız.<sup>[[4]](#references)</sup> Web sitelerini sınıflandırmak için bir logistic regression modeli eğitecek, ardından bir test bölümü üzerinde doğruluğunu, precision, recall, F1-score ve ROC AUC değerlerini değerlendireceğiz.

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

Bu phishing tespiti örneğinde, logistic regression her web sitesinin phishing olma olasılığını üretir. Accuracy, precision, recall ve F1 değerlerini hesaplayarak modelin performansı hakkında fikir ediniriz. Örneğin, yüksek recall değeri phishing sitelerinin çoğunu yakaladığı anlamına gelir (kaçırılan saldırıları en aza indirmek güvenlik açısından önemlidir); yüksek precision ise yanlış alarm sayısının az olduğu anlamına gelir (analist yorgunluğunu önlemek açısından önemlidir). ROC AUC (ROC Eğrisi Altındaki Alan), eşikten bağımsız bir performans ölçüsü sunar (1.0 idealdir, 0.5 ise şanstan daha iyi değildir). Logistic regression bu tür görevlerde genellikle iyi performans gösterir; ancak phishing siteleriyle meşru siteler arasındaki karar sınırı karmaşıksa daha güçlü, doğrusal olmayan modeller gerekebilir.

</details>

### Decision Trees

Karar ağacı, hem sınıflandırma hem de regresyon görevlerinde kullanılabilen çok yönlü bir **denetimli öğrenme algoritmasıdır**. Verilerin özelliklerine dayalı, hiyerarşik ve ağaç benzeri bir karar modeli öğrenir. Ağacın her iç düğümü belirli bir özellik üzerinde yapılan testi, her dal bu testin sonucunu, her yaprak düğümü ise tahmin edilen sınıfı (sınıflandırma için) veya değeri (regresyon için) temsil eder.<sup>[[5]](#references)</sup>

Ağaç oluşturmak için CART (Classification and Regression Tree) gibi algoritmalar, verileri her adımda bölecek en iyi özellik ve eşiği seçerken **Gini safsızlığı** veya **bilgi kazancı (entropi)** gibi ölçütlerden yararlanır. Her bölmenin amacı, ortaya çıkan alt kümelerde hedef değişkenin homojenliğini artıracak şekilde verileri ayırmaktır (sınıflandırmada her düğüm, ağırlıklı olarak tek bir sınıfı içerecek şekilde olabildiğince saf olmayı hedefler).

Karar ağaçları **son derece yorumlanabilirdir** -- bir tahminin ardındaki mantığı anlamak için kökten yaprağa giden yol izlenebilir (ör. *"`service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` ise saldırı olarak sınıflandır"*). Bu, siber güvenlikte belirli bir uyarının neden oluşturulduğunu açıklamak açısından değerlidir. Ağaçlar hem sayısal hem de kategorik verileri doğal olarak işleyebilir ve çok az ön işleme gerektirir (ör. özellik ölçeklendirmesi gerekmez).

Ancak tek bir karar ağacı, özellikle derin büyütüldüğünde (çok sayıda bölme), eğitim verilerine kolayca aşırı uyum sağlayabilir. Aşırı uyumu önlemek için budama (ağaç derinliğini sınırlamak veya her yaprak için gereken minimum örnek sayısını belirlemek) gibi teknikler sıklıkla kullanılır.

Bir karar ağacının 3 temel bileşeni vardır:
- **Kök Düğüm**: Ağacın en üst düğümüdür ve veri kümesinin tamamını temsil eder.
- **İç Düğümler**: Özellikleri ve bu özelliklere dayalı kararları temsil eden düğümlerdir.
- **Yaprak Düğümler**: Nihai sonucu veya tahmini temsil eden düğümlerdir.

Bir ağaç şu şekilde görünebilir:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Siber güvenlikte kullanım alanları:* Karar ağaçları, saldırıları tanımlamaya yönelik **kurallar** türetmek için saldırı tespit sistemlerinde kullanılmıştır. Örneğin, ID3/C4.5 tabanlı ilk IDS'ler normal ve kötü amaçlı trafiği ayırt etmek için insanlar tarafından okunabilir kurallar üretirdi. Ayrıca dosya özelliklerine (dosya boyutu, bölüm entropisi, API çağrıları vb.) dayanarak bir dosyanın kötü amaçlı olup olmadığına karar vermek için malware analizinde de kullanılırlar. Karar ağaçlarının açıklığı, şeffaflığın gerektiği durumlarda onları kullanışlı kılar -- bir analist, tespit mantığını doğrulamak için ağacı inceleyebilir.

#### **Karar Ağaçlarının Temel Özellikleri:**

-   **Problem Türü:** Hem sınıflandırma hem de regresyon. Saldırıları normal trafikten ayırma gibi sınıflandırma görevlerinde yaygın olarak kullanılır.

-   **Yorumlanabilirlik:** Çok yüksek -- modelin kararları görselleştirilebilir ve bir dizi eğer-ise kuralı olarak anlaşılabilir. Bu, model davranışına güvenmek ve onu doğrulamak açısından güvenlikte önemli bir avantajdır.

-   **Avantajları:** Özellikler arasındaki doğrusal olmayan ilişkileri ve etkileşimleri yakalayabilir (her bölme bir etkileşim olarak görülebilir). Özellikleri ölçeklendirmeye veya kategorik değişkenler için one-hot encoding uygulamaya gerek yoktur -- ağaçlar bunları doğal olarak işler. Tahmin hızlıdır (tahmin için ağaçta bir yolu izlemek yeterlidir).

-   **Sınırlamaları:** Kontrol edilmezse aşırı öğrenmeye yatkındır (derin bir ağaç eğitim kümesini ezberleyebilir). Kararsız olabilirler -- verideki küçük değişiklikler farklı bir ağaç yapısına yol açabilir. Tekil modeller olarak doğrulukları daha gelişmiş yöntemlerle aynı düzeyde olmayabilir (Random Forests gibi topluluk yöntemleri genellikle varyansı azaltarak daha iyi performans gösterir).

-   **En İyi Bölmeyi Bulma:**
  - **Gini Safsızlığı**: Bir düğümün safsızlığını ölçer. Daha düşük Gini safsızlığı, daha iyi bir bölmeye işaret eder. Formül şöyledir:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Burada `p_i`, `i` sınıfındaki örneklerin oranıdır.
  
  - **Entropi**: Veri kümesindeki belirsizliği ölçer. Daha düşük entropi, daha iyi bir bölünmeye işaret eder. Formül şöyledir:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Burada `p_i`, `i` sınıfındaki örneklerin oranıdır.
  
  - **Bilgi Kazancı**: Bir bölmeden sonra entropide veya Gini safsızlığında meydana gelen azalma. Bilgi kazancı ne kadar yüksekse, bölme o kadar iyidir. Şu şekilde hesaplanır:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Ayrıca, aşağıdaki durumlarda ağaç büyütme durdurulur:
- Bir düğümdeki tüm örnekler aynı sınıfa aittir. Bu, aşırı öğrenmeye yol açabilir.
- Ağacın maksimum derinliğine (sabit kodlanmış) ulaşılır. Bu, aşırı öğrenmeyi önlemenin bir yoludur.
- Bir düğümdeki örnek sayısı belirli bir eşik değerin altındadır. Bu da aşırı öğrenmeyi önlemenin bir yoludur.
- Daha fazla bölmeden elde edilen bilgi kazancı belirli bir eşik değerin altındadır. Bu da aşırı öğrenmeyi önlemenin bir yoludur.

<details>
<summary>Örnek -- Saldırı Tespiti için Karar Ağacı:</summary>
Ağ bağlantılarını *normal* veya *saldırı* olarak sınıflandırmak için NSL-KDD veri kümesi üzerinde bir karar ağacı eğiteceğiz. NSL-KDD, protokol türü, hizmet, süre, başarısız oturum açma sayısı gibi özellikler ve saldırı türünü ya da "normal" olduğunu belirten bir etiket içeren, klasik KDD Cup 1999 veri kümesinin geliştirilmiş bir sürümüdür. Tüm saldırı türlerini "anormallik" sınıfına eşleyeceğiz (ikili sınıflandırma: normal ve anormallik). Eğitimin ardından ağacın performansını test kümesinde değerlendireceğiz.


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

Bu decision tree örneğinde, aşırı overfitting'i önlemek için ağacın derinliğini 10 ile sınırladık (`max_depth=10` parametresi). Metrikler, ağacın normal ve saldırı trafiğini ne kadar iyi ayırt ettiğini gösteriyor. Yüksek recall, saldırıların çoğunu yakaladığı (bir IDS için önemli) anlamına gelirken yüksek precision, yanlış alarmların az olduğu anlamına gelir. Decision tree'ler yapılandırılmış verilerde çoğu zaman makul bir doğruluk elde eder; ancak tek bir ağaç mümkün olan en iyi performansa ulaşamayabilir. Bununla birlikte, modelin *yorumlanabilirliği* büyük bir artıdır -- örneğin, bir bağlantının kötü amaçlı olarak işaretlenmesinde hangi özelliklerin (`service`, `src_bytes` vb.) en etkili olduğunu görmek için ağacın bölünmelerini inceleyebiliriz.

</details>

### Random Forests

Random Forest, performansı artırmak için decision tree'lerden yararlanan bir **ensemble learning** yöntemidir. Random forest, birden fazla decision tree eğitir (dolayısıyla "forest") ve nihai tahmini yapmak için bu ağaçların çıktılarını birleştirir (classification için genellikle çoğunluk oylamasıyla). Random forest'ın iki temel fikri **bagging** (bootstrap aggregating) ve **feature randomness**'tır:

-   **Bagging:** Her ağaç, eğitim verilerinden rastgele seçilen bir bootstrap örneği üzerinde eğitilir (yerine koyarak örnekleme). Bu, ağaçlar arasında çeşitlilik oluşturur.

-   **Feature Randomness:** Bir ağaçtaki her bölünmede, bölünme için tüm özellikler yerine rastgele bir özellik alt kümesi değerlendirilir. Bu, ağaçların birbiriyle korelasyonunu daha da azaltır.

Random forest, çok sayıda ağacın sonuçlarının ortalamasını alarak tek bir decision tree'nin sahip olabileceği varyansı azaltır. Basitçe söylemek gerekirse, tek tek ağaçlar overfit olabilir veya gürültülü sonuçlar üretebilir; ancak birlikte oy kullanan çok sayıda farklı ağaç bu hataları dengeler. Sonuç, genellikle tek bir decision tree'den **daha yüksek doğruluk** ve daha iyi genelleme sunan bir modeldir. Ayrıca random forest, her özelliğin bölünmesinin safsızlığı ortalama olarak ne kadar azalttığına bakarak özellik önemine ilişkin bir tahmin sunabilir.

Random forest'lar, izinsiz giriş tespiti, malware sınıflandırması ve spam tespiti gibi görevlerde **siber güvenliğin temel araçlarından biri** hâline gelmiştir. Genellikle çok az ayarlamayla kutudan çıktığı gibi iyi performans gösterir ve geniş özellik kümelerini işleyebilirler. Örneğin, izinsiz giriş tespitinde random forest, daha incelikli saldırı örüntülerini daha az yanlış pozitif ile yakalayarak tek bir decision tree'den daha iyi performans gösterebilir. Araştırmalar, NSL-KDD ve UNSW-NB15 gibi veri kümelerindeki saldırıları sınıflandırmada random forest'ların diğer algoritmalara kıyasla başarılı sonuçlar verdiğini göstermiştir.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Random Forests'ın Temel Özellikleri:**

-   **Problem Türü:** Öncelikli olarak classification için kullanılır (regression için de kullanılır). Güvenlik günlüklerinde yaygın olan yüksek boyutlu yapılandırılmış veriler için oldukça uygundur.

-   **Yorumlanabilirlik:** Tek bir decision tree'ye kıyasla daha düşüktür -- yüzlerce ağacı aynı anda kolayca görselleştiremez veya açıklayamazsınız. Ancak özellik önem puanları, hangi niteliklerin en etkili olduğuna dair bazı ipuçları sağlar.

-   **Avantajları:** Ensemble etkisi sayesinde genellikle tek ağaçlı modellere göre daha yüksek doğruluk sunar. Overfitting'e karşı dayanıklıdır -- tek tek ağaçlar overfit olsa bile ensemble daha iyi genelleme yapar. Hem sayısal hem de kategorik özellikleri işler ve eksik verileri belli ölçüde yönetebilir. Ayrıca aykırı değerlere karşı da görece dayanıklıdır.

-   **Sınırlamaları:** Model boyutu büyük olabilir (çok sayıda, her biri potansiyel olarak derin ağaç). Tahminler tek bir ağaçtan daha yavaştır (çünkü çok sayıda ağaç üzerinde sonuçları birleştirmeniz gerekir). Yorumlanabilirliği daha düşüktür -- önemli özellikleri bilseniz de, tam mantık basit bir kural gibi kolayca izlenemez. Veri kümesi çok yüksek boyutlu ve seyrekse, çok büyük bir forest eğitmek hesaplama açısından maliyetli olabilir.

-   **Eğitim Süreci:**
  1. **Bootstrap Örnekleme**: Birden fazla alt küme (bootstrap örnekleri) oluşturmak için eğitim verilerini yerine koyarak rastgele örnekleyin.
  2. **Ağaç Oluşturma**: Her bootstrap örneği için, her bölünmede rastgele bir özellik alt kümesi kullanarak bir decision tree oluşturun. Bu, ağaçlar arasında çeşitlilik oluşturur.
  3. **Birleştirme**: Classification görevlerinde nihai tahmin, tüm ağaçların tahminleri arasındaki çoğunluk oylamasıyla yapılır. Regression görevlerinde ise nihai tahmin, tüm ağaçların tahminlerinin ortalamasıdır.

<details>
<summary>Örnek -- İzinsiz Giriş Tespiti için Random Forest (NSL-KDD):</summary>
Aynı NSL-KDD veri kümesini (normal ve anomali olarak ikili etiketlenmiş) kullanıp bir Random Forest sınıflandırıcısı eğiteceğiz. Ensemble ortalamasının varyansı azaltması sayesinde random forest'ın tek decision tree kadar iyi veya ondan daha iyi performans göstermesini bekliyoruz. Aynı metriklerle değerlendireceğiz.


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

Rastgele orman, bu saldırı tespit görevinde genellikle güçlü sonuçlar elde eder. Verilere bağlı olarak, özellikle recall veya precision değerlerinde, tek karar ağacına kıyasla F1 veya AUC gibi metriklerde iyileşme gözlemleyebiliriz. Bu, *"Random Forest (RF) bir topluluk sınıflandırıcısıdır ve saldırıları etkili bir şekilde sınıflandırmada diğer geleneksel sınıflandırıcılara kıyasla iyi performans gösterir."* anlayışıyla örtüşür.<sup>[[6]](#references)</sup> Bir güvenlik operasyonları bağlamında, rastgele orman modeli, çok sayıda karar kuralının ortalamasını alması sayesinde yanlış alarmları azaltırken saldırıları daha güvenilir biçimde işaretleyebilir. Ormandan elde edilen özellik önem dereceleri, hangi ağ özelliklerinin saldırıların en belirgin göstergeleri olduğunu (ör. belirli ağ hizmetleri veya olağandışı paket sayıları) bize gösterebilir.

</details>

### Destek Vektör Makineleri (SVM)

Destek Vektör Makineleri, öncelikli olarak sınıflandırma (ve ayrıca SVR olarak regresyon) için kullanılan güçlü denetimli öğrenme modelleridir. Bir SVM, iki sınıf arasındaki marjı en üst düzeye çıkaran **optimal ayırıcı hiper düzlemi** bulmaya çalışır. Bu hiper düzlemin konumunu yalnızca eğitim noktalarının bir alt kümesi (sınıra en yakın olan "destek vektörleri") belirler. Marjı (destek vektörleri ile hiper düzlem arasındaki mesafeyi) en üst düzeye çıkararak SVM'ler genellikle iyi genelleme performansı gösterir.<sup>[[8]](#references)</sup>

SVM'nin gücünün temelinde, doğrusal olmayan ilişkileri işlemek için **kernel fonksiyonlarını** kullanabilmesi yatar. Veriler, doğrusal bir ayırıcının bulunabileceği daha yüksek boyutlu bir özellik uzayına örtük olarak dönüştürülebilir. Yaygın kernel türleri arasında polinom, radyal taban fonksiyonu (RBF) ve sigmoid bulunur. Örneğin, ağ trafiği sınıfları ham özellik uzayında doğrusal olarak ayrılamıyorsa, RBF kernel bunları daha yüksek bir boyuta eşleyebilir; böylece SVM doğrusal bir ayrım bulur (bu, özgün uzayda doğrusal olmayan bir sınıra karşılık gelir). Kernel seçme esnekliği, SVM'lerin çeşitli sorunları ele almasını sağlar.

SVM'ler, yüksek boyutlu özellik uzaylarına sahip durumlarda (metin verileri veya malware opcode dizileri gibi) ve özellik sayısının örnek sayısına göre fazla olduğu durumlarda iyi performans göstermeleriyle bilinir. 2000'lerde malware sınıflandırması ve anomali tabanlı saldırı tespiti gibi ilk dönem siber güvenlik uygulamalarında sıkça kullanılmış ve genellikle yüksek doğruluk göstermişlerdir.

Ancak SVM'ler çok büyük veri kümelerine kolayca ölçeklenmez (eğitim karmaşıklığı örnek sayısına göre süper doğrusaldır ve çok sayıda destek vektörünü saklamaları gerekebileceğinden bellek kullanımı yüksek olabilir). Uygulamada, milyonlarca kayıt içeren ağ saldırı tespiti gibi görevlerde, dikkatli alt örnekleme yapılmadan veya yaklaşık yöntemler kullanılmadan SVM çok yavaş kalabilir.

#### **SVM'nin temel özellikleri:**

-   **Problem Türü:** Sınıflandırma (bire karşı bire/bire karşı geri kalanı yöntemleriyle ikili veya çok sınıflı) ve regresyon çeşitleri. Genellikle belirgin marj ayrımı olan ikili sınıflandırmada kullanılır.

-   **Yorumlanabilirlik:** Orta -- SVM'ler karar ağaçları veya lojistik regresyon kadar yorumlanabilir değildir. Hangi veri noktalarının destek vektörleri olduğunu belirleyebilir ve hangi özelliklerin etkili olabileceği hakkında fikir edinebilirsiniz (doğrusal kernel durumunda ağırlıklar üzerinden); ancak uygulamada SVM'ler (özellikle doğrusal olmayan kernel kullananlar) kara kutu sınıflandırıcılar olarak değerlendirilir.

-   **Avantajları:** Yüksek boyutlu uzaylarda etkilidir; kernel hilesiyle karmaşık karar sınırlarını modelleyebilir; marj en üst düzeye çıkarılırsa aşırı öğrenmeye karşı dayanıklıdır (özellikle uygun bir düzenlileştirme parametresi C ile); sınıflar büyük bir mesafeyle ayrılmamış olsa bile iyi çalışır (en uygun uzlaşma sınırını bulur).

-   **Sınırlamaları:** Büyük veri kümelerinde **hesaplama açısından yoğundur** (veri büyüdükçe hem eğitim hem de tahmin performansı kötüleşir). Kernel ve düzenlileştirme parametrelerinin (C, kernel türü, RBF için gamma vb.) dikkatle ayarlanması gerekir. Doğrudan olasılıksal çıktılar sağlamaz (ancak olasılık elde etmek için Platt ölçeklemesi kullanılabilir). Ayrıca SVM'ler kernel parametrelerinin seçimine duyarlı olabilir --- kötü bir seçim eksik öğrenmeye veya aşırı öğrenmeye yol açabilir.

*Siber güvenlikte kullanım alanları:* SVM'ler **malware tespiti** (ör. çıkarılan özelliklere veya opcode dizilerine göre dosyaları sınıflandırma), **ağ anomalisi tespiti** (trafiği normal veya kötü amaçlı olarak sınıflandırma) ve **phishing tespiti** (URL özelliklerini kullanma) için kullanılmıştır. Örneğin bir SVM, bir e-postanın özelliklerini (belirli anahtar sözcüklerin sayısı, gönderenin itibar puanları vb.) alıp e-postayı phishing veya meşru olarak sınıflandırabilir. Ayrıca KDD gibi özellik kümeleri üzerinde **saldırı tespiti** için de uygulanmış, hesaplama maliyeti pahasına genellikle yüksek doğruluk elde etmiştir.

<details>
<summary>Örnek -- Malware Sınıflandırması için SVM:</summary>
Bu kez SVM kullanarak phishing web sitesi veri kümesini yeniden kullanacağız. SVM'ler yavaş olabileceğinden, gerekirse eğitim için verilerin bir alt kümesini kullanacağız (veri kümesi yaklaşık 11 bin örnekten oluşuyor ve SVM bunu makul bir hızda işleyebilir). Doğrusal olmayan veriler için yaygın bir tercih olan RBF kernel'i kullanacağız ve ROC AUC'yi hesaplamak için olasılık tahminlerini etkinleştireceğiz.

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

SVM modeli, aynı görevde lojistik regresyonla karşılaştırabileceğimiz metrikler üretir. Veriler özelliklere göre iyi ayrılıyorsa SVM'nin yüksek doğruluk ve AUC değerlerine ulaştığını görebiliriz. Öte yandan, veri kümesinde çok fazla gürültü veya örtüşen sınıflar varsa SVM, lojistik regresyondan belirgin ölçüde daha iyi performans göstermeyebilir. Uygulamada SVM'ler, özellikler ile sınıf arasında karmaşık, doğrusal olmayan ilişkiler olduğunda performansı artırabilir; RBF kernel, lojistik regresyonun yakalayamayacağı eğri karar sınırlarını yakalayabilir. Tüm modellerde olduğu gibi, bias ve variance dengesini sağlamak için `C` (regularization) ve kernel parametrelerinin (RBF için `gamma` gibi) dikkatlice ayarlanması gerekir.

</details>

#### Lojistik Regresyon ve SVM Arasındaki Farklar

| Özellik | **Lojistik Regresyon** | **Support Vector Machines** |
|---|---|---|
| **Amaç fonksiyonu** | **Log-loss** (cross-entropy) değerini en aza indirir. | **Hinge-loss** değerini en aza indirirken **margin** değerini en üst düzeye çıkarır. |
| **Karar sınırı** | _P(y\|x)_ değerini modelleyen **en iyi uyumlu hiper düzlemi** bulur. | **Maksimum margin hiper düzlemini** (en yakın noktalara olan en büyük aralığı) bulur. |
| **Çıktı** | **Olasılıksal** – σ(w·x + b) aracılığıyla kalibre edilmiş sınıf olasılıkları verir. | **Deterministik** – sınıf etiketleri döndürür; olasılıklar için ek işlem gerekir (ör. Platt scaling). |
| **Regularization** | L2 (varsayılan) veya L1, underfitting/overfitting dengesini doğrudan sağlar. | C parametresi, margin genişliği ile yanlış sınıflandırmalar arasında denge kurar; kernel parametreleri karmaşıklığı artırır. |
| **Kernels / Doğrusal olmayanlık** | Yerel biçimi **doğrusaldır**; feature engineering ile doğrusal olmayanlık eklenir. | Yerleşik **kernel trick** (RBF, poly vb.), yüksek boyutlu uzayda karmaşık sınırları modellemesini sağlar. |
| **Ölçeklenebilirlik** | **O(nd)** karmaşıklığında konveks bir optimizasyon çözer; çok büyük n değerlerini iyi yönetir. | Özel solver'lar olmadan eğitim, bellek/zaman açısından **O(n²–n³)** karmaşıklığında olabilir; çok büyük n değerleri için daha az elverişlidir. |
| **Yorumlanabilirlik** | **Yüksek** – ağırlıklar özelliklerin etkisini gösterir; odds ratio sezgiseldir. | Doğrusal olmayan kernel'larda **düşüktür**; support vector'ler seyrektir ama açıklanmaları kolay değildir. |
| **Aykırı değerlere duyarlılık** | Düzgün log-loss kullanır → daha az duyarlıdır. | Hard margin ile hinge-loss **duyarlı** olabilir; soft-margin (C) bu etkiyi azaltır. |
| **Tipik kullanım alanları** | Kredi skorlama, tıbbi risk, A/B testing – **olasılıkların ve açıklanabilirliğin** önemli olduğu durumlar. | Görüntü/metin sınıflandırma, biyoinformatik – **karmaşık sınırların** ve **yüksek boyutlu verilerin** önemli olduğu durumlar. |

* Kalibre edilmiş olasılıklara, yorumlanabilirliğe veya çok büyük veri kümelerinde çalışmaya ihtiyacınız varsa — Lojistik Regresyon'u seçin.
* Manuel feature engineering yapmadan doğrusal olmayan ilişkileri yakalayabilen esnek bir modele ihtiyacınız varsa — SVM'yi (kernel'larla) seçin.
* Her ikisi de konveks amaç fonksiyonlarını optimize eder; bu nedenle **global minimumlar garanti edilir**, ancak SVM'nin kernel'ları hiper parametreler ve hesaplama maliyeti ekler.

### Naive Bayes

Naive Bayes, özellikler arasında güçlü bir bağımsızlık varsayımıyla Bayes Teoremi'ni uygulamaya dayanan bir **olasılıksal sınıflandırıcılar** ailesidir. Bu "naive" varsayıma rağmen Naive Bayes, özellikle spam tespiti gibi metin veya kategorik verileri içeren belirli uygulamalarda genellikle şaşırtıcı derecede iyi çalışır.<sup>[[9]](#references)</sup>


#### Bayes Teoremi

Bayes teoremi, Naive Bayes sınıflandırıcılarının temelini oluşturur. Rastgele olayların koşullu ve marjinal olasılıklarını ilişkilendirir. Formül şöyledir:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Where:
- `P(A|B)`, `B` özelliği verildiğinde `A` sınıfının sonsal olasılığıdır.
- `P(B|A)`, `A` sınıfı verildiğinde `B` özelliğinin olabilirliğidir.
- `P(A)`, `A` sınıfının önsel olasılığıdır.
- `P(B)`, `B` özelliğinin önsel olasılığıdır.

Örneğin, bir metnin çocuk mu yoksa yetişkin tarafından mı yazıldığını sınıflandırmak istiyorsak metindeki kelimeleri özellik olarak kullanabiliriz. Bazı başlangıç verilerine dayanarak Naive Bayes sınıflandırıcısı, her kelimenin olası sınıfların (çocuk veya yetişkin) her birinde bulunma olasılığını önceden hesaplar. Yeni bir metin verildiğinde, metindeki kelimeler temelinde olası her sınıfın olasılığını hesaplar ve en yüksek olasılığa sahip sınıfı seçer.

Bu örnekte görebileceğiniz gibi, Naive Bayes sınıflandırıcısı çok basit ve hızlıdır; ancak özelliklerin bağımsız olduğunu varsayar ve bu, gerçek dünyadaki verilerde her zaman geçerli değildir.


#### Naive Bayes Sınıflandırıcı Türleri

Veri türüne ve özelliklerin dağılımına bağlı olarak birkaç Naive Bayes sınıflandırıcısı türü vardır:
- **Gaussian Naive Bayes**: Özelliklerin Gaussian (normal) dağılımını izlediğini varsayar. Sürekli veriler için uygundur.
- **Multinomial Naive Bayes**: Özelliklerin multinomial dağılımı izlediğini varsayar. Metin sınıflandırmadaki kelime sayımları gibi ayrık veriler için uygundur.
- **Bernoulli Naive Bayes**: Özelliklerin ikili (0 veya 1) olduğunu varsayar. Metin sınıflandırmada kelimelerin bulunması veya bulunmaması gibi ikili veriler için uygundur.
- **Categorical Naive Bayes**: Özelliklerin kategorik değişkenler olduğunu varsayar. Meyveleri renk ve şekillerine göre sınıflandırmak gibi kategorik veriler için uygundur.


#### **Naive Bayes'in temel özellikleri:**

-   **Problem Türü:** Sınıflandırma (ikili veya çok sınıflı). Siber güvenlikte metin sınıflandırma görevlerinde (spam, phishing vb.) yaygın olarak kullanılır.

-   **Yorumlanabilirlik:** Orta -- karar ağacı kadar doğrudan yorumlanabilir değildir; ancak öğrenilen olasılıklar incelenebilir (ör. spam ve ham e-postalarda hangi kelimelerin görülme olasılığının daha yüksek olduğu). Gerekirse modelin biçimi (sınıfa göre her özelliğin olasılıkları) anlaşılabilir.

-   **Avantajları:** Büyük veri kümelerinde bile **çok hızlı** eğitim ve tahmin (örnek sayısı * özellik sayısı ile doğrusal). Özellikle uygun bir smoothing parametresiyle, olasılıkları güvenilir şekilde tahmin etmek için görece az miktarda veri gerektirir. Özellikle özellikler sınıfa bağımsız biçimde kanıt sunduğunda, başlangıç modeli olarak çoğu zaman şaşırtıcı derecede doğrudur. Yüksek boyutlu verilerle (ör. metinden elde edilen binlerce özellikle) iyi çalışır. Bir smoothing parametresi ayarlamak dışında karmaşık bir ince ayar gerektirmez.

-   **Sınırlamalar:** Özelliklerin bağımsız olduğu varsayımı, özellikler arasında güçlü korelasyon varsa doğruluğu sınırlayabilir. Örneğin ağ verilerinde `src_bytes` ve `dst_bytes` gibi özellikler korelasyonlu olabilir; Naive Bayes bu etkileşimi yakalayamaz. Veri boyutu çok büyüdükçe, daha ifade gücü yüksek modeller (ensemble'lar veya neural net'ler gibi) özellik bağımlılıklarını öğrenerek NB'yi geride bırakabilir. Ayrıca bir saldırıyı tanımlamak için belirli özelliklerin birleşimi gerekiyorsa (özelliklerin tek başına bağımsız biçimde bulunması değil), NB zorlanır.

> [!TIP]
> *Siber güvenlikte kullanım alanları:* Klasik kullanım alanı **spam tespiti**dir -- Naive Bayes, belirli token'ların (kelimeler, ifadeler, IP adresleri) sıklıklarını kullanarak bir e-postanın spam olma olasılığını hesaplayan ilk spam filtrelerinin temelini oluşturuyordu. **Phishing e-postası tespiti** ve **URL sınıflandırması** için de kullanılır; buralarda belirli anahtar kelimelerin veya özelliklerin (URL'deki "login.php" ya da URL yolundaki `@` gibi) bulunması phishing olasılığına katkıda bulunur. Malware analizinde, yazılımdaki belirli API çağrılarının veya izinlerin varlığını kullanarak malware olup olmadığını tahmin eden bir Naive Bayes sınıflandırıcısı düşünülebilir. Daha gelişmiş algoritmalar genellikle daha iyi performans gösterse de Naive Bayes, hızı ve basitliği sayesinde iyi bir başlangıç modeli olmaya devam eder.

<details>
<summary>Örnek -- Phishing Tespiti için Naive Bayes:</summary>
Naive Bayes'i göstermek için, NSL-KDD intrusion veri kümesinde (ikili etiketlerle) Gaussian Naive Bayes kullanacağız. Gaussian NB, her özelliğin her sınıf için normal dağılım izlediğini varsayar. Birçok ağ özelliği ayrık veya oldukça çarpık olduğundan bu tercih kabaca bir yaklaşımdır; ancak NB'nin sürekli özellik verilerine nasıl uygulanabileceğini gösterir. İkili özelliklerden oluşan bir veri kümesinde (tetiklenen uyarılar kümesi gibi) Bernoulli NB'yi de seçebilirdik; ancak tutarlılık için burada NSL-KDD ile devam edeceğiz.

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

Bu kod, saldırıları tespit etmek için bir Naive Bayes sınıflandırıcısı eğitir. Naive Bayes, özelliklerin birbirinden bağımsız olduğunu varsayarak eğitim verilerine dayanarak `P(service=http | Attack)` ve `P(Service=http | Normal)` gibi olasılıkları hesaplar. Ardından gözlemlenen özelliklere göre yeni bağlantıları normal veya saldırı olarak sınıflandırmak için bu olasılıkları kullanır. Özelliklerin bağımsızlığı varsayımı ihlal edildiğinden NB'nin NSL-KDD üzerindeki performansı daha gelişmiş modeller kadar yüksek olmayabilir; ancak genellikle makul sonuçlar verir ve son derece hızlı olma avantajına sahiptir. Gerçek zamanlı e-posta filtreleme veya URL'lerin ilk değerlendirmesi gibi senaryolarda Naive Bayes modeli, bariz şekilde kötü amaçlı durumları çok az kaynak kullanarak hızla işaretleyebilir.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors, en basit makine öğrenimi algoritmalarından biridir. Eğitim kümesindeki örneklere benzerliğe dayalı tahminler yapan **parametrik olmayan, örnek tabanlı** bir yöntemdir. Sınıflandırma fikri şöyledir: Yeni bir veri noktasını sınıflandırmak için eğitim verilerindeki en yakın **k** noktayı ("en yakın komşularını") bulur ve bu komşular arasında çoğunlukta olan sınıfı atar. "Yakınlık", bir mesafe metriğiyle tanımlanır; sayısal veriler için genellikle Öklid mesafesi kullanılır (farklı özellik veya problem türleri için başka mesafeler de kullanılabilir).<sup>[[10]](#references)</sup>

K-NN, *açık bir eğitim* gerektirmez -- "eğitim" aşaması yalnızca veri kümesini depolamaktan ibarettir. Tüm işlemler sorgu (tahmin) sırasında gerçekleşir: Algoritma, en yakın noktaları bulmak için sorgu noktası ile tüm eğitim noktaları arasındaki mesafeleri hesaplamalıdır. Bu nedenle tahmin süresi **eğitim örneklerinin sayısıyla doğrusal** olarak artar ve büyük veri kümelerinde maliyetli olabilir. Bu yüzden k-NN, daha küçük veri kümeleri veya bellek ve hız karşılığında basitliği tercih edebileceğiniz senaryolar için en uygunudur.

Basit olmasına rağmen k-NN, çok karmaşık karar sınırlarını modelleyebilir (çünkü karar sınırı, örneklerin dağılımına bağlı olarak etkili biçimde herhangi bir şekli alabilir). Karar sınırı çok düzensiz olduğunda ve elinizde çok miktarda veri bulunduğunda genellikle iyi sonuç verir -- özünde, verilerin "kendi adına konuşmasına" olanak tanır. Ancak yüksek boyutlarda mesafe metrikleri anlamlarını yitirebilir (boyutluluk laneti) ve çok büyük sayıda örneğiniz yoksa yöntem zorlanabilir.

*Cybersecurity kullanım alanları:* k-NN, anomali tespitinde kullanılmıştır -- örneğin, bir intrusion detection system, en yakın komşularının (önceki olayların) çoğu kötü amaçlıysa bir ağ olayını kötü amaçlı olarak işaretleyebilir. Normal trafik kümeler oluşturuyor ve saldırılar aykırı değerlerden oluşuyorsa, k=1 veya küçük k değerine sahip bir K-NN yaklaşımı aslında **en yakın komşu anomali tespiti** yapar. K-NN, ikili özellik vektörleri kullanarak malware ailelerini sınıflandırmak için de kullanılmıştır: Yeni bir dosya, özellik uzayında bilinen bir aile örneklerine çok yakınsa o malware ailesine ait olarak sınıflandırılabilir. Uygulamada k-NN, ölçeklenebilirliği daha yüksek algoritmalar kadar yaygın değildir; ancak kavramsal olarak anlaşılması kolaydır ve bazen bir baseline olarak veya küçük ölçekli problemlerde kullanılır.

#### **k-NN'nin temel özellikleri:**

-   **Problem Türü:** Sınıflandırma (regresyon çeşitleri de vardır). *Tembel öğrenme* yöntemidir -- açık bir model eğitimi yoktur.

-   **Yorumlanabilirlik:** Düşük ila orta -- genel bir model veya kısa bir açıklama yoktur; ancak bir karar üzerinde etkili olan en yakın komşulara bakarak sonuçlar yorumlanabilir (ör. "bu ağ akışı, bilinen şu 3 kötü amaçlı akışa benzediği için kötü amaçlı olarak sınıflandırıldı"). Dolayısıyla açıklamalar örnek temelli olabilir.

-   **Avantajlar:** Uygulaması ve anlaşılması çok basittir. Veri dağılımı hakkında varsayımda bulunmaz (parametrik olmayan yöntem). Çok sınıflı problemleri doğal biçimde ele alabilir. Karar sınırları verilerin dağılımına göre şekillenerek çok karmaşık olabildiğinden **uyarlanabilirdir**.

-   **Sınırlamalar:** Büyük veri kümelerinde tahmin yavaş olabilir (çok sayıda mesafe hesaplanmalıdır). Bellek kullanımı yoğundur -- tüm eğitim verilerini saklar. Yüksek boyutlu özellik uzaylarında performans düşer; çünkü tüm noktalar birbirine neredeyse eşit mesafede olma eğilimindedir (bu da "en yakın" kavramını daha az anlamlı hâle getirir). *k* (komşu sayısı) uygun seçilmelidir -- çok küçük k gürültülü sonuçlar verebilir, çok büyük k ise diğer sınıflardan ilgisiz noktaları kapsayabilir. Ayrıca mesafe hesaplamaları ölçeğe duyarlı olduğundan özellikler uygun şekilde ölçeklendirilmelidir.

<details>
<summary>Örnek -- Phishing Tespiti için k-NN:</summary>

Yine NSL-KDD'yi kullanacağız (ikili sınıflandırma). k-NN hesaplama açısından yoğun olduğundan, bu gösterimde işlemleri yönetilebilir tutmak için eğitim verilerinin bir alt kümesini kullanacağız. Örneğin, 125 binlik veri kümesinin tamamı yerine 20.000 eğitim örneği seçecek ve k=5 komşu kullanacağız. Eğitimden sonra (aslında yalnızca verileri depoladıktan sonra) test kümesi üzerinde değerlendirme yapacağız. Ayrıca, ölçek nedeniyle tek bir özelliğin baskın hâle gelmemesini sağlamak için mesafe hesaplamasında özellikleri ölçeklendireceğiz.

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

k-NN modeli, eğitim kümesi alt kümesindeki en yakın 5 bağlantıya bakarak bir bağlantıyı sınıflandırır. Örneğin, bu komşuların 4'ü saldırı (anomali), 1'i normalse yeni bağlantı saldırı olarak sınıflandırılır. Performansı makul olabilir; ancak aynı veride iyi ayarlanmış bir Random Forest veya SVM kadar yüksek olmayabilir. Bununla birlikte, sınıf dağılımları çok düzensiz ve karmaşık olduğunda k-NN bazen öne çıkabilir; bunu etkili bir biçimde belleğe dayalı arama yaparak gerçekleştirir. Siber güvenlikte k-NN (k=1 veya küçük k değeriyle), bilinen saldırı kalıplarını örneklerden hareketle tespit etmek veya daha karmaşık sistemlerin bir bileşeni olarak (ör. kümeleme ve ardından küme üyeliğine göre sınıflandırma) kullanılabilir.
</details>

### Gradient Boosting Makineleri (örn., XGBoost)

Gradient Boosting Makineleri, yapılandırılmış veriler için en güçlü algoritmalar arasındadır. **Gradient boosting**, zayıf öğrenicilerden (genellikle karar ağaçlarından) oluşan bir topluluğun sıralı biçimde oluşturulduğu; her yeni modelin önceki topluluğun hatalarını düzelttiği tekniği ifade eder. Ağaçları paralel biçimde oluşturan ve sonuçlarının ortalamasını alan bagging'den (Random Forests) farklı olarak boosting, ağaçları *tek tek* oluşturur; her ağaç, önceki ağaçların yanlış tahmin ettiği örneklere daha fazla odaklanır.<sup>[[11]](#references)</sup>

Son yıllarda en popüler uygulamalar, tümü gradient boosting decision tree (GBDT) kütüphaneleri olan **XGBoost**, **LightGBM** ve **CatBoost**'tur. Makine öğrenimi yarışmalarında ve uygulamalarında son derece başarılı olmuş, çoğu zaman **tablo biçimindeki veri kümelerinde son teknoloji performansa ulaşmışlardır**. Siber güvenlikte araştırmacılar ve uygulayıcılar, **malware tespiti** (dosyalardan veya çalışma zamanı davranışından çıkarılan özellikleri kullanarak) ve **ağ saldırı tespiti** gibi görevlerde gradient boosted trees kullanmıştır. Örneğin bir gradient boosting modeli, "çok sayıda SYN paketi ve alışılmadık bir port varsa -> muhtemelen tarama" gibi birçok zayıf kuralı (ağaçları) birleştirerek, ince kalıpların çoğunu hesaba katan güçlü bir bileşik tespit aracı oluşturabilir.

Boosting uygulanmış ağaçlar neden bu kadar etkilidir? Dizideki her ağaç, mevcut topluluğun tahminlerindeki *artık hatalar* (gradient'ler) üzerinde eğitilir. Böylece model, zayıf olduğu alanları aşamalı olarak **"güçlendirir"**. Temel öğreniciler olarak karar ağaçlarının kullanılması, nihai modelin karmaşık etkileşimleri ve doğrusal olmayan ilişkileri yakalamasını sağlar. Ayrıca boosting'in yerleşik bir düzenlileştirme biçimi vardır: çok sayıda küçük ağaç eklemek (ve katkılarını ölçeklendirmek için bir learning rate kullanmak), uygun parametreler seçildiği sürece aşırı uyum olmadan genelleme yapmasını sağlar.

#### **Gradient Boosting'in temel özellikleri:**

-   **Problem Türü:** Öncelikle sınıflandırma ve regresyon. Güvenlikte genellikle sınıflandırma kullanılır (ör. bir bağlantıyı veya dosyayı ikili olarak sınıflandırma). İkili, çok sınıflı (uygun loss kullanıldığında) ve hatta sıralama problemlerini ele alabilir.

-   **Yorumlanabilirlik:** Düşük ila orta. Tek bir boosting uygulanmış ağaç küçük olsa da tam bir model yüzlerce ağaç içerebilir ve bir bütün olarak insanlar tarafından yorumlanamaz. Ancak Random Forest gibi özellik önem skorları sağlayabilir ve SHAP (SHapley Additive exPlanations) gibi araçlar, tekil tahminleri bir ölçüde yorumlamak için kullanılabilir.

-   **Avantajlar:** Yapılandırılmış/tablo biçimindeki veriler için çoğu zaman **en iyi performans gösteren** algoritmadır. Karmaşık kalıpları ve etkileşimleri tespit edebilir. Model karmaşıklığını uyarlamak ve aşırı uyumu önlemek için birçok ayar seçeneği sunar (ağaç sayısı, ağaç derinliği, learning rate, düzenlileştirme terimleri). Modern uygulamalar hız için optimize edilmiştir (ör. XGBoost ikinci derece gradient bilgisini ve verimli veri yapılarını kullanır). Uygun loss fonksiyonlarıyla birlikte kullanıldığında veya örnek ağırlıkları ayarlandığında dengesiz verileri daha iyi ele alma eğilimindedir.

-   **Sınırlamalar:** Daha basit modellere kıyasla ayarlaması daha karmaşıktır; ağaçlar derinse veya ağaç sayısı fazlaysa eğitim yavaş olabilir (ancak genellikle aynı veride benzer bir derin sinir ağını eğitmekten yine de hızlıdır). Model ayarlanmazsa aşırı uyum gösterebilir (ör. yetersiz düzenlileştirmeyle çok fazla derin ağaç kullanıldığında). Çok sayıda hiperparametresi olduğundan, gradient boosting'i etkili biçimde kullanmak daha fazla uzmanlık veya deneme gerektirebilir. Ayrıca ağaç tabanlı yöntemler gibi, çok seyrek ve yüksek boyutlu verileri doğrusal modeller veya Naive Bayes kadar verimli biçimde doğal olarak ele almaz (yine de, ör. metin sınıflandırmasında kullanılabilir; ancak özellik mühendisliği olmadan ilk tercih olmayabilir).

> [!TIP]
> *Siber güvenlikte kullanım alanları:* Karar ağacı veya random forest kullanılabilecek hemen her yerde, gradient boosting modeli daha yüksek doğruluk sağlayabilir. Örneğin, **Microsoft'un malware tespiti** yarışmalarında ikili dosyalardan çıkarılmış özellikler üzerinde XGBoost yaygın biçimde kullanılmıştır. **Ağ saldırı tespiti** araştırmalarında GBDT'lerle (ör. CIC-IDS2017 veya UNSW-NB15 veri kümelerinde XGBoost kullanarak) sıklıkla en iyi sonuçlar raporlanır. Bu modeller çok çeşitli özellikleri (protokol türleri, belirli olayların sıklığı, trafikle ilgili istatistiksel özellikler vb.) alıp tehditleri tespit etmek için birleştirebilir. Kimlik avı tespitinde gradient boosting; URL'lerin sözcüksel özelliklerini, alan adı itibar özelliklerini ve sayfa içeriği özelliklerini birleştirerek çok yüksek doğruluk sağlayabilir. Topluluk yaklaşımı, verilerdeki birçok uç durumu ve ince ayrıntıyı kapsar.

<details>
<summary>Örnek -- Kimlik Avı Tespiti için XGBoost:</summary>
Kimlik avı veri kümesinde bir gradient boosting sınıflandırıcısı kullanacağız. Örneği basit ve kendi içinde yeterli tutmak için `sklearn.ensemble.GradientBoostingClassifier` kullanacağız (bu, daha yavaş ama anlaşılır bir uygulamadır). Normalde daha iyi performans ve ek özellikler için `xgboost` veya `lightgbm` kütüphaneleri kullanılabilir. Modeli eğitip öncekiyle benzer şekilde değerlendireceğiz.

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

Gradient boosting modeli, bu phishing veri kümesinde muhtemelen çok yüksek doğruluk ve AUC değerlerine ulaşacaktır (literatürde görüldüğü üzere, bu tür verilerde uygun ayarlamayla bu modeller genellikle %95'in üzerinde doğruluk sağlayabilir). Bu, GBDT'lerin neden *"tablo veri kümeleri için son teknoloji model"* olarak kabul edildiğini gösterir -- karmaşık örüntüleri yakalayarak genellikle daha basit algoritmalardan daha iyi performans gösterirler.<sup>[[11]](#references)</sup> Siber güvenlik bağlamında bu, daha az hatayla daha fazla phishing sitesini veya saldırıyı tespit etmek anlamına gelebilir. Elbette, aşırı öğrenmeye karşı dikkatli olmak gerekir -- böyle bir modeli dağıtım için geliştirirken genellikle çapraz doğrulama gibi teknikler kullanır ve bir doğrulama kümesindeki performansı izleriz.

</details>

### Modelleri Birleştirme: Ensemble Learning ve Stacking

Ensemble learning, genel performansı artırmak için **birden fazla modeli birleştirme** stratejisidir. Belirli ensemble yöntemlerini zaten gördük: Random Forest (bagging yoluyla ağaçlardan oluşan bir ensemble) ve Gradient Boosting (ardışık boosting yoluyla ağaçlardan oluşan bir ensemble). Ancak **oylama ensemble'ları** veya **stacked generalization (stacking)** gibi başka yollarla da ensemble'lar oluşturulabilir. Temel fikir, farklı modellerin farklı örüntüleri yakalayabilmesi veya farklı zayıflıklara sahip olabilmesidir; bu modelleri birleştirerek **her modelin hatalarını diğerlerinin güçlü yönleriyle telafi edebiliriz**.<sup>[[12]](#references)</sup>

-   **Oylama Ensemble'ı:** Basit bir oylama sınıflandırıcısında, çeşitli modelleri (örneğin, bir lojistik regresyon, bir karar ağacı ve bir SVM) eğitir ve nihai tahmin için oy vermelerini sağlarız (sınıflandırmada çoğunluk oyu). Oyları ağırlıklandırırsak (örneğin, daha doğru modellere daha fazla ağırlık vererek), ağırlıklı oylama yöntemi elde ederiz. Bireysel modeller yeterince iyi ve birbirinden bağımsız olduğunda bu genellikle performansı artırır -- diğer modeller hatayı düzeltebileceğinden ensemble, tek bir modelin hata yapma riskini azaltır. Tek bir kişinin görüşü yerine uzmanlardan oluşan bir panele danışmak gibidir.

-   **Stacking (Stacked Ensemble):** Stacking bir adım daha ileri gider. Basit bir oylama yerine, temel modellerin tahminlerini **en iyi şekilde nasıl birleştireceğini öğrenen** bir **meta-model** eğitir. Örneğin, 3 farklı sınıflandırıcıyı (temel öğrenicileri) eğitir, ardından çıktıları (veya olasılıkları) özellik olarak bir meta-sınıflandırıcıya (genellikle lojistik regresyon gibi basit bir model) aktarırız; bu meta-sınıflandırıcı da bunları harmanlamanın en uygun yolunu öğrenir. Aşırı öğrenmeyi önlemek için meta-model bir doğrulama kümesi üzerinde veya çapraz doğrulama yoluyla eğitilir. Stacking, *hangi koşullarda hangi modellere daha çok güvenileceğini* öğrenerek çoğu zaman basit oylamadan daha iyi performans gösterebilir. Siber güvenlikte bir model ağ taramalarını yakalamada daha iyi, diğeri ise malware beaconing'i yakalamada daha iyi olabilir; bir stacking modeli her birine uygun şekilde güvenmeyi öğrenebilir.

Oylama veya stacking yoluyla oluşturulan ensemble'lar genellikle **doğruluğu** ve sağlamlığı artırır. Dezavantajı, karmaşıklığın artması ve bazen yorumlanabilirliğin azalmasıdır (ancak karar ağaçlarının ortalaması gibi bazı ensemble yaklaşımları, örneğin özellik önem düzeyleri aracılığıyla, yine de bazı bilgiler sağlayabilir). Uygulamada, operasyonel kısıtlamalar elveriyorsa ensemble kullanmak daha yüksek tespit oranları sağlayabilir. Siber güvenlik yarışmalarında (ve genel olarak Kaggle yarışmalarında) kazanan birçok çözüm, performansın son kırıntısını da elde etmek için ensemble tekniklerini kullanır.

<details>
<summary>Örnek -- Phishing Tespiti için Oylama Ensemble'ı:</summary>
Model stacking'i açıklamak için, phishing veri kümesinde ele aldığımız modellerden birkaçını birleştirelim. Temel öğreniciler olarak lojistik regresyon, karar ağacı ve k-NN; tahminlerini bir araya getirmek için de meta-öğrenici olarak Random Forest kullanacağız. Meta-öğrenici, temel öğrenicilerin çıktıları üzerinde (eğitim kümesinde çapraz doğrulama kullanılarak) eğitilecektir. Stacked modelin, bireysel modeller kadar iyi veya onlardan biraz daha iyi performans göstermesini bekliyoruz.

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
Stacked ensemble, temel modellerin birbirini tamamlayan güçlü yönlerinden yararlanır. Örneğin lojistik regresyon verilerin doğrusal yönlerini ele alabilir, karar ağacı belirli kural benzeri etkileşimleri yakalayabilir ve k-NN özellik uzayındaki yerel komşuluklarda başarılı olabilir. Meta-model (burada random forest), bu girdilerin nasıl ağırlıklandırılacağını öğrenebilir. Ortaya çıkan metrikler genellikle tek bir modelin metriklerine kıyasla (küçük de olsa) iyileşme gösterir. Kimlik avı örneğimizde, lojistik regresyonun F1 değeri 0.95, ağacınki 0.94 ise stack, her modelin hata yaptığı noktaları yakalayarak 0.96 değerine ulaşabilir.

Bunun gibi ensemble yöntemleri, *"birden fazla modeli birleştirmenin genellikle daha iyi genelleme sağladığı"* ilkesini ortaya koyar.<sup>[[12]](#references)</sup> Siber güvenlikte bu yöntem, birden fazla tespit motoru (biri kural tabanlı, biri makine öğrenimi tabanlı, biri anomali tabanlı olabilir) ve uyarılarını toplayan bir katman kullanılarak (etkin biçimde bir ensemble biçimi) daha yüksek güvenle nihai karar vermek için uygulanabilir. Bu tür sistemler devreye alınırken ek karmaşıklık göz önünde bulundurulmalı ve ensemble'ın yönetilmesi veya açıklanması çok zor bir hâle gelmemesi sağlanmalıdır. Ancak doğruluk açısından ensemble yöntemleri ve stacking, model performansını artırmak için güçlü araçlardır.

</details>

[Derin öğrenme sayfasında](AI-Deep-Learning.md) açıklanan sinir ağı yaklaşımları, veri kümesi ve hesaplama bütçesi ek karmaşıklığı haklı çıkardığında, izinsiz giriş tespiti için bu klasik modelleri tamamlayabilir.<sup>[[13]](#references)</sup>

## References

- [1] [Siber Güvenlikte AI ve Makine Öğrenimi - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Doğrusal Regresyon, Açıklamalı - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Lojistik Regresyon - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Makine Öğrenimi ve Birden Fazla Veri Kümesi Kullanarak Kimlik Avı Saldırılarının ve Web Sitelerinin Sınıflandırılması (Karşılaştırmalı Bir Analiz)"](https://arxiv.org/pdf/2101.02552)
- [5] [Karar Ağacı - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Bilgi Kazanımı ile Random Forest Sınıflandırıcısı Kullanarak Hizmet Engelleme Saldırılarının Tespiti"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Gini Safsızlığı Tabanlı Ağırlıklı Random Forest (GIWRF) Özellik Seçim Tekniği Kullanarak İzinsiz Giriş Tespit Sistemi için Makine Öğrenimi Modellerinin Performans Analizi"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Support Vector Machine Nedir? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Naive Bayes spam filtreleme - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [k-Nearest Neighbors (KNN) Nedir? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT Gizemini Çözüyor: LightGBM, XGBoost ve CatBoost Nasıl Çalışır? - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Öğrenme: Güçlü Yönleri Birleştirerek Model Performansını Artırma - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Derin Öğrenme İzinsiz Giriş Tespit Sistemlerini Nasıl Geliştirir](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
