# <span class="translation-source-anchor" id="supervised-learning-algorithms"></span>Алгоритми навчання з учителем

{{#include ../banners/hacktricks-training.md}}

## <span class="translation-source-anchor" id="basic-information"></span>Основна інформація

Навчання з учителем використовує марковані дані для навчання моделей, здатних робити прогнози щодо нових, раніше не бачених вхідних даних. У кібербезпеці supervised machine learning широко застосовується для таких завдань, як виявлення вторгнень (класифікація мережевого трафіку як *нормального* або *атаки*), виявлення шкідливого ПЗ (розрізнення шкідливого та безпечного програмного забезпечення), виявлення фішингу (ідентифікація шахрайських вебсайтів або електронних листів) і фільтрація спаму, серед іншого.<sup>[[1]](#references)</sup> Кожен алгоритм має свої переваги та підходить для різних типів задач (класифікація або регресія). Нижче ми розглянемо основні алгоритми навчання з учителем, пояснимо, як вони працюють, і продемонструємо їх використання на реальних наборах даних із кібербезпеки. Також ми обговоримо, як поєднання моделей (ансамблеве навчання) часто може покращити прогнозну ефективність.

## <span class="translation-source-anchor" id="algorithms"></span>Алгоритми

-   **Лінійна регресія:** фундаментальний алгоритм регресії для прогнозування числових результатів шляхом підбору лінійного рівняння до даних.

-   **Логістична регресія:** алгоритм класифікації (попри свою назву), який використовує логістичну функцію для моделювання ймовірності бінарного результату.

-   **Дерева рішень:** моделі з деревоподібною структурою, які розділяють дані за ознаками для створення прогнозів; часто використовуються завдяки своїй інтерпретованості.

-   **Випадкові ліси:** ансамбль дерев рішень (за допомогою bagging), який підвищує точність і зменшує перенавчання.

-   **Метод опорних векторів (SVM):** класифікатори з максимальним зазором, які знаходять оптимальну роздільну гіперплощину; можуть використовувати ядра для нелінійних даних.

-   **Naive Bayes:** імовірнісний класифікатор на основі теореми Байєса з припущенням про незалежність ознак, відомий своїм використанням у фільтрації спаму.

-   **k-найближчих сусідів (k-NN):** простий класифікатор, заснований на екземплярах, який призначає зразку мітку на основі класу більшості його найближчих сусідів.

-   **Моделі градієнтного бустингу:** ансамблеві моделі (наприклад, XGBoost, LightGBM), які створюють сильний предиктор шляхом послідовного додавання слабших моделей (зазвичай дерев рішень).

Кожен наведений нижче розділ містить покращений опис алгоритму та **приклад коду Python** з використанням бібліотек на кшталт `pandas` і `scikit-learn` (а також `PyTorch` для прикладу нейронної мережі). У прикладах використовуються загальнодоступні набори даних із кібербезпеки (наприклад, NSL-KDD для виявлення вторгнень і набір даних Phishing Websites), а також дотримується узгоджена структура:

1.  **Завантаження набору даних** (завантаження через URL, якщо доступно).

2.  **Попередня обробка даних** (наприклад, кодування категоріальних ознак, масштабування значень, розділення на навчальний і тестовий набори).

3.  **Навчання моделі** на навчальних даних.

4.  **Оцінювання** на тестовому наборі за допомогою таких метрик: accuracy, precision, recall, F1-score і ROC AUC для класифікації (а також середньоквадратична помилка для регресії).

Розгляньмо кожен алгоритм:

### <span class="translation-source-anchor" id="linear-regression"></span>Лінійна регресія

Лінійна регресія — це алгоритм **регресії**, який використовується для прогнозування неперервних числових значень. Він припускає лінійний зв’язок між вхідними ознаками (незалежними змінними) та вихідними даними (залежною змінною). Модель намагається підібрати пряму (або гіперплощину у просторах більшої розмірності), яка найкраще описує зв’язок між ознаками та цільовим показником. Зазвичай це робиться шляхом мінімізації суми квадратів помилок між прогнозованими та фактичними значеннями (метод звичайних найменших квадратів).<sup>[[2]](#references)</sup>

Найпростіше лінійну регресію можна представити у вигляді прямої:

```plaintext
y = mx + b
```

Де:

- `y` — прогнозоване значення (вихід)
- `m` — нахил лінії (коефіцієнт)
- `x` — вхідна ознака
- `b` — y-перетин

Мета лінійної регресії — знайти лінію, яка найкраще відповідає даним і мінімізує різницю між прогнозованими та фактичними значеннями в наборі даних. Звичайно, це дуже просто: це була б пряма лінія, що розділяє 2 категорії, але якщо додати більше вимірів, лінія стає складнішою:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Варіанти використання у кібербезпеці:* сама лінійна регресія рідше застосовується для основних завдань безпеки (які часто є задачами класифікації), але її можна використовувати для прогнозування числових результатів. Наприклад, лінійну регресію можна застосувати для **прогнозування обсягу мережевого трафіку** або **оцінювання кількості атак за певний період** на основі історичних даних. Вона також може прогнозувати оцінку ризику або очікуваний час до виявлення атаки за певних системних показників. На практиці алгоритми класифікації (як-от логістична регресія або дерева) частіше використовують для виявлення вторгнень чи шкідливого програмного забезпечення, але лінійна регресія є фундаментальним методом і корисна для аналізу, орієнтованого на регресію.

#### <span class="translation-source-anchor" id="key-characteristics-of-linear-regression"></span>**Ключові характеристики лінійної регресії:**

-   **Тип задачі:** Регресія (прогнозування неперервних значень). Не підходить для безпосередньої класифікації, якщо до вихідного значення не застосувати порогове значення.

-   **Інтерпретованість:** Висока -- коефіцієнти легко інтерпретувати, оскільки вони показують лінійний вплив кожної ознаки.

-   **Переваги:** Простота та швидкість; хороший базовий метод для задач регресії; добре працює, коли фактичний взаємозв’язок є приблизно лінійним.

-   **Обмеження:** Не може охопити складні або нелінійні взаємозв’язки (без ручної інженерії ознак); схильна до недонавчання, якщо взаємозв’язки є нелінійними; чутлива до викидів, які можуть спотворювати результати.

-   **Пошук найкращого наближення:** Щоб знайти лінію найкращого наближення, яка розділяє можливі категорії, ми використовуємо метод, що називається **Ordinary Least Squares (OLS)**. Цей метод мінімізує суму квадратів різниць між спостережуваними значеннями та значеннями, спрогнозованими лінійною моделлю.

<details>
<summary>Приклад – Прогнозування тривалості з’єднання методом регресії на даних про вторгнення
</summary>
Нижче ми демонструємо використання лінійної регресії із застосуванням набору даних NSL-KDD з кібербезпеки. Ми розглянемо це як задачу регресії, прогнозуючи `duration` мережевих з’єднань на основі інших ознак. (Насправді `duration` є однією з ознак NSL-KDD; тут ми використовуємо її лише для ілюстрації регресії.) Ми завантажуємо набір даних, попередньо обробляємо його (кодуємо категоріальні ознаки), навчаємо модель лінійної регресії та оцінюємо Mean Squared Error (MSE) і показник R² на тестовому наборі.


<div>
<span class="translation-source-anchor" id="-1-column-names-taken-from-the-nslkdd-documentation-"></span>
<span class="translation-source-anchor" id="-2-load-data-without-header-row-"></span>
<span class="translation-source-anchor" id="-3-encode-the-3-nominal-features-"></span>
<span class="translation-source-anchor" id="-4-prepare-features--target-"></span>
<span class="translation-source-anchor" id="-5-train--evaluate-simple-linear-regression-"></span>
</div>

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

У цьому прикладі модель лінійної регресії намагається передбачити `duration` з'єднання на основі інших мережевих ознак. Ми вимірюємо продуктивність за допомогою середньоквадратичної помилки (MSE) і R². Значення R², близьке до 1.0, означало б, що модель пояснює більшу частину дисперсії `duration`, тоді як низьке або від'ємне значення R² вказує на погану відповідність. (Не дивуйтеся, якщо R² тут буде низьким -- передбачення `duration` за наведеними ознаками може бути складним, а лінійна регресія може не враховувати закономірності, якщо вони є складними.)
</details>

### <span class="translation-source-anchor" id="logistic-regression"></span>Логістична регресія

Логістична регресія -- це алгоритм **класифікації**, який моделює ймовірність того, що екземпляр належить до певного класу (зазвичай до "позитивного" класу). Попри свою назву, *логістична* регресія використовується для дискретних результатів (на відміну від лінійної регресії, яка призначена для неперервних результатів). Вона особливо часто використовується для **бінарної класифікації** (двох класів, наприклад, шкідливий проти безпечного), але її можна розширити для задач із кількома класами (за допомогою підходів softmax або one-vs-rest).<sup>[[3]](#references)</sup>

Логістична регресія використовує логістичну функцію (також відому як сигмоїдна функція) для перетворення передбачених значень на ймовірності. Зверніть увагу, що сигмоїдна функція має значення від 0 до 1 і зростає за S-подібною кривою відповідно до потреб класифікації, що робить її корисною для задач бінарної класифікації. Тому кожна ознака кожного вхідного значення множиться на призначену їй вагу, а результат передається через сигмоїдну функцію для отримання ймовірності:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Де:

- `p(y=1|x)` — це ймовірність того, що вихід `y` дорівнює 1 за заданого входу `x`
- `e` — основа натурального логарифма
- `z` — лінійна комбінація вхідних ознак, зазвичай представлена як `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Зверніть увагу, що знову ж таки в найпростішій формі це пряма лінія, але у складніших випадках вона стає гіперплощиною з кількома вимірами (по одному на кожну ознаку).

> [!TIP]
> *Випадки використання у кібербезпеці:* Оскільки багато проблем безпеки фактично є рішеннями «так/ні», логістична регресія широко використовується. Наприклад, система виявлення вторгнень може за допомогою логістичної регресії визначати, чи є мережеве з'єднання атакою, на основі його ознак. Для виявлення phishing логістична регресія може об'єднувати ознаки вебсайту (довжину URL, наявність символу "@» тощо) у ймовірність того, що це phishing. Вона використовувалася в ранніх фільтрах спаму й досі залишається надійним базовим методом для багатьох завдань класифікації.

<div><span class="translation-source-anchor" id="логістична-регресія-для-класифікації-не-бінарних-даних"></span></div>

#### <span class="translation-source-anchor" id="logistic-regression-for-non-binary-classification"></span>Логістична регресія для небінарної класифікації

Логістична регресія призначена для бінарної класифікації, але її можна розширити для роботи з багатокласовими задачами за допомогою таких методів, як **one-vs-rest** (OvR) або **softmax regression**. У OvR для кожного класу навчається окрема модель логістичної регресії, яка розглядає цей клас як позитивний, а всі інші — як негативні. Клас із найвищою передбаченою ймовірністю обирається як остаточний прогноз. Softmax regression узагальнює логістичну регресію для кількох класів, застосовуючи функцію softmax до вихідного шару й формуючи розподіл ймовірностей для всіх класів.

#### <span class="translation-source-anchor" id="key-characteristics-of-logistic-regression"></span>**Ключові характеристики логістичної регресії:**

-   **Тип задачі:** Класифікація (зазвичай бінарна). Передбачає ймовірність позитивного класу.

-   **Інтерпретованість:** Висока — як і в лінійній регресії, коефіцієнти ознак можуть показувати, як кожна ознака впливає на логарифм шансів результату. Цю прозорість часто цінують у системах безпеки для розуміння того, які фактори сприяють формуванню сповіщення.

-   **Переваги:** Проста та швидка в навчанні; добре працює, коли залежність між ознаками та логарифмом шансів результату є лінійною. Формує ймовірності, що дає змогу оцінювати ризик. За правильно підібраної регуляризації добре узагальнюється й краще працює з мультиколінеарністю, ніж звичайна лінійна регресія.

-   **Обмеження:** Припускає лінійну межу прийняття рішень у просторі ознак (не працює, якщо справжня межа є складною/нелінійною). Її результати можуть бути гіршими в задачах, де взаємодії або нелінійні ефекти є критично важливими, якщо вручну не додати поліноміальні ознаки або ознаки взаємодії. Також логістична регресія менш ефективна, якщо класи неможливо легко розділити лінійною комбінацією ознак.


<details>
<summary>Приклад – Виявлення фішингових сайтів логістичною регресією:</summary>

Ми використаємо **Phishing Websites Dataset** (із репозиторію UCI), який містить виділені ознаки вебсайтів (наприклад, чи містить URL IP-адресу, вік домену, наявність підозрілих елементів у HTML тощо) і мітку, що вказує, чи є сайт phishing або легітимним.<sup>[[4]](#references)</sup> Ми навчимо модель логістичної регресії класифікувати вебсайти, а потім оцінимо її accuracy, precision, recall, F1-score і ROC AUC на тестовій вибірці.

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

У цьому прикладі виявлення phishing logistic regression генерує ймовірність того, що кожен вебсайт є phishing-сайтом. Оцінюючи accuracy, precision, recall і F1, ми отримуємо уявлення про продуктивність моделі. Наприклад, високий recall означає, що вона виявляє більшість phishing-сайтів (це важливо для безпеки, щоб мінімізувати кількість пропущених атак), тоді як висока precision означає малу кількість false alarms (це важливо, щоб уникнути втоми аналітиків). ROC AUC (Area Under the ROC Curve) дає незалежну від порогу оцінку продуктивності (1.0 — ідеальний результат, 0.5 — не краще за випадкове вгадування). Logistic regression часто добре працює в таких завданнях, але якщо межа прийняття рішення між phishing- і легітимними сайтами є складною, можуть знадобитися потужніші нелінійні моделі.

</details>

### <span class="translation-source-anchor" id="decision-trees"></span>Дерева рішень

Дерево рішень — це універсальний **алгоритм supervised learning**, який можна використовувати як для завдань класифікації, так і для регресії. Воно навчає ієрархічну деревоподібну модель прийняття рішень на основі ознак даних. Кожен внутрішній вузол дерева представляє перевірку певної ознаки, кожна гілка представляє результат цієї перевірки, а кожен листовий вузол представляє передбачений клас (для класифікації) або значення (для регресії).<sup>[[5]](#references)</sup>

Для побудови дерева такі алгоритми, як CART (Classification and Regression Tree), використовують показники на кшталт **Gini impurity** або **information gain (entropy)**, щоб на кожному кроці вибрати найкращу ознаку та поріг для розділення даних. Мета кожного розділення — розподілити дані так, щоб підвищити однорідність цільової змінної в отриманих підмножинах (у задачах класифікації кожен вузол має бути якомога чистішим і містити переважно один клас).

Дерева рішень є **високоінтерпретованими** -- можна простежити шлях від кореня до листа, щоб зрозуміти логіку передбачення (наприклад, *"IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN classify as attack"*). Це цінно в cybersecurity, оскільки дає змогу пояснити, чому було створено певне alert. Дерева можуть безпосередньо працювати як із числовими, так і з категоріальними даними та потребують мінімальної попередньої обробки (наприклад, масштабування ознак не потрібне).

Однак окреме дерево рішень може легко перенавчитися на навчальних даних, особливо якщо воно має значну глибину (багато розділень). Щоб запобігти перенавчанню, часто застосовують такі методи, як pruning (обмеження глибини дерева або встановлення мінімальної кількості зразків на лист).

Є 3 основні компоненти дерева рішень:
- **Root Node**: верхній вузол дерева, що представляє весь набір даних.
- **Internal Nodes**: вузли, що представляють ознаки та рішення на їх основі.
- **Leaf Nodes**: вузли, що представляють кінцевий результат або передбачення.

Дерево може зрештою виглядати так:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Варіанти використання в кібербезпеці:* Дерева рішень використовувалися в системах виявлення вторгнень для виведення **правил** ідентифікації атак. Наприклад, ранні IDS на основі ID3/C4.5 генерували зрозумілі для людини правила для розрізнення нормального та шкідливого трафіку. Їх також використовують під час аналізу malware, щоб визначити, чи є файл шкідливим, на основі його атрибутів (розмір файлу, ентропія секцій, виклики API тощо). Зрозумілість дерев рішень робить їх корисними, коли потрібна прозорість -- аналітик може перевірити дерево, щоб підтвердити логіку виявлення.

#### <span class="translation-source-anchor" id="key-characteristics-of-decision-trees"></span>**Ключові характеристики дерев рішень:**

-   **Тип задачі:** Класифікація та регресія. Зазвичай використовуються для класифікації атак і нормального трафіку тощо.

-   **Інтерпретованість:** Дуже висока -- рішення моделі можна візуалізувати та зрозуміти як набір правил if-then. Це значна перевага в security для забезпечення довіри та перевірки поведінки моделі.

-   **Переваги:** Можуть виявляти нелінійні залежності та взаємодії між ознаками (кожне розділення можна розглядати як взаємодію). Немає потреби масштабувати ознаки або виконувати one-hot кодування категоріальних змінних -- дерева обробляють їх нативно. Швидкий inference (прогнозування полягає лише в проходженні шляхом у дереві).

-   **Обмеження:** Схильні до перенавчання, якщо їх не контролювати (глибоке дерево може запам’ятати навчальний набір). Вони можуть бути нестабільними -- незначні зміни в даних можуть призвести до іншої структури дерева. Як окремі моделі, вони можуть мати нижчу точність порівняно з досконалішими методами (ансамблі на кшталт Random Forests зазвичай працюють краще, зменшуючи дисперсію).

-   **Пошук найкращого розділення:**
  - **Домішка Gini**: Вимірює неоднорідність вузла. Нижче значення домішки Gini вказує на краще розділення. Формула:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Де `p_i` -- частка екземплярів класу `i`.
  
  - **Ентропія**: Вимірює невизначеність у наборі даних. Нижче значення ентропії вказує на краще розділення. Формула:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Де `p_i` -- частка екземплярів класу `i`.
  
  - **Information Gain**: Зменшення ентропії або домішки Gini після розділення. Що вищий information gain, то краще розділення. Обчислюється так:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Крім того, побудова дерева завершується, коли:
- Усі екземпляри у вузлі належать до одного класу. Це може призвести до перенавчання.
- Досягнуто максимальної (жорстко заданої) глибини дерева. Це спосіб запобігти перенавчанню.
- Кількість екземплярів у вузлі нижча за певний поріг. Це також спосіб запобігти перенавчанню.
- Information gain від подальших розділень нижчий за певний поріг. Це також спосіб запобігти перенавчанню.

<details>
<summary>Приклад – Виявлення вторгнень за допомогою дерева рішень:</summary>
Ми навчимо дерево рішень на наборі даних NSL-KDD для класифікації мережевих з’єднань як *нормальних* або *атак*. NSL-KDD -- це покращена версія класичного набору даних KDD Cup 1999 з такими ознаками, як тип протоколу, service, тривалість, кількість невдалих входів тощо, а також міткою, що вказує на тип атаки або значення "normal". Ми зіставимо всі типи атак із класом "anomaly" (бінарна класифікація: normal проти anomaly). Після навчання ми оцінимо результати роботи дерева на тестовому наборі.


<div>
<span class="translation-source-anchor" id="1--nslkdd-column-names-41-features--class--difficulty"></span>
<span class="translation-source-anchor" id="2--load-data--headerless-csv"></span>
<span class="translation-source-anchor" id="3--encode-the-3-nominal-features"></span>
<span class="translation-source-anchor" id="4--prepare-x--y---binary-0--normal-1--attack"></span>
<span class="translation-source-anchor" id="5--train-decisiontree"></span>
<span class="translation-source-anchor" id="6--evaluate"></span>
</div>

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

У цьому прикладі дерева рішень ми обмежили глибину дерева значенням 10, щоб уникнути надмірного перенавчання (параметр `max_depth=10`). Метрики показують, наскільки добре дерево розрізняє нормальний і атакувальний трафік. Висока повнота (recall) означає, що воно виявляє більшість атак (що важливо для IDS), тоді як висока точність (precision) означає малу кількість хибних спрацювань. Дерева рішень часто забезпечують прийнятну точність на структурованих даних, але одне дерево може не досягати максимально можливої продуктивності. Водночас *інтерпретованість* моделі є великою перевагою -- ми можемо дослідити розгалуження дерева, щоб побачити, наприклад, які ознаки (наприклад, `service`, `src_bytes` тощо) найбільше впливають на позначення з'єднання як шкідливого.

</details>

### <span class="translation-source-anchor" id="випадкові-ліси"></span>Random Forests

Random Forest -- це метод **ансамблевого навчання**, який будується на основі дерев рішень для підвищення продуктивності. Random forest навчає кілька дерев рішень (звідси й назва "ліс") і об'єднує їхні результати для формування остаточного прогнозу (для класифікації зазвичай використовується голосування більшості). Дві основні ідеї random forest -- це **bagging** (bootstrap aggregating) і **випадковість ознак**:

-   **Bagging:** Кожне дерево навчається на випадковій bootstrap-вибірці навчальних даних (вибірка з поверненням). Це створює різноманітність серед дерев.

-   **Випадковість ознак:** На кожному розгалуженні дерева для поділу розглядається випадкова підмножина ознак (замість усіх ознак). Це додатково зменшує кореляцію між деревами.

Усереднюючи результати багатьох дерев, random forest зменшує дисперсію, яку може мати одне дерево рішень. Простими словами, окремі дерева можуть перенавчатися або бути зашумленими, але велика кількість різноманітних дерев, що голосують разом, згладжує ці помилки. У результаті модель часто має **вищу точність** і краще узагальнює дані, ніж одне дерево рішень. Крім того, random forests можуть надавати оцінку важливості ознак (аналізуючи, наскільки кожен поділ за ознакою в середньому зменшує нечистоту).

Random forests стали **робочим інструментом у кібербезпеці** для таких завдань, як виявлення вторгнень, класифікація malware і виявлення спаму. Вони часто добре працюють одразу після запуску з мінімальним налаштуванням і можуть обробляти великі набори ознак. Наприклад, у виявленні вторгнень random forest може перевершувати окреме дерево рішень, виявляючи більш subtle patterns атак із меншою кількістю хибнопозитивних спрацювань. Дослідження показали, що random forests добре порівнюються з іншими алгоритмами під час класифікації атак у таких наборах даних, як NSL-KDD і UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

<div><span class="translation-source-anchor" id="основні-характеристики-випадкових-лісів"></span></div>

#### <span class="translation-source-anchor" id="key-characteristics-of-random-forests"></span>**Ключові характеристики Random Forests:**

-   **Тип завдання:** Переважно класифікація (також використовується для регресії). Дуже добре підходить для багатовимірних структурованих даних, поширених у security logs.

-   **Інтерпретованість:** Нижча, ніж у одного дерева рішень -- нелегко візуалізувати або пояснити сотні дерев одночасно. Однак оцінки важливості ознак дають певне уявлення про те, які атрибути є найвпливовішими.

-   **Переваги:** Загалом вища точність, ніж у моделей на основі одного дерева, завдяки ансамблевому ефекту. Стійкість до перенавчання -- навіть якщо окремі дерева перенавчаються, ансамбль краще узагальнює дані. Обробляє як числові, так і категоріальні ознаки та певною мірою може працювати з відсутніми даними. Також він відносно стійкий до викидів.

-   **Обмеження:** Розмір моделі може бути великим (багато дерев, кожне з яких потенційно може бути глибоким). Прогнозування повільніше, ніж для одного дерева (потрібно агрегувати результати багатьох дерев). Нижча інтерпретованість -- хоча важливі ознаки відомі, точну логіку нелегко відстежити у вигляді простого правила. Якщо набір даних є надзвичайно багатовимірним і розрідженим, навчання дуже великого forest може бути обчислювально складним.

-   **Процес навчання:**
  1. **Bootstrap Sampling**: Випадково вибрати навчальні дані з поверненням, щоб створити кілька підмножин (bootstrap-вибірок).
  2. **Побудова дерева**: Для кожної bootstrap-вибірки побудувати дерево рішень, використовуючи випадкову підмножину ознак на кожному розгалуженні. Це створює різноманітність серед дерев.
  3. **Агрегація**: Для завдань класифікації остаточний прогноз формується шляхом голосування більшості за прогнозами всіх дерев. Для завдань регресії остаточним прогнозом є середнє значення прогнозів усіх дерев.

<details>
<summary>Приклад – Виявлення вторгнень випадковим лісом на наборі NSL-KDD:</summary>
Ми використаємо той самий набір даних NSL-KDD (із двома мітками: normal і anomaly) і навчимо класифікатор Random Forest. Очікуємо, що random forest працюватиме не гірше або краще за одне дерево рішень, оскільки ансамблеве усереднення зменшує дисперсію. Ми оцінимо його за допомогою тих самих метрик.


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

Випадковий ліс зазвичай демонструє сильні результати в цьому завданні виявлення вторгнень. Ми можемо спостерігати покращення таких метрик, як F1 або AUC, порівняно з одним деревом рішень, особливо щодо повноти або точності, залежно від даних. Це узгоджується з розумінням того, що *«Random Forest (RF) є ансамблевим класифікатором і ефективно виконує класифікацію атак порівняно з іншими традиційними класифікаторами»*.<sup>[[6]](#references)</sup> У контексті security operations модель випадкового лісу може надійніше виявляти атаки, одночасно зменшуючи кількість хибних тривог завдяки усередненню багатьох правил прийняття рішень. Важливість ознак, отримана з лісу, може показати, які мережеві ознаки найбільше вказують на атаки (наприклад, певні мережеві служби або незвично велика кількість пакетів).

</details>

### <span class="translation-source-anchor" id="машини-опорних-векторів-svm"></span>Support Vector Machines (SVM)

Support Vector Machines — це потужні моделі supervised learning, які переважно використовуються для класифікації (а також для регресії у вигляді SVR). SVM намагається знайти **оптимальну роздільну гіперплощину**, яка максимізує відстань між двома класами. Лише підмножина навчальних точок («опорні вектори», найближчі до межі) визначає положення цієї гіперплощини. Максимізація відстані (між опорними векторами та гіперплощиною) зазвичай забезпечує SVM хорошу узагальнювальну здатність.<sup>[[8]](#references)</sup>

Ключовою перевагою SVM є можливість використовувати **ядерні функції** для роботи з нелінійними залежностями. Дані можна неявно перетворити у простір ознак вищої розмірності, де може існувати лінійний роздільник. Поширені ядра включають поліноміальне ядро, радіально-базисну функцію (RBF) і сигмоїдальне ядро. Наприклад, якщо класи мережевого трафіку не є лінійно роздільними у вихідному просторі ознак, ядро RBF може відобразити їх у простір вищої розмірності, де SVM знайде лінійний поділ (який відповідає нелінійній межі у вихідному просторі). Гнучкість вибору ядер дає змогу SVM розв’язувати різноманітні задачі.

Відомо, що SVM добре працюють у ситуаціях із просторами ознак високої розмірності (наприклад, із текстовими даними або послідовностями opcode malware), а також у випадках, коли кількість ознак велика порівняно з кількістю зразків. У 2000-х роках їх широко застосовували в багатьох ранніх рішеннях кібербезпеки, таких як класифікація malware та anomaly-based intrusion detection, часто отримуючи високу точність.

Однак SVM погано масштабується до дуже великих наборів даних (складність навчання є надлінійною щодо кількості зразків, а використання пам’яті може бути значним, оскільки може знадобитися зберігати багато опорних векторів). На практиці для таких завдань, як network intrusion detection із мільйонами записів, SVM може працювати надто повільно без ретельного subsampling або використання наближених методів.

#### <span class="translation-source-anchor" id="key-characteristics-of-svm"></span>**Ключові характеристики SVM:**

-   **Тип задачі:** Класифікація (бінарна або багатокласова за допомогою one-vs-one/one-vs-rest) і варіанти регресії. Часто використовується для бінарної класифікації з чітким розділенням за межею.

-   **Інтерпретованість:** Середня -- SVM не такі інтерпретовані, як дерева рішень або logistic regression. Хоча можна визначити, які точки даних є опорними векторами, і приблизно зрозуміти, які ознаки можуть мати вплив (через ваги у випадку лінійного ядра), на практиці SVM (особливо з нелінійними ядрами) розглядають як black-box класифікатори.

-   **Переваги:** Ефективні у просторах високої розмірності; можуть моделювати складні межі прийняття рішень за допомогою kernel trick; стійкі до перенавчання, якщо відстань максимізується (особливо за правильного параметра regularization C); добре працюють навіть тоді, коли класи не розділені великою відстанню (знаходять найкращу компромісну межу).

-   **Обмеження:** **Обчислювально ресурсоємні** для великих наборів даних (і навчання, і прогнозування погано масштабуються зі зростанням обсягу даних). Потребують ретельного налаштування параметрів ядра та regularization (C, тип ядра, gamma для RBF тощо). Безпосередньо не надають ймовірнісних виходів (хоча для отримання ймовірностей можна використовувати Platt scaling). Крім того, SVM можуть бути чутливими до вибору параметрів ядра --- невдалий вибір може призвести до недонавчання або перенавчання.

*Застосування у кібербезпеці:* SVM використовували для **виявлення malware** (наприклад, класифікації файлів на основі виділених ознак або послідовностей opcode), **виявлення мережевих аномалій** (класифікації трафіку як нормального або шкідливого) та **виявлення phishing** (із використанням ознак URL). Наприклад, SVM може отримати ознаки електронного листа (кількість певних ключових слів, оцінки репутації відправника тощо) і класифікувати його як phishing або легітимний. Їх також застосовували для **intrusion detection** на наборах ознак на кшталт KDD, часто досягаючи високої точності ціною значних обчислень.

<details>
<summary>Приклад – Класифікація шкідливих програм за допомогою SVM:</summary>
Ми знову використаємо набір даних вебсайтів phishing, цього разу із SVM. Оскільки SVM може працювати повільно, за потреби ми використаємо підмножину даних для навчання (набір даних містить приблизно 11 тисяч екземплярів, із якими SVM може працювати прийнятно). Ми використаємо ядро RBF, яке є поширеним вибором для нелінійних даних, і ввімкнемо оцінювання ймовірностей для обчислення ROC AUC.

<div>
<span class="translation-source-anchor" id="1--load-dataset---openml-id-4534-phishingwebsites"></span>
<span class="translation-source-anchor" id="-as_frametrue----returns-a-pandas-dataframe"></span>
<span class="translation-source-anchor" id="-1"></span>
<span class="translation-source-anchor" id="-2"></span>
<span class="translation-source-anchor" id="2--target-0--legitimate-1--phishing"></span>
<span class="translation-source-anchor" id="the-raw-column-has-values-1-0--1"></span>
<span class="translation-source-anchor" id="1---legitimate----0"></span>
<span class="translation-source-anchor" id="0-----1-----------phishing-----1"></span>
<span class="translation-source-anchor" id="-3"></span>
<span class="translation-source-anchor" id="train--test-split--stratified-keeps-class-proportions"></span>
<span class="translation-source-anchor" id="-4"></span>
<span class="translation-source-anchor" id="3--preprocess-standardize-features-mean0--std1"></span>
<span class="translation-source-anchor" id="-5"></span>
<span class="translation-source-anchor" id="-6"></span>
<span class="translation-source-anchor" id="4--model-rbfkernel-svm"></span>
<span class="translation-source-anchor" id="-c10---------regularization-strength"></span>
<span class="translation-source-anchor" id="-gammascale-1--n_features--varx"></span>
<span class="translation-source-anchor" id="-probabilitytrue---enable-predict_proba-for-rocauc"></span>
<span class="translation-source-anchor" id="-7"></span>
<span class="translation-source-anchor" id="-8"></span>
<span class="translation-source-anchor" id="5--evaluation"></span>
<span class="translation-source-anchor" id="-9"></span>
</div>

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

Модель SVM виведе метрики, які можна порівняти з логістичною регресією для того самого завдання. Ми можемо виявити, що SVM досягає високих accuracy та AUC, якщо дані добре розділяються за ознаками. З іншого боку, якщо датасет містить багато шуму або класи перекриваються, SVM може не демонструвати значної переваги над логістичною регресією. На практиці SVM може забезпечити приріст, коли між ознаками та класом існують складні нелінійні залежності — RBF kernel може捕лювати вигнуті межі прийняття рішень, які логістична регресія не змогла б відобразити. Як і для всіх моделей, потрібне ретельне налаштування `C` (регуляризації) та параметрів kernel (наприклад, `gamma` для RBF), щоб збалансувати bias і variance.

</details>

#### <span class="translation-source-anchor" id="differences-between-logistic-regression-and-svm"></span>Відмінності між логістичною регресією та SVM

| Аспект | **Логістична регресія** | **Support Vector Machines** |
|---|---|---|
| **Цільова функція** | Мінімізує **log‑loss** (крос-ентропію). | Максимізує **margin**, мінімізуючи **hinge‑loss**. |
| **Межа прийняття рішень** | Знаходить **гіперплощину найкращої відповідності**, яка моделює _P(y\|x)_. | Знаходить **гіперплощину з максимальним margin** (найбільшим проміжком до найближчих точок). |
| **Вивід** | **Імовірнісний** — надає калібровані ймовірності класів через σ(w·x + b). | **Детермінований** — повертає мітки класів; для отримання ймовірностей потрібні додаткові кроки (наприклад, Platt scaling). |
| **Регуляризація** | L2 (типова) або L1, безпосередньо балансує under/over‑fitting. | Параметр C визначає компроміс між шириною margin та помилковими класифікаціями; параметри kernel додають складності. |
| **Kernels / Нелінійність** | Вбудована форма є **лінійною**; нелінійність додається за допомогою engineering ознак. | Вбудований **kernel trick** (RBF, poly тощо) дає змогу моделювати складні межі у просторах високої розмірності. |
| **Масштабованість** | Розв’язує опуклу оптимізацію за **O(nd)**; добре працює з дуже великими n. | Навчання може мати складність **O(n²–n³)** за пам’яттю/часом без спеціалізованих solver-ів; гірше підходить для величезних n. |
| **Інтерпретованість** | **Висока** — ваги показують вплив ознак; odds ratio легко інтерпретувати. | **Низька** для нелінійних kernel; support vectors є розрідженими, але їх нелегко пояснити. |
| **Чутливість до викидів** | Використовує плавний log‑loss → менш чутлива. | Hinge‑loss із жорстким margin може бути **чутливим**; soft‑margin (C) пом’якшує проблему. |
| **Типові випадки використання** | Credit scoring, медичний ризик, A/B testing — коли важливі **ймовірності та пояснюваність**. | Класифікація зображень/тексту, bio-informatics — коли важливі **складні межі** та **дані високої розмірності**. |

* **Якщо вам потрібні калібровані ймовірності, інтерпретованість або робота з величезними датасетами — обирайте логістичну регресію.**
* **Якщо вам потрібна гнучка модель, здатна捕лювати нелінійні залежності без ручного engineering ознак — обирайте SVM (із kernels).**
* Обидві моделі оптимізують опуклі цільові функції, тому **глобальні мінімуми гарантовані**, але kernels SVM додають hyper-parameters і обчислювальні витрати.

### <span class="translation-source-anchor" id="naive-bayes"></span>Наївний Байєс

Наївний Байєс — це сімейство **імовірнісних класифікаторів**, що ґрунтуються на застосуванні теореми Байєса із сильним припущенням незалежності між ознаками. Попри це «наївне» припущення, Наївний Байєс часто працює напрочуд добре для певних застосувань, особливо пов’язаних із текстовими або категоріальними даними, наприклад для виявлення спаму.<sup>[[9]](#references)</sup>


#### <span class="translation-source-anchor" id="bayes-theorem"></span>Теорема Байєса

Теорема Байєса є основою класифікаторів Наївного Байєса. Вона пов’язує умовні та маргінальні ймовірності випадкових подій. Формула має вигляд:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Де:
- `P(A|B)` — апостеріорна ймовірність класу `A` за наявності ознаки `B`.
- `P(B|A)` — правдоподібність ознаки `B` за умови належності до класу `A`.
- `P(A)` — апріорна ймовірність класу `A`.
- `P(B)` — апріорна ймовірність ознаки `B`.

Наприклад, якщо ми хочемо класифікувати, чи написаний текст дитиною або дорослим, ми можемо використовувати слова в тексті як ознаки. На основі початкових даних класифікатор Naive Bayes заздалегідь обчислить імовірності належності кожного слова до кожного потенційного класу (дитина або дорослий). Коли буде надано новий текст, він обчислить імовірність кожного потенційного класу з огляду на слова в тексті та вибере клас із найвищою імовірністю.

Як видно з цього прикладу, класифікатор Naive Bayes дуже простий і швидкий, але він припускає, що ознаки є незалежними, що не завжди відповідає дійсності в реальних даних.


#### <span class="translation-source-anchor" id="types-of-naive-bayes-classifiers"></span>Типи класифікаторів Naive Bayes

Існує кілька типів класифікаторів Naive Bayes залежно від типу даних і розподілу ознак:
- **Gaussian Naive Bayes**: припускає, що ознаки мають Gaussian (нормальний) розподіл. Підходить для неперервних даних.
- **Multinomial Naive Bayes**: припускає, що ознаки мають мультиноміальний розподіл. Підходить для дискретних даних, наприклад підрахунку слів у задачах класифікації тексту.
- **Bernoulli Naive Bayes**: припускає, що ознаки є бінарними (0 або 1). Підходить для бінарних даних, наприклад наявності або відсутності слів у задачах класифікації тексту.
- **Categorical Naive Bayes**: припускає, що ознаки є категоріальними змінними. Підходить для категоріальних даних, наприклад класифікації фруктів за їхнім кольором і формою.


<div><span class="translation-source-anchor" id="основні-характеристики-naive-bayes"></span></div>

#### <span class="translation-source-anchor" id="key-characteristics-of-naive-bayes"></span>**Ключові характеристики Naive Bayes:**

-   **Тип задачі:** класифікація (бінарна або багатокласова). Часто використовується для задач класифікації тексту в кібербезпеці (спам, phishing тощо).

-   **Інтерпретованість:** середня — модель не настільки безпосередньо інтерпретована, як decision tree, але можна перевірити вивчені ймовірності (наприклад, які слова найімовірніше трапляються у spam- і ham-листах). За потреби форму моделі (ймовірності кожної ознаки за умови належності до класу) можна зрозуміти.

-   **Переваги:** **дуже швидке** навчання та прогнозування навіть на великих наборах даних (лінійна залежність від кількості екземплярів * кількість ознак). Для надійного оцінювання ймовірностей потрібно відносно мало даних, особливо за правильного застосування згладжування. Часто цей алгоритм напрочуд точний як baseline, особливо коли ознаки незалежно надають докази на користь певного класу. Добре працює з високорозмірними даними (наприклад, тисячами ознак, отриманих із тексту). Не потребує складного налаштування, окрім встановлення параметра згладжування.

-   **Обмеження:** припущення про незалежність може обмежувати точність, якщо ознаки сильно корельовані. Наприклад, у мережевих даних такі ознаки, як `src_bytes` і `dst_bytes`, можуть бути корельованими; Naive Bayes не врахує цю взаємодію. Коли обсяг даних стає дуже великим, більш виразні моделі (наприклад, ансамблі або neural nets) можуть перевершити NB, навчаючись на залежностях між ознаками. Крім того, якщо для ідентифікації атаки потрібна певна комбінація ознак, а не просто окремі незалежні ознаки, NB матиме труднощі.

> [!TIP]
> *Використання в кібербезпеці:* класичний приклад — **виявлення спаму** — Naive Bayes був основою ранніх spam-фільтрів, які використовували частоту певних токенів (слів, фраз, IP-адрес) для обчислення ймовірності того, що email є спамом. Він також використовується для **виявлення phishing-листів** і **класифікації URL**, де наявність певних ключових слів або характеристик (наприклад, "login.php" в URL чи `@` у шляху URL) впливає на ймовірність phishing. У malware analysis можна уявити класифікатор Naive Bayes, який використовує наявність певних API-викликів або дозволів у software, щоб передбачити, чи є воно malware. Хоча більш просунуті алгоритми часто демонструють кращі результати, Naive Bayes залишається хорошим baseline завдяки швидкості та простоті.

<details>
<summary>Приклад – Виявлення фішингу наївним баєсівським класифікатором:</summary>
Щоб продемонструвати Naive Bayes, ми використаємо Gaussian Naive Bayes на наборі даних NSL-KDD для виявлення вторгнень (із бінарними мітками). Gaussian NB розглядатиме кожну ознаку як таку, що має нормальний розподіл для кожного класу. Це приблизний вибір, оскільки багато мережевих ознак є дискретними або мають сильно асиметричний розподіл, але він демонструє, як застосовувати NB до даних із неперервними ознаками. Ми також могли б обрати Bernoulli NB для набору даних із бінарними ознаками (наприклад, набору triggered alerts), але для послідовності тут використаємо NSL-KDD.

<div>
<span class="translation-source-anchor" id="1-load-nsl-kdd-data"></span>
<span class="translation-source-anchor" id="2-preprocess-encode-categorical-features-prepare-binary-labels"></span>
<span class="translation-source-anchor" id="3-train-gaussian-naive-bayes"></span>
<span class="translation-source-anchor" id="4-evaluate-on-test-set"></span>
<span class="translation-source-anchor" id="for-roc-auc-need-probability-of-class-1"></span>
</div>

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

Цей код навчає класифікатор Naive Bayes для виявлення атак. Naive Bayes обчислюватиме такі значення, як `P(service=http | Attack)` і `P(Service=http | Normal)`, на основі training data, припускаючи незалежність між ознаками. Потім він використовуватиме ці ймовірності для класифікації нових з'єднань як нормальних або атак, ґрунтуючись на спостережуваних ознаках. Продуктивність NB на NSL-KDD може бути не такою високою, як у більш advanced моделей (оскільки припущення про незалежність ознак порушується), але часто вона є цілком прийнятною та має перевагу у вигляді надзвичайно високої швидкості. У сценаріях на кшталт фільтрації email у реальному часі або початкового triage URL модель Naive Bayes може швидко виявляти очевидно шкідливі випадки з низьким використанням ресурсів.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors — один із найпростіших алгоритмів машинного навчання. Це **непараметричний, instance-based** метод, який робить прогнози на основі схожості з прикладами у training set. Ідея класифікації полягає в тому, щоб для класифікації нової точки даних знайти **k** найближчих точок у training data (її "найближчих сусідів") і призначити їй клас, який має більшість серед цих сусідів. "Близькість" визначається метрикою відстані, зазвичай евклідовою відстанню для числових даних (для різних типів ознак або задач можна використовувати інші відстані).<sup>[[10]](#references)</sup>

K-NN не потребує *явного навчання* -- фаза "навчання" полягає лише у зберіганні dataset. Уся робота відбувається під час query (prediction): алгоритм має обчислити відстані від точки запиту до всіх training points, щоб знайти найближчі з них. Через це час prediction є **лінійним щодо кількості training samples**, що може бути витратно для великих dataset. Тому k-NN найкраще підходить для менших dataset або сценаріїв, де заради простоти можна обміняти пам'ять і швидкість на простоту.

Попри простоту, k-NN може моделювати дуже складні decision boundaries (оскільки фактично decision boundary може мати будь-яку форму, визначену розподілом прикладів). Він добре працює, коли decision boundary є дуже нерегулярною і є багато даних -- фактично дозволяючи даним "говорити самим за себе". Однак у просторах високої розмірності метрики відстані можуть ставати менш змістовними (curse of dimensionality), і метод може працювати нестабільно, якщо немає дуже великої кількості samples.

*Use cases in cybersecurity:* k-NN застосовували для anomaly detection -- наприклад, intrusion detection system може позначити network event як шкідливу подію, якщо більшість його найближчих сусідів (попередніх подій) були шкідливими. Якщо normal traffic формує кластери, а атаки є outliers, підхід K-NN (з k=1 або малим k) фактично є **nearest-neighbor anomaly detection**. K-NN також використовували для класифікації malware families за допомогою binary feature vectors: новий файл може бути класифікований як представник певної malware family, якщо він дуже близький (у feature space) до відомих екземплярів цієї family. На практиці k-NN не такий поширений, як більш масштабовані algorithms, але він концептуально простий і іноді використовується як baseline або для задач невеликого масштабу.

#### <span class="translation-source-anchor" id="ключові-характеристики-k-nn"></span>**Key characteristics of k-NN:**

-   **Type of Problem:** Класифікація (також існують варіанти для regression). Це метод *lazy learning* -- явне підлаштування моделі не виконується.

-   **Interpretability:** Від низької до середньої -- немає глобальної моделі або стислого пояснення, але результати можна інтерпретувати, переглянувши найближчих сусідів, які вплинули на рішення (наприклад, "цей network flow було класифіковано як шкідливий, оскільки він схожий на ці 3 відомі шкідливі flows"). Отже, пояснення можуть ґрунтуватися на прикладах.

-   **Advantages:** Дуже простий у реалізації та розумінні. Не робить припущень щодо розподілу даних (непараметричний). Природно підтримує multi-class problems. Він є **адаптивним** у тому сенсі, що decision boundaries можуть бути дуже складними та формуватися розподілом даних.

-   **Limitations:** Prediction може бути повільним для великих dataset (потрібно обчислювати багато відстаней). Потребує багато пам'яті -- зберігає всі training data. Продуктивність погіршується у feature spaces високої розмірності, оскільки всі точки мають тенденцію ставати майже рівновіддаленими (через що поняття "найближчого" стає менш змістовним). Потрібно правильно вибрати *k* (кількість сусідів) -- надто мале k може створювати шум, а надто велике k може включати нерелевантні точки з інших класів. Крім того, features потрібно належним чином масштабувати, оскільки обчислення відстаней чутливі до масштабу.

<details>
<summary>Приклад – Виявлення фішингу за допомогою k-NN:</summary>

Ми знову використаємо NSL-KDD (binary classification). Оскільки k-NN потребує значних обчислювальних ресурсів, у цій демонстрації ми використаємо підмножину training data, щоб зберегти задачу прийнятною за складністю. Візьмемо, наприклад, 20 000 training samples із повних 125k і використаємо k=5 сусідів. Після навчання (фактично лише зберігання data) ми оцінимо модель на test set. Також масштабуємо features для обчислення відстаней, щоб жодна окрема feature не домінувала через свій масштаб.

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

Модель k-NN класифікуватиме з'єднання, аналізуючи 5 найближчих з'єднань у підмножині навчального набору. Наприклад, якщо 4 із цих сусідів є атаками (аномаліями), а 1 — нормальним, нове з'єднання буде класифіковано як атака. Продуктивність може бути прийнятною, хоча часто не такою високою, як у добре налаштованих Random Forest або SVM на тих самих даних. Однак k-NN іноді чудово працює, коли розподіли класів є дуже нерегулярними та складними, фактично використовуючи пошук на основі пам'яті. У кібербезпеці k-NN (з k=1 або малим k) можна використовувати для виявлення відомих шаблонів атак за прикладами або як компонент складніших систем (наприклад, для кластеризації з подальшою класифікацією на основі належності до кластера).
</details>

<div><span class="translation-source-anchor" id="градієнтний-бустинг-наприклад-xgboost"></span></div>

### <span class="translation-source-anchor" id="gradient-boosting-machines-eg-xgboost"></span>Gradient Boosting Machines (наприклад, XGBoost)

Gradient Boosting Machines належать до найпотужніших алгоритмів для структурованих даних. **Gradient boosting** — це техніка побудови ансамблю слабких моделей (часто дерев рішень) послідовним способом, коли кожна нова модель виправляє помилки попереднього ансамблю. На відміну від bagging (Random Forests), де дерева будуються паралельно та усереднюються, boosting будує дерева *одне за одним*, причому кожне зосереджується на екземплярах, які попередні дерева класифікували неправильно.<sup>[[11]](#references)</sup>

Найпопулярнішими реалізаціями останніх років є **XGBoost**, **LightGBM** і **CatBoost** — усі вони є бібліотеками gradient boosting decision tree (GBDT). Вони надзвичайно успішні в змаганнях із машинного навчання та практичних застосунках, часто **досягаючи найсучаснішої продуктивності на табличних наборах даних**. У кібербезпеці дослідники та практики використовують дерева з gradient boosting для таких завдань, як **виявлення malware** (із використанням ознак, отриманих із файлів або поведінки під час виконання) і **виявлення мережевих вторгнень**. Наприклад, модель gradient boosting може об'єднати багато слабких правил (дерев), таких як «якщо багато SYN-пакетів і незвичний порт -> ймовірно, сканування», у потужний комплексний детектор, який враховує багато тонких шаблонів.

Чому boosted trees настільки ефективні? Кожне дерево в послідовності навчається на *залишкових помилках* (градієнтах) поточних прогнозів ансамблю. Таким чином, модель поступово **«посилює»** ділянки, у яких вона слабка. Використання дерев рішень як базових моделей дає змогу фінальній моделі виявляти складні взаємодії та нелінійні залежності. Крім того, boosting має вбудовану форму регуляризації: додавання великої кількості малих дерев (і використання швидкості навчання для масштабування їхнього внеску) часто забезпечує хороше узагальнення без значного перенавчання за умови правильного вибору параметрів.

<div><span class="translation-source-anchor" id="ключові-характеристики-градієнтного-бустингу"></span></div>

#### <span class="translation-source-anchor" id="key-characteristics-of-gradient-boosting"></span>**Ключові характеристики Gradient Boosting:**

-   **Тип задачі:** Переважно класифікація та регресія. У сфері безпеки зазвичай використовується класифікація (наприклад, бінарна класифікація з'єднання або файлу). Підтримує бінарні, багатокласові задачі (з відповідною функцією втрат) і навіть задачі ранжування.

-   **Інтерпретованість:** Низька або середня. Хоча окреме boosted tree є невеликим, повна модель може містити сотні дерев, тому її загалом складно інтерпретувати людиною. Однак, як і Random Forest, вона може надавати оцінки важливості ознак, а такі інструменти, як SHAP (SHapley Additive exPlanations), дають змогу певною мірою інтерпретувати окремі прогнози.

-   **Переваги:** Часто є алгоритмом із **найкращою продуктивністю** для структурованих/табличних даних. Може виявляти складні шаблони та взаємодії. Має багато параметрів налаштування (кількість дерев, глибина дерев, швидкість навчання, параметри регуляризації) для адаптації складності моделі та запобігання перенавчанню. Сучасні реалізації оптимізовані для швидкості (наприклад, XGBoost використовує градієнтну інформацію другого порядку та ефективні структури даних). Зазвичай краще працює з незбалансованими даними в поєднанні з відповідними функціями втрат або налаштуванням ваг зразків.

-   **Обмеження:** Складніше налаштовувати, ніж простіші моделі; навчання може бути повільним, якщо дерева глибокі або їхня кількість велика (хоча зазвичай воно все одно швидше за навчання зіставної deep neural network на тих самих даних). Модель може перенавчитися, якщо її не налаштувати (наприклад, якщо використовується забагато глибоких дерев із недостатньою регуляризацією). Через велику кількість hyperparameters ефективне використання gradient boosting може вимагати більшої експертизи або експериментів. Крім того, як і tree-based methods, цей підхід не підтримує дуже розріджені багатовимірні дані так само ефективно, як лінійні моделі або Naive Bayes (хоча його можна застосовувати, наприклад, у класифікації тексту, але без feature engineering це може бути не першим вибором).

> [!TIP]
> *Випадки використання в кібербезпеці:* Майже всюди, де можна використати дерево рішень або random forest, модель gradient boosting може забезпечити вищу точність. Наприклад, у змаганнях із **виявлення malware від Microsoft** широко використовували XGBoost на engineered features із бінарних файлів. У дослідженнях **виявлення мережевих вторгнень** часто повідомляють про найкращі результати з GBDTs (наприклад, XGBoost на наборах даних CIC-IDS2017 або UNSW-NB15). Ці моделі можуть працювати з широким спектром ознак (типи протоколів, частота певних подій, статистичні ознаки трафіку тощо) та комбінувати їх для виявлення загроз. У виявленні phishing gradient boosting може поєднувати лексичні ознаки URL, ознаки репутації домену та ознаки вмісту сторінки, досягаючи дуже високої точності. Ансамблевий підхід допомагає охопити багато рідкісних випадків і нюансів у даних.

<details>
<summary>Приклад – Виявлення фішингу за допомогою XGBoost:</summary>
Ми використаємо класифікатор gradient boosting на наборі даних про phishing. Для простоти та самодостатності скористаємося `sklearn.ensemble.GradientBoostingClassifier` (повільнішою, але простою реалізацією). Зазвичай для кращої продуктивності та додаткових можливостей можна було б використати бібліотеки `xgboost` або `lightgbm`. Ми навчимо модель і оцінимо її аналогічно до попереднього прикладу.

<div>
<span class="translation-source-anchor" id="1-load-the-phishing-websites-data-directly-from-openml"></span>
<span class="translation-source-anchor" id="2-separate-featurestarget--make-sure-everything-is-numeric"></span>
<span class="translation-source-anchor" id="if-any-column-is-still-objecttyped-coerce-it-to-numeric"></span>
<span class="translation-source-anchor" id="3-traintest-split"></span>
<span class="translation-source-anchor" id="4-gradient-boosting-model"></span>
<span class="translation-source-anchor" id="5-evaluation"></span>
</div>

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

Модель gradient boosting, імовірно, досягне дуже високої accuracy та AUC на цьому phishing dataset (часто такі моделі можуть перевищувати 95% accuracy за належного налаштування на подібних даних, як показано в дослідженнях. Це демонструє, чому GBDT вважаються *"the state of the art model for tabular dataset"* -- вони часто перевершують простіші алгоритми, виявляючи складні закономірності.<sup>[[11]](#references)</sup> У контексті кібербезпеки це може означати виявлення більшої кількості phishing-сайтів або атак із меншою кількістю пропусків. Звісно, слід остерігатися overfitting -- зазвичай під час розробки такої моделі для deployment ми застосовуємо методи на кшталт cross-validation і відстежуємо performance на validation set.

</details>

### <span class="translation-source-anchor" id="обєднання-моделей-ансамблеве-навчання-та-stacking"></span>Combining Models: Ensemble Learning and Stacking

Ensemble learning -- це стратегія **об'єднання кількох моделей** для покращення загальної performance. Ми вже розглянули конкретні ensemble methods: Random Forest (ансамбль дерев за допомогою bagging) і Gradient Boosting (ансамбль дерев за допомогою послідовного boosting). Але ensembles можна створювати й іншими способами, наприклад за допомогою **voting ensembles** або **stacked generalization (stacking)**. Основна ідея полягає в тому, що різні моделі можуть виявляти різні закономірності або мати різні слабкі сторони; об'єднуючи їх, ми можемо **компенсувати помилки кожної моделі перевагами іншої**.<sup>[[12]](#references)</sup>

-   **Voting Ensemble:** У простому voting classifier ми навчаємо кілька різнопланових моделей (наприклад, logistic regression, decision tree і SVM), а потім просимо їх проголосувати за фінальне передбачення (більшість голосів для classification). Якщо ми зважуємо голоси (наприклад, надаємо більшу вагу точнішим моделям), це називається weighted voting scheme. Зазвичай це покращує performance, коли окремі моделі є достатньо якісними та незалежними -- ensemble зменшує ризик помилки окремої моделі, оскільки інші можуть її виправити. Це схоже на групу експертів замість однієї думки.

-   **Stacking (Stacked Ensemble):** Stacking іде ще далі. Замість простого голосування він навчає **meta-model**, щоб **навчитися найкраще поєднувати передбачення** базових моделей. Наприклад, ви навчаєте 3 різні classifiers (base learners), а потім передаєте їхні результати (або probabilities) як features до meta-classifier (часто це проста модель, наприклад logistic regression), яка навчається оптимально їх комбінувати. Meta-model навчається на validation set або за допомогою cross-validation, щоб уникнути overfitting. Stacking часто може перевершувати просте голосування, навчаючись *яким моделям більше довіряти за певних обставин*. У кібербезпеці одна модель може краще виявляти network scans, а інша -- malware beaconing; stacking model може навчитися належним чином покладатися на кожну з них.

Ensembles, незалежно від того, створені вони за допомогою voting чи stacking, зазвичай **підвищують accuracy** та robustness. Недоліком є вища складність і часом нижча interpretability (хоча деякі ensemble approaches, наприклад усереднення decision trees, усе ще можуть надавати певну інформацію, зокрема feature importance). На практиці, якщо operational constraints це дозволяють, використання ensemble може підвищити detection rates. Багато переможних рішень у cybersecurity challenges (і Kaggle competitions загалом) використовують ensemble techniques, щоб отримати останню частку performance.

<details>
<summary>Приклад – Виявлення фішингу голосуванням моделей:</summary>
Щоб продемонструвати model stacking, об'єднаємо кілька моделей, які ми розглядали на phishing dataset. Ми використаємо logistic regression, decision tree і k-NN як base learners, а Random Forest -- як meta-learner для агрегації їхніх передбачень. Meta-learner навчатиметься на результатах base learners (із використанням cross-validation на training set). Ми очікуємо, що stacked model працюватиме не гірше або дещо краще за окремі моделі.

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
Stacked ensemble використовує взаємодоповнювальні переваги базових моделей. Наприклад, logistic regression може опрацьовувати лінійні аспекти даних, decision tree — виявляти специфічні взаємодії, подібні до правил, а k-NN — ефективно працювати в локальних околицях простору ознак. Meta-model (у цьому випадку random forest) може навчитися визначати вагу цих вхідних даних. Отримані метрики часто демонструють покращення (навіть незначне) порівняно з метриками будь-якої окремої моделі. У нашому прикладі з phishing, якщо F1 для logistic regression окремо становив би, наприклад, 0.95, а для tree — 0.94, то stack міг би досягти 0.96, компенсуючи помилки кожної окремої моделі.

Методи ensemble, подібні до цього, демонструють принцип, що *"поєднання кількох моделей зазвичай забезпечує краще узагальнення"*.<sup>[[12]](#references)</sup> У cybersecurity це можна реалізувати за допомогою кількох detection engines (один може бути rule-based, інший — machine learning, ще один — anomaly-based), а потім додати рівень, який агрегує їхні alerts -- фактично формуючи ensemble -- щоб приймати остаточне рішення з вищою впевненістю. Під час розгортання таких систем необхідно враховувати додаткову складність і переконатися, що ensemble не стане надто складним для керування або пояснення. Однак з погляду точності ensembles і stacking є потужними інструментами для покращення продуктивності моделей.

</details>

Підходи на основі neural network, описані на [сторінці deep-learning](AI-Deep-Learning.md), можуть доповнювати ці класичні моделі для intrusion detection, якщо набір даних і обчислювальний бюджет виправдовують додаткову складність.<sup>[[13]](#references)</sup>

## <span class="translation-source-anchor" id="references"></span>Джерела

- [1] [AI та Machine Learning у cybersecurity - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [Linear Regression: пояснення - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Logistic Regression - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Класифікація Phishing Attacks і Websites за допомогою Machine Learning та кількох наборів даних (порівняльний аналіз)"](https://arxiv.org/pdf/2101.02552)
- [5] [Decision Tree - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Виявлення Denial of Services Attack за допомогою Random Forest Classifier з Information Gain"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Аналіз продуктивності моделей machine learning для intrusion detection system за допомогою методики відбору ознак Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Що таке Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Фільтрація spam за допомогою Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Що таке k-Nearest Neighbors (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT без таємниць: як працюють LightGBM, XGBoost і CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble Learning: підвищення продуктивності моделей шляхом поєднання переваг - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Як Deep Learning покращує Intrusion Detection Systems](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)

{{#include ../banners/hacktricks-training.md}}
