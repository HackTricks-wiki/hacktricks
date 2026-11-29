# Algoritmi di apprendimento supervisionato

{{#include ../banners/hacktricks-training.md}}

## Informazioni di base

L’apprendimento supervisionato utilizza dati etichettati per addestrare modelli in grado di fare previsioni su nuovi input mai visti. In ambito cybersecurity, il machine learning supervisionato è ampiamente utilizzato per attività come il rilevamento delle intrusioni (classificazione del traffico di rete come *normale* o *attacco*), il rilevamento di malware (distinzione tra software dannoso e benigno), il rilevamento del phishing (identificazione di siti web o email fraudolenti) e il filtraggio dello spam, tra le altre.<sup>[[1]](#references)</sup> Ogni algoritmo ha i propri punti di forza ed è adatto a diversi tipi di problemi (classificazione o regressione). Di seguito esaminiamo i principali algoritmi di apprendimento supervisionato, spieghiamo come funzionano e ne mostriamo l’uso con dataset reali di cybersecurity. Discutiamo anche di come la combinazione di modelli (apprendimento ensemble) possa spesso migliorare le prestazioni predittive.

## Algoritmi

-   **Regressione lineare:** un algoritmo di regressione fondamentale per prevedere risultati numerici adattando ai dati un’equazione lineare.

-   **Regressione logistica:** un algoritmo di classificazione (nonostante il nome) che utilizza una funzione logistica per modellare la probabilità di un risultato binario.

-   **Alberi decisionali:** modelli strutturati ad albero che suddividono i dati in base alle feature per fare previsioni; spesso utilizzati per la loro interpretabilità.

-   **Random Forest:** un ensemble di alberi decisionali (tramite bagging) che migliora la precisione e riduce l’overfitting.

-   **Support Vector Machine (SVM):** classificatori a margine massimo che individuano l’iperpiano di separazione ottimale; possono usare kernel per dati non lineari.

-   **Naive Bayes:** classificatore probabilistico basato sul teorema di Bayes, che assume l’indipendenza delle feature; è noto per l’uso nel filtraggio dello spam.

-   **k-Nearest Neighbors (k-NN):** un semplice classificatore «basato sulle istanze» che assegna un’etichetta a un campione in base alla classe maggioritaria dei suoi vicini più prossimi.

-   **Gradient Boosting Machines:** modelli ensemble (ad es. XGBoost, LightGBM) che costruiscono un predittore efficace aggiungendo in sequenza learner più deboli (in genere alberi decisionali).

Ogni sezione seguente descrive l’algoritmo in modo più approfondito e include un **esempio di codice Python** che utilizza librerie come `pandas` e `scikit-learn` (e `PyTorch` per l’esempio di rete neurale). Gli esempi utilizzano dataset di cybersecurity disponibili pubblicamente (come NSL-KDD per il rilevamento delle intrusioni e un dataset di siti web di phishing) e seguono una struttura coerente:

1.  **Caricare il dataset** (scaricarlo tramite URL, se disponibile).

2.  **Preelaborare i dati** (ad es. codificare le feature categoriche, scalare i valori, suddividere i dati in set di training e test).

3.  **Addestrare il modello** sui dati di training.

4.  **Valutarlo** su un set di test utilizzando le metriche: accuracy, precision, recall, F1-score e ROC AUC per la classificazione (e l’errore quadratico medio per la regressione).

Esaminiamo ora ogni algoritmo:

### Regressione lineare

La regressione lineare è un algoritmo di **regressione** utilizzato per prevedere valori numerici continui. Presuppone una relazione lineare tra le feature di input (variabili indipendenti) e l’output (variabile dipendente). Il modello cerca di adattare una retta (o un iperpiano, in dimensioni superiori) che descriva al meglio la relazione tra le feature e il target. In genere, lo fa minimizzando la somma degli errori quadratici tra i valori previsti e quelli effettivi (metodo dei minimi quadrati ordinari).<sup>[[2]](#references)</sup>

Il modo più semplice per rappresentare la regressione lineare è con una retta:

```plaintext
y = mx + b
```

Dove:

- `y` è il valore previsto (output)
- `m` è la pendenza della retta (coefficiente)
- `x` è la feature di input
- `b` è l’intercetta sull’asse y

L’obiettivo della regressione lineare è trovare la retta che meglio si adatta ai dati e che minimizza la differenza tra i valori previsti e quelli effettivi nel dataset. Naturalmente, questo è molto semplice: sarebbe una retta che separa 2 categorie, ma se si aggiungono altre dimensioni, la retta diventa più complessa:

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Casi d'uso nella cybersecurity:* La regressione lineare è meno comune per le attività di sicurezza fondamentali (che spesso riguardano la classificazione), ma può essere applicata per prevedere risultati numerici. Ad esempio, si potrebbe usare la regressione lineare per **prevedere il volume del traffico di rete** o **stimare il numero di attacchi in un determinato periodo** sulla base di dati storici. Potrebbe anche prevedere un punteggio di rischio o il tempo previsto prima del rilevamento di un attacco, a partire da determinate metriche di sistema. Nella pratica, gli algoritmi di classificazione (come la regressione logistica o gli alberi) sono usati più spesso per rilevare intrusioni o malware, ma la regressione lineare costituisce una base ed è utile per le analisi orientate alla regressione.

#### **Caratteristiche principali della regressione lineare:**

-   **Tipo di problema:** Regressione (previsione di valori continui). Non è adatta alla classificazione diretta, a meno che non venga applicata una soglia all'output.

-   **Interpretabilità:** Elevata -- i coefficienti sono facili da interpretare e mostrano l'effetto lineare di ciascuna feature.

-   **Vantaggi:** Semplice e veloce; un buon riferimento di base per le attività di regressione; funziona bene quando la relazione effettiva è approssimativamente lineare.

-   **Limitazioni:** Non riesce a cogliere relazioni complesse o non lineari (senza un'ingegnerizzazione manuale delle feature); tende a essere soggetta a underfitting se le relazioni sono non lineari; è sensibile agli outlier, che possono distorcere i risultati.

-   **Individuare la migliore approssimazione:** Per trovare la retta che meglio separa le possibili categorie, usiamo un metodo chiamato **Ordinary Least Squares (OLS)**. Questo metodo minimizza la somma delle differenze al quadrato tra i valori osservati e quelli previsti dal modello lineare.

<details>
<summary>Esempio -- Previsione della durata della connessione (regressione) in un dataset di intrusioni
</summary>
Di seguito mostriamo la regressione lineare usando il dataset di cybersecurity NSL-KDD. Lo tratteremo come un problema di regressione, prevedendo `duration` delle connessioni di rete sulla base di altre feature. (In realtà, `duration` è una delle feature di NSL-KDD; qui la usiamo solo per illustrare la regressione.) Carichiamo il dataset, lo pre-elaboriamo (codificando le feature categoriche), addestriamo un modello di regressione lineare e valutiamo il Mean Squared Error (MSE) e il punteggio R² su un set di test.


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

In questo esempio, il modello di regressione lineare cerca di prevedere la `duration` della connessione a partire da altre caratteristiche della rete. Misuriamo le prestazioni con l'errore quadratico medio (MSE) e R². Un valore di R² vicino a 1.0 indicherebbe che il modello spiega la maggior parte della varianza di `duration`, mentre un valore di R² basso o negativo indica un adattamento scarso. (Non sorprenderti se qui il valore di R² è basso: prevedere `duration` potrebbe essere difficile con le caratteristiche fornite e la regressione lineare potrebbe non riuscire a cogliere gli schemi se sono complessi.)
</details>

### Regressione logistica

La regressione logistica è un algoritmo di **classificazione** che modella la probabilità che un'istanza appartenga a una determinata classe (in genere la classe "positiva"). Nonostante il nome, la regressione *logistica* viene usata per esiti discreti (a differenza della regressione lineare, che si usa per esiti continui). Viene usata soprattutto per la **classificazione binaria** (due classi, ad esempio, dannoso e benigno), ma può essere estesa a problemi multiclasse (usando softmax o approcci one-vs-rest).<sup>[[3]](#references)</sup>

La regressione logistica usa la funzione logistica (nota anche come funzione sigmoide) per mappare i valori previsti in probabilità. La funzione sigmoide ha valori compresi tra 0 e 1 e cresce seguendo una curva a S in base alle esigenze della classificazione, il che la rende utile per le attività di classificazione binaria. Pertanto, ogni caratteristica di ciascun input viene moltiplicata per il peso assegnato e il risultato viene passato alla funzione sigmoide per ottenere una probabilità:

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Dove:

- `p(y=1|x)` è la probabilità che l'output `y` sia 1 dato l'input `x`
- `e` è la base del logaritmo naturale
- `z` è una combinazione lineare delle feature di input, tipicamente rappresentata come `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Nota che, anche nella sua forma più semplice, è una retta, ma nei casi più complessi diventa un iperpiano con più dimensioni (una per feature).

> [!TIP]
> *Casi d'uso nella cybersecurity:* Poiché molti problemi di sicurezza consistono essenzialmente in decisioni sì/no, la regressione logistica è ampiamente utilizzata. Per esempio, un sistema di rilevamento delle intrusioni potrebbe usare la regressione logistica per decidere se una connessione di rete è un attacco, in base alle caratteristiche di quella connessione. Nel rilevamento del phishing, la regressione logistica può combinare le caratteristiche di un sito web (lunghezza dell'URL, presenza del simbolo "@", ecc.) per calcolare la probabilità che si tratti di phishing. È stata usata nei filtri antispam di prima generazione e rimane un solido modello di riferimento per molte attività di classificazione.

#### Regressione logistica per la classificazione non binaria

La regressione logistica è progettata per la classificazione binaria, ma può essere estesa per gestire problemi multiclasse usando tecniche come **one-vs-rest** (OvR) o **softmax regression**. In OvR, viene addestrato un modello di regressione logistica separato per ogni classe, trattandola come classe positiva rispetto a tutte le altre. La classe con la probabilità prevista più alta viene scelta come previsione finale. La softmax regression generalizza la regressione logistica a più classi applicando la funzione softmax al layer di output e producendo una distribuzione di probabilità su tutte le classi.

#### **Caratteristiche principali della regressione logistica:**

-   **Tipo di problema:** Classificazione (di solito binaria). Prevede la probabilità della classe positiva.

-   **Interpretabilità:** Elevata -- come nella regressione lineare, i coefficienti delle feature possono indicare come ciascuna feature influisce sui log-odds del risultato. Questa trasparenza è spesso apprezzata in ambito security per capire quali fattori contribuiscono a un alert.

-   **Vantaggi:** Semplice e veloce da addestrare; funziona bene quando la relazione tra le feature e i log-odds del risultato è lineare. Restituisce probabilità, consentendo di valutare il rischio. Con una regolarizzazione adeguata, generalizza bene e gestisce la multicollinearità meglio della regressione lineare semplice.

-   **Limiti:** Presuppone un confine decisionale lineare nello spazio delle feature (non funziona se il vero confine è complesso/non lineare). Può avere prestazioni inferiori nei problemi in cui le interazioni o gli effetti non lineari sono cruciali, a meno di aggiungere manualmente feature polinomiali o di interazione. Inoltre, la regressione logistica è meno efficace se le classi non sono facilmente separabili da una combinazione lineare delle feature.

<details>
<summary>Esempio -- Rilevamento di siti web di phishing con la regressione logistica:</summary>

Useremo un **Phishing Websites Dataset** (dal repository UCI), che contiene feature estratte dai siti web (come la presenza di un indirizzo IP nell'URL, l'età del dominio, la presenza di elementi sospetti nell'HTML, ecc.) e un'etichetta che indica se il sito è di phishing o legittimo.<sup>[[4]](#references)</sup> Addestriamo un modello di regressione logistica per classificare i siti web e poi ne valutiamo accuracy, precision, recall, F1-score e ROC AUC su una partizione di test.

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

In questo esempio di rilevamento del phishing, la regressione logistica produce una probabilità che indica se ogni sito web è di phishing. Valutando accuratezza, precisione, richiamo e F1, possiamo farci un’idea delle prestazioni del modello. Per esempio, un richiamo elevato significa che rileva la maggior parte dei siti di phishing (un aspetto importante per la sicurezza, per ridurre al minimo gli attacchi non rilevati), mentre un’elevata precisione significa che genera pochi falsi allarmi (un aspetto importante per evitare l’affaticamento degli analisti). L’ROC AUC (Area Under the ROC Curve) fornisce una misura delle prestazioni indipendente dalla soglia (1.0 è il valore ideale, 0.5 non è meglio del caso). La regressione logistica spesso offre buone prestazioni in attività di questo tipo, ma se il confine decisionale tra i siti di phishing e quelli legittimi è complesso, potrebbero essere necessari modelli non lineari più potenti.

</details>

### Alberi decisionali

Un albero decisionale è un **algoritmo di apprendimento supervisionato** versatile, utilizzabile sia per attività di classificazione sia di regressione. Apprende un modello gerarchico, simile a un albero, basato sulle caratteristiche dei dati. Ogni nodo interno dell’albero rappresenta un test su una determinata caratteristica, ogni ramo rappresenta un esito di quel test e ogni nodo foglia rappresenta una classe prevista (per la classificazione) o un valore (per la regressione).<sup>[[5]](#references)</sup>

Per costruire un albero, algoritmi come CART (Classification and Regression Tree) utilizzano misure come l’**impurità di Gini** o il **guadagno informativo (entropia)** per scegliere la caratteristica e la soglia migliori con cui suddividere i dati a ogni passaggio. A ogni suddivisione, l’obiettivo è partizionare i dati in modo da aumentare l’omogeneità della variabile obiettivo nei sottoinsiemi risultanti (nella classificazione, ogni nodo mira a essere il più puro possibile, contenendo prevalentemente una singola classe).

Gli alberi decisionali sono **altamente interpretabili**: è possibile seguire il percorso dalla radice alla foglia per comprendere la logica alla base di una previsione (ad esempio, *"IF `service = telnet` AND `src_bytes > 1000` AND `failed_logins > 3` THEN classify as attack"*). Questa caratteristica è utile nella cybersecurity per spiegare perché è stato generato un determinato alert. Gli alberi possono gestire naturalmente sia dati numerici sia categorici e richiedono poche attività di preprocessing (ad esempio, non è necessario scalare le caratteristiche).

Tuttavia, un singolo albero decisionale può facilmente adattarsi troppo ai dati di training, soprattutto se è molto profondo (con molte suddivisioni). Per prevenire l’overfitting si usano spesso tecniche come la potatura (limitare la profondità dell’albero o richiedere un numero minimo di campioni per foglia).

Un albero decisionale ha 3 componenti principali:
- **Nodo radice**: il nodo superiore dell’albero, che rappresenta l’intero dataset.
- **Nodi interni**: nodi che rappresentano caratteristiche e decisioni basate su di esse.
- **Nodi foglia**: nodi che rappresentano l’esito finale o la previsione.

Un albero potrebbe avere un aspetto simile a questo:

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Casi d’uso nella cybersecurity:* Gli alberi decisionali sono stati usati nei sistemi di rilevamento delle intrusioni per ricavare **regole** utili a identificare gli attacchi. Per esempio, i primi IDS basati su ID3/C4.5 generavano regole leggibili dall’uomo per distinguere il traffico normale da quello malevolo. Sono usati anche nell’analisi dei malware per decidere se un file è malevolo in base ai suoi attributi (dimensione del file, entropia delle sezioni, chiamate API, ecc.). La chiarezza degli alberi decisionali li rende utili quando è necessaria trasparenza: un analista può esaminare l’albero per convalidare la logica di rilevamento.

#### **Caratteristiche principali degli alberi decisionali:**

-   **Tipo di problema:** Sia classificazione che regressione. Sono usati comunemente per classificare gli attacchi rispetto al traffico normale, ecc.

-   **Interpretabilità:** Molto elevata: le decisioni del modello possono essere visualizzate e comprese come un insieme di regole if-then. Questo è un vantaggio importante nella sicurezza, perché consente di fidarsi del comportamento del modello e di verificarlo.

-   **Vantaggi:** Possono acquisire relazioni non lineari e interazioni tra le feature (ogni split può essere visto come un’interazione). Non è necessario scalare le feature né codificare le variabili categoriche con one-hot encoding: gli alberi le gestiscono in modo nativo. Inferenza rapida (la predizione consiste semplicemente nel seguire un percorso nell’albero).

-   **Limiti:** Tendono all’overfitting se non vengono controllati (un albero profondo può memorizzare il set di addestramento). Possono essere instabili: piccole modifiche ai dati potrebbero portare a una struttura dell’albero diversa. Come modelli singoli, la loro accuratezza potrebbe non essere pari a quella di metodi più avanzati (gli ensemble come le Random Forest in genere ottengono risultati migliori riducendo la varianza).

-   **Individuazione dello split migliore:**
  - **Impurità di Gini**: misura l’impurità di un nodo. Un’impurità di Gini più bassa indica uno split migliore. La formula è:
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Dove `p_i` è la proporzione di istanze nella classe `i`.
  
  - **Entropy**: misura l’incertezza nel dataset. Un’entropia più bassa indica uno split migliore. La formula è:

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Dove `p_i` è la proporzione di istanze nella classe `i`.
  
  - **Guadagno informativo**: la riduzione dell'entropia o dell'impurità di Gini dopo una suddivisione. Maggiore è il guadagno informativo, migliore è la suddivisione. Si calcola come:

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

Inoltre, un albero termina quando:
- Tutte le istanze di un nodo appartengono alla stessa classe. Questo può causare overfitting.
- Viene raggiunta la profondità massima (hardcoded) dell’albero. Questo è un modo per prevenire l’overfitting.
- Il numero di istanze in un nodo è inferiore a una determinata soglia. Anche questo è un modo per prevenire l’overfitting.
- Il guadagno informativo ottenuto con ulteriori suddivisioni è inferiore a una determinata soglia. Anche questo è un modo per prevenire l’overfitting.

<details>
<summary>Esempio -- Albero decisionale per il rilevamento delle intrusioni:</summary>
Addestreremo un albero decisionale sul dataset NSL-KDD per classificare le connessioni di rete come *normali* o *attacchi*. NSL-KDD è una versione migliorata del classico dataset KDD Cup 1999, con caratteristiche come il tipo di protocollo, il servizio, la durata, il numero di accessi non riusciti e così via, e un’etichetta che indica il tipo di attacco o "normale". Mapperemo tutti i tipi di attacco alla classe "anomalia" (classificazione binaria: normale o anomalia). Dopo l’addestramento, valuteremo le prestazioni dell’albero sul set di test.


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

In questo esempio di decision tree abbiamo limitato la profondità dell'albero a 10 per evitare un overfitting estremo (il parametro `max_depth=10`). Le metriche mostrano quanto bene l'albero distingue il traffico normale da quello d'attacco. Un recall elevato significherebbe che rileva la maggior parte degli attacchi (un aspetto importante per un IDS), mentre una precision elevata indica pochi falsi allarmi. I decision tree spesso raggiungono una buona accuracy sui dati strutturati, ma un singolo albero potrebbe non ottenere le migliori prestazioni possibili. Tuttavia, l'*interpretabilità* del modello è un grande vantaggio: potremmo esaminare gli split dell'albero per vedere, ad esempio, quali feature (come `service`, `src_bytes` e così via) sono più influenti nel segnalare una connessione come malevola.

</details>

### Random Forests

Random Forest è un metodo di **ensemble learning** che si basa sui decision tree per migliorare le prestazioni. Una random forest addestra più decision tree (da qui il termine "forest") e combina i loro output per formulare una previsione finale (per la classificazione, in genere tramite voto di maggioranza). Le due idee principali alla base di una random forest sono **bagging** (bootstrap aggregating) e **casualità delle feature**:

-   **Bagging:** Ogni albero viene addestrato su un campione bootstrap casuale dei dati di training (estratto con reinserimento). Questo introduce diversità tra gli alberi.

-   **Casualità delle feature:** A ogni split dell'albero, viene considerato un sottoinsieme casuale di feature per lo split (anziché tutte le feature). Questo riduce ulteriormente la correlazione tra gli alberi.

Calcolando la media dei risultati di molti alberi, la random forest riduce la varianza che potrebbe caratterizzare un singolo decision tree. In parole semplici, i singoli alberi potrebbero andare in overfitting o produrre risultati rumorosi, ma il voto congiunto di molti alberi diversi attenua questi errori. Il risultato è spesso un modello con **accuracy più elevata** e una migliore capacità di generalizzazione rispetto a un singolo decision tree. Inoltre, le random forest possono fornire una stima dell'importanza delle feature (osservando quanto ogni split basato su una feature riduce in media l'impurità).

Le random forest sono diventate uno **strumento fondamentale nella cybersecurity** per attività come il rilevamento delle intrusioni, la classificazione dei malware e il rilevamento dello spam. Spesso offrono buone prestazioni senza modifiche, con una taratura minima, e possono gestire insiemi di feature molto ampi. Per esempio, nel rilevamento delle intrusioni, una random forest può superare un singolo decision tree individuando pattern d'attacco più sottili con meno falsi positivi. La ricerca ha dimostrato che le random forest ottengono risultati favorevoli rispetto ad altri algoritmi nella classificazione degli attacchi su dataset come NSL-KDD e UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Caratteristiche principali delle Random Forests:**

-   **Tipo di problema:** Principalmente classificazione (utilizzate anche per la regressione). Sono particolarmente adatte ai dati strutturati ad alta dimensionalità, comuni nei log di sicurezza.

-   **Interpretabilità:** Inferiore rispetto a un singolo decision tree: non è facile visualizzare o spiegare centinaia di alberi contemporaneamente. Tuttavia, i punteggi di importanza delle feature forniscono indicazioni su quali attributi siano più influenti.

-   **Vantaggi:** In genere offrono un'accuracy maggiore rispetto ai modelli basati su un singolo albero, grazie all'effetto ensemble. Sono robuste all'overfitting: anche se i singoli alberi vanno in overfitting, l'ensemble generalizza meglio. Gestiscono feature numeriche e categoriche e, in una certa misura, anche i dati mancanti. Sono inoltre relativamente robuste agli outlier.

-   **Limiti:** Il modello può essere di grandi dimensioni (molti alberi, ciascuno potenzialmente profondo). Le previsioni sono più lente rispetto a quelle di un singolo albero (perché è necessario aggregare i risultati di molti alberi). Sono meno interpretabili: sebbene si conoscano le feature importanti, la logica esatta non è facilmente riconducibile a una semplice regola. Se il dataset è estremamente sparso e ad alta dimensionalità, addestrare una foresta molto grande può richiedere notevoli risorse computazionali.

-   **Processo di training:**
  1. **Campionamento bootstrap**: Si estraggono casualmente, con reinserimento, più sottoinsiemi dai dati di training.
  2. **Costruzione degli alberi**: Per ogni campione bootstrap, si costruisce un decision tree utilizzando un sottoinsieme casuale di feature a ogni split. Questo introduce diversità tra gli alberi.
  3. **Aggregazione**: Per le attività di classificazione, la previsione finale si ottiene con il voto di maggioranza tra le previsioni di tutti gli alberi. Per le attività di regressione, la previsione finale è la media delle previsioni di tutti gli alberi.

<details>
<summary>Esempio -- Random Forest per il rilevamento delle intrusioni (NSL-KDD):</summary>
Useremo lo stesso dataset NSL-KDD (con etichette binarie: normale o anomalo) e addestreremo un classificatore Random Forest. Ci aspettiamo che la random forest ottenga prestazioni pari o superiori a quelle del singolo decision tree, grazie alla riduzione della varianza ottenuta con la media dei risultati dell'ensemble. La valuteremo con le stesse metriche.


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

Il random forest in genere ottiene buoni risultati in questo task di intrusion detection. Potremmo osservare un miglioramento di metriche come F1 o AUC rispetto al singolo decision tree, soprattutto nel recall o nella precision, a seconda dei dati. Ciò è in linea con l'idea che *"Random Forest (RF) is an ensemble classifier and performs well compared to other traditional classifiers for effective classification of attacks."*.<sup>[[6]](#references)</sup> In un contesto di security operations, un modello random forest potrebbe segnalare gli attacchi con maggiore affidabilità riducendo i falsi allarmi, grazie alla media di numerose regole decisionali. La feature importance della foresta potrebbe indicarci quali feature di rete sono più indicative di attacchi (ad esempio, determinati servizi di rete o conteggi insoliti di pacchetti).

</details>

### Support Vector Machines (SVM)

Le Support Vector Machines sono potenti modelli di supervised learning usati principalmente per la classificazione (e anche per la regressione, come SVR). Una SVM cerca di trovare l'**iperpiano di separazione ottimale** che massimizza il margine tra due classi. Solo un sottoinsieme dei punti di training (i "support vector" più vicini al confine) determina la posizione di questo iperpiano. Massimizzando il margine (la distanza tra i support vector e l'iperpiano), le SVM tendono a ottenere una buona generalizzazione.<sup>[[8]](#references)</sup>

La potenza delle SVM si basa soprattutto sulla capacità di usare **funzioni kernel** per gestire relazioni non lineari. I dati possono essere trasformati implicitamente in uno spazio delle feature di dimensioni superiori, nel quale potrebbe esistere un separatore lineare. Tra i kernel più comuni ci sono quello polinomiale, la funzione a base radiale (RBF) e quello sigmoide. Ad esempio, se le classi del traffico di rete non sono linearmente separabili nello spazio delle feature originale, un kernel RBF può mapparle in uno spazio di dimensioni superiori, dove la SVM trova una separazione lineare (che corrisponde a un confine non lineare nello spazio originale). La possibilità di scegliere diversi kernel consente alle SVM di affrontare una varietà di problemi.

Le SVM sono note per offrire buone prestazioni in situazioni con spazi delle feature ad alta dimensionalità (come i dati testuali o le sequenze di opcode del malware) e nei casi in cui il numero di feature è elevato rispetto al numero di campioni. Sono state popolari in molte delle prime applicazioni di cybersecurity, come la classificazione del malware e l'intrusion detection basata sulle anomalie, negli anni 2000, spesso mostrando un'elevata accuratezza.

Tuttavia, le SVM non si adattano facilmente a dataset molto grandi (la complessità del training cresce più che linearmente con il numero di campioni e l'uso di memoria può essere elevato, poiché potrebbe essere necessario memorizzare molti support vector). In pratica, per task come l'intrusion detection di rete con milioni di record, una SVM potrebbe essere troppo lenta senza un sottocampionamento accurato o l'uso di metodi approssimati.

#### **Caratteristiche principali delle SVM:**

-   **Tipo di problema:** classificazione (binaria o multiclasse tramite one-vs-one/one-vs-rest) e varianti per la regressione. Spesso usate per la classificazione binaria con una chiara separazione dei margini.

-   **Interpretabilità:** media -- le SVM non sono interpretabili quanto i decision tree o la regressione logistica. Sebbene sia possibile identificare i punti dati che sono support vector e farsi un'idea di quali feature possano essere influenti (tramite i pesi nel caso del kernel lineare), nella pratica le SVM (soprattutto con kernel non lineari) vengono trattate come classificatori black-box.

-   **Vantaggi:** efficaci negli spazi ad alta dimensionalità; possono modellare confini decisionali complessi con il kernel trick; sono robuste all'overfitting se il margine viene massimizzato (soprattutto con un parametro di regolarizzazione C adeguato); funzionano bene anche quando le classi non sono separate da una grande distanza (trovano il miglior compromesso per il confine).

-   **Limitazioni:** **computazionalmente intensive** per dataset di grandi dimensioni (sia il training sia la predizione scalano male all'aumentare dei dati). Richiedono un'attenta ottimizzazione dei parametri del kernel e di regolarizzazione (C, tipo di kernel, gamma per RBF, ecc.). Non forniscono direttamente output probabilistici (anche se è possibile usare Platt scaling per ottenere probabilità). Inoltre, le SVM possono essere sensibili alla scelta dei parametri del kernel --- una scelta inadeguata può causare underfitting o overfitting.

*Casi d'uso nella cybersecurity:* le SVM sono state usate per il **rilevamento del malware** (ad esempio, classificando i file sulla base delle feature estratte o delle sequenze di opcode), il **rilevamento di anomalie di rete** (classificando il traffico come normale o malevolo) e il **rilevamento del phishing** (usando le feature degli URL). Per esempio, una SVM potrebbe acquisire le feature di un'email (conteggi di determinate parole chiave, punteggi di reputazione del mittente, ecc.) e classificarla come phishing o legittima. Sono state applicate anche all'**intrusion detection** su set di feature come KDD, spesso ottenendo un'elevata accuratezza a costo di maggiori risorse di calcolo.

<details>
<summary>Esempio -- SVM per la classificazione del malware:</summary>
Useremo di nuovo il dataset di siti web di phishing, questa volta con una SVM. Poiché le SVM possono essere lente, se necessario useremo un sottoinsieme dei dati per il training (il dataset conta circa 11k istanze, un numero che una SVM può gestire senza particolari problemi). Useremo un kernel RBF, una scelta comune per i dati non lineari, e abiliteremo le stime di probabilità per calcolare la ROC AUC.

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

Il modello SVM produrrà metriche che possiamo confrontare con quelle della regressione logistica sullo stesso compito. Potremmo scoprire che SVM raggiunge un'elevata accuratezza e un AUC elevato se le feature separano bene i dati. Al contrario, se il dataset contenesse molto rumore o classi sovrapposte, SVM potrebbe non superare significativamente la regressione logistica. In pratica, SVM può offrire un vantaggio quando esistono relazioni complesse e non lineari tra le feature e la classe: il kernel RBF può catturare confini decisionali curvi che la regressione logistica non riuscirebbe a rilevare. Come per tutti i modelli, è necessario regolare attentamente `C` (regolarizzazione) e i parametri del kernel (come `gamma` per RBF) per bilanciare bias e varianza.

</details>

#### Differenze tra regressione logistica e SVM

| Aspetto | **Regressione logistica** | **Support Vector Machines** |
|---|---|---|
| **Funzione obiettivo** | Minimizza la **log‑loss** (entropia incrociata). | Massimizza il **margine** minimizzando al contempo la **hinge‑loss**. |
| **Confine decisionale** | Trova l'**iperpiano più adatto** che modella _P(y\|x)_. | Trova l'**iperpiano con margine massimo** (la maggiore distanza dai punti più vicini). |
| **Output** | **Probabilistico** – fornisce probabilità di classe calibrate tramite σ(w·x + b). | **Deterministico** – restituisce etichette di classe; per ottenere le probabilità serve un passaggio aggiuntivo (ad es. Platt scaling). |
| **Regolarizzazione** | L2 (predefinita) o L1, bilancia direttamente underfitting e overfitting. | Il parametro C bilancia l'ampiezza del margine e le classificazioni errate; i parametri del kernel aggiungono complessità. |
| **Kernel / non linearità** | La forma nativa è **lineare**; la non linearità si aggiunge tramite feature engineering. | Il **kernel trick** integrato (RBF, poly, ecc.) consente di modellare confini complessi in spazi ad alta dimensionalità. |
| **Scalabilità** | Risolve un problema di ottimizzazione convessa in **O(nd)**; gestisce bene valori di n molto elevati. | L'addestramento può richiedere **O(n²–n³)** in termini di memoria/tempo senza solver specializzati; è meno adatto a valori di n enormi. |
| **Interpretabilità** | **Elevata** – i pesi mostrano l'influenza delle feature; l'odds ratio è intuitivo. | **Bassa** per i kernel non lineari; i support vector sono sparsi, ma non è facile spiegarli. |
| **Sensibilità agli outlier** | Usa una log‑loss continua → è meno sensibile. | La hinge‑loss con hard margin può essere **sensibile**; il soft margin (C) attenua il problema. |
| **Casi d'uso tipici** | Credit scoring, rischio medico, A/B testing – contesti in cui sono importanti **probabilità e spiegabilità**. | Classificazione di immagini/testi, bioinformatica – contesti in cui sono importanti **confini complessi** e **dati ad alta dimensionalità**. |

* **Se servono probabilità calibrate, interpretabilità o lavorare con dataset enormi, scegli la regressione logistica.**
* **Se serve un modello flessibile in grado di catturare relazioni non lineari senza feature engineering manuale, scegli SVM (con kernel).**
* Entrambi ottimizzano obiettivi convessi, quindi sono garantiti **minimi globali**, ma i kernel di SVM aggiungono iperparametri e costi computazionali.

### Naive Bayes

Naive Bayes è una famiglia di **classificatori probabilistici** basati sull'applicazione del teorema di Bayes con una forte ipotesi di indipendenza tra le feature. Nonostante questa ipotesi «ingenua», Naive Bayes spesso funziona sorprendentemente bene in alcune applicazioni, soprattutto quelle che riguardano testo o dati categorici, come il rilevamento dello spam.<sup>[[9]](#references)</sup>


#### Teorema di Bayes

Il teorema di Bayes è alla base dei classificatori Naive Bayes. Mette in relazione le probabilità condizionate e marginali di eventi casuali. La formula è:

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Dove:
- `P(A|B)` è la probabilità a posteriori della classe `A` data la feature `B`.
- `P(B|A)` è la verosimiglianza della feature `B` data la classe `A`.
- `P(A)` è la probabilità a priori della classe `A`.
- `P(B)` è la probabilità a priori della feature `B`.

Ad esempio, se vogliamo classificare se un testo è stato scritto da un bambino o da un adulto, possiamo usare le parole del testo come feature. Sulla base di alcuni dati iniziali, il classificatore Naive Bayes calcolerà in anticipo le probabilità che ciascuna parola appartenga a ciascuna delle classi potenziali (bambino o adulto). Quando viene fornito un nuovo testo, calcolerà la probabilità di ciascuna classe potenziale date le parole presenti nel testo e sceglierà la classe con la probabilità più alta.

Come si può vedere in questo esempio, il classificatore Naive Bayes è molto semplice e veloce, ma presuppone che le feature siano indipendenti, cosa che non sempre si verifica nei dati del mondo reale.


#### Tipi di classificatori Naive Bayes

Esistono diversi tipi di classificatori Naive Bayes, a seconda del tipo di dati e della distribuzione delle feature:
- **Gaussian Naive Bayes**: presuppone che le feature seguano una distribuzione gaussiana (normale). È adatto ai dati continui.
- **Multinomial Naive Bayes**: presuppone che le feature seguano una distribuzione multinomiale. È adatto ai dati discreti, come il conteggio delle parole nella classificazione del testo.
- **Bernoulli Naive Bayes**: presuppone che le feature siano binarie (0 o 1). È adatto ai dati binari, come la presenza o l'assenza di parole nella classificazione del testo.
- **Categorical Naive Bayes**: presuppone che le feature siano variabili categoriche. È adatto ai dati categorici, come la classificazione della frutta in base al colore e alla forma.


#### **Caratteristiche principali di Naive Bayes:**

-   **Tipo di problema:** classificazione (binaria o multiclasse). Comunemente utilizzato per attività di classificazione del testo in cybersecurity (spam, phishing, ecc.).

-   **Interpretabilità:** media -- non è interpretabile in modo altrettanto diretto quanto un albero decisionale, ma è possibile esaminare le probabilità apprese (ad esempio, quali parole hanno più probabilità di comparire nelle email spam rispetto a quelle legittime). Se necessario, è possibile comprendere la struttura del modello (le probabilità di ciascuna feature data la classe).

-   **Vantaggi:** addestramento e previsione **molto rapidi**, anche su dataset di grandi dimensioni (lineari rispetto al numero di istanze * numero di feature). Richiede una quantità di dati relativamente ridotta per stimare le probabilità in modo affidabile, soprattutto con un adeguato smoothing. Spesso è sorprendentemente accurato come modello di riferimento, specialmente quando le feature forniscono prove indipendenti a favore della classe. Funziona bene con dati ad alta dimensionalità (ad esempio, migliaia di feature ricavate dal testo). Non richiede regolazioni complesse oltre all'impostazione di un parametro di smoothing.

-   **Limitazioni:** l'ipotesi di indipendenza può limitare la precisione se le feature sono altamente correlate. Ad esempio, nei dati di rete, feature come `src_bytes` e `dst_bytes` potrebbero essere correlate; Naive Bayes non rileverà questa interazione. Quando la quantità di dati diventa molto grande, modelli più espressivi (come gli ensemble o le reti neurali) possono superare NB imparando le dipendenze tra le feature. Inoltre, se per identificare un attacco è necessaria una specifica combinazione di feature (e non le singole feature in modo indipendente), NB avrà difficoltà.

> [!TIP]
> *Casi d'uso in cybersecurity:* l'uso classico è il **rilevamento dello spam** -- Naive Bayes era alla base dei primi filtri antispam, che usavano la frequenza di determinati token (parole, frasi, indirizzi IP) per calcolare la probabilità che un'email fosse spam. Viene usato anche nel **rilevamento delle email di phishing** e nella **classificazione degli URL**, dove la presenza di determinate parole chiave o caratteristiche (come "login.php" in un URL, oppure `@` nel percorso di un URL) contribuisce alla probabilità di phishing. Nell'analisi del malware, si potrebbe immaginare un classificatore Naive Bayes che usa la presenza di determinate chiamate API o autorizzazioni nel software per prevedere se si tratta di malware. Anche se gli algoritmi più avanzati spesso offrono prestazioni migliori, Naive Bayes rimane un buon modello di riferimento grazie alla sua velocità e semplicità.

<details>
<summary>Esempio -- Naive Bayes per il rilevamento del phishing:</summary>
Per mostrare Naive Bayes, useremo Gaussian Naive Bayes sul dataset di intrusioni NSL-KDD (con etichette binarie). Gaussian NB tratterà ogni feature come se seguisse una distribuzione normale per ciascuna classe. È una scelta approssimativa, poiché molte feature di rete sono discrete o fortemente asimmetriche, ma mostra come si potrebbe applicare NB a dati con feature continue. Potremmo anche scegliere Bernoulli NB su un dataset di feature binarie (come un insieme di avvisi attivati), ma per coerenza useremo NSL-KDD.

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

Questo codice addestra un classificatore Naive Bayes per rilevare gli attacchi. Naive Bayes calcola valori come `P(service=http | Attack)` e `P(Service=http | Normal)` in base ai dati di addestramento, assumendo che le feature siano indipendenti. Userà quindi queste probabilità per classificare le nuove connessioni come normali o come attacchi, in base alle feature osservate. Le prestazioni di NB su NSL-KDD potrebbero non essere elevate quanto quelle dei modelli più avanzati (poiché l'indipendenza tra le feature non è rispettata), ma sono spesso discrete e offrono il vantaggio di una velocità estremamente elevata. In scenari come il filtraggio delle email in tempo reale o il triage iniziale degli URL, un modello Naive Bayes può segnalare rapidamente i casi palesemente dannosi con un consumo ridotto di risorse.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors è uno degli algoritmi di machine learning più semplici. È un metodo **non parametrico e basato su istanze** che fa previsioni in base alla somiglianza con gli esempi presenti nel set di addestramento. L'idea alla base della classificazione è la seguente: per classificare un nuovo punto dati, si trovano i **k** punti più vicini nei dati di addestramento (i suoi "vicini più prossimi") e gli si assegna la classe maggioritaria tra quei vicini. La "vicinanza" è definita da una metrica di distanza, in genere la distanza euclidea per i dati numerici (per diversi tipi di feature o problemi si possono usare altre distanze).<sup>[[10]](#references)</sup>

K-NN non richiede *un addestramento esplicito*: la fase di "addestramento" consiste semplicemente nel memorizzare il dataset. Tutto il lavoro avviene durante la query (previsione): l'algoritmo deve calcolare le distanze tra il punto interrogato e tutti i punti di addestramento per trovare quelli più vicini. Questo rende il tempo di previsione **lineare rispetto al numero di campioni di addestramento**, il che può essere costoso per i dataset di grandi dimensioni. Per questo motivo, k-NN è più adatto a dataset di dimensioni ridotte o a scenari in cui si può scambiare memoria e velocità con la semplicità.

Nonostante la sua semplicità, k-NN può modellare confini decisionali molto complessi (poiché, di fatto, il confine decisionale può assumere qualsiasi forma determinata dalla distribuzione degli esempi). Tende a funzionare bene quando il confine decisionale è molto irregolare e si dispone di molti dati: in sostanza, lascia che siano i dati a "parlare". Tuttavia, in spazi ad alta dimensionalità, le metriche di distanza possono perdere significato (la maledizione della dimensionalità) e il metodo può avere difficoltà, a meno che non si disponga di un numero enorme di campioni.

*Applicazioni nella cybersecurity:* k-NN è stato applicato al rilevamento delle anomalie: per esempio, un sistema di rilevamento delle intrusioni potrebbe etichettare un evento di rete come dannoso se la maggior parte dei suoi vicini più prossimi (eventi precedenti) era dannosa. Se il traffico normale forma cluster e gli attacchi sono valori anomali, un approccio K-NN (con k=1 o un valore piccolo di k) equivale essenzialmente a un **rilevamento delle anomalie basato sui vicini più prossimi**. K-NN è stato usato anche per classificare le famiglie di malware mediante vettori di feature binarie: un nuovo file potrebbe essere classificato come appartenente a una certa famiglia di malware se è molto simile (nello spazio delle feature) alle istanze note di quella famiglia. In pratica, k-NN è meno comune degli algoritmi più scalabili, ma è concettualmente semplice e talvolta viene usato come baseline o per problemi su piccola scala.

#### **Caratteristiche principali di k-NN:**

-   **Tipo di problema:** classificazione (esistono anche varianti per la regressione). È un metodo di *apprendimento lazy*: non prevede l'adattamento esplicito di un modello.

-   **Interpretabilità:** da bassa a media: non esiste un modello globale né una spiegazione concisa, ma si possono interpretare i risultati esaminando i vicini più prossimi che hanno influenzato una decisione (per esempio, "questo flusso di rete è stato classificato come dannoso perché è simile a questi 3 flussi dannosi noti"). Le spiegazioni possono quindi basarsi sugli esempi.

-   **Vantaggi:** molto semplice da implementare e comprendere. Non fa ipotesi sulla distribuzione dei dati (non parametrico). Può gestire naturalmente problemi multiclasse. È **adattivo**, nel senso che i confini decisionali possono essere molto complessi e modellati sulla distribuzione dei dati.

-   **Limiti:** le previsioni possono essere lente per i dataset di grandi dimensioni (è necessario calcolare molte distanze). Richiede molta memoria, perché memorizza tutti i dati di addestramento. Le prestazioni peggiorano negli spazi delle feature ad alta dimensionalità, poiché tutti i punti tendono a diventare quasi equidistanti (e il concetto di "più vicino" perde significato). È necessario scegliere *k* (il numero di vicini) in modo appropriato: un valore di k troppo piccolo può essere influenzato dal rumore, mentre uno troppo grande può includere punti irrilevanti di altre classi. Inoltre, le feature devono essere scalate in modo appropriato, perché i calcoli delle distanze sono sensibili alla scala.

<details>
<summary>Esempio -- k-NN per il rilevamento del phishing:</summary>

Useremo ancora NSL-KDD (classificazione binaria). Poiché k-NN richiede molte risorse computazionali, in questa dimostrazione useremo un sottoinsieme dei dati di addestramento per mantenerne gestibile l'elaborazione. Sceglieremo, per esempio, 20.000 campioni di addestramento sui 125.000 disponibili e useremo k=5 vicini. Dopo l'addestramento (che in realtà consiste solo nel memorizzare i dati), valuteremo il modello sul set di test. Inoltre, scaleremo le feature per il calcolo delle distanze, così da evitare che una singola feature prevalga a causa della sua scala.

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

Il modello k-NN classificherà una connessione osservando le 5 connessioni più vicine nel sottoinsieme del training set. Se, ad esempio, 4 di questi vicini sono attacchi (anomalie) e 1 è normale, la nuova connessione verrà classificata come attacco. Le prestazioni potrebbero essere ragionevoli, anche se spesso non saranno elevate quanto quelle di un Random Forest o di un SVM ben ottimizzati sugli stessi dati. Tuttavia, k-NN può talvolta eccellere quando le distribuzioni delle classi sono molto irregolari e complesse, sfruttando di fatto una ricerca basata sulla memoria. In cybersecurity, k-NN (con k=1 o un valore piccolo di k) potrebbe essere usato per rilevare pattern di attacco noti tramite esempi, oppure come componente di sistemi più complessi (ad es., per il clustering e poi la classificazione in base all'appartenenza ai cluster).
</details>

### Gradient Boosting Machines (ad es., XGBoost)

Le Gradient Boosting Machines sono tra gli algoritmi più potenti per i dati strutturati. **Gradient boosting** si riferisce alla tecnica di costruire un ensemble di weak learner (spesso alberi decisionali) in modo sequenziale, in cui ogni nuovo modello corregge gli errori dell'ensemble precedente. A differenza del bagging (Random Forest), che costruisce gli alberi in parallelo e ne calcola la media, il boosting costruisce gli alberi *uno alla volta*, concentrandosi ciascuno maggiormente sulle istanze classificate erroneamente dagli alberi precedenti.<sup>[[11]](#references)</sup>

Le implementazioni più diffuse negli ultimi anni sono **XGBoost**, **LightGBM** e **CatBoost**, tutte librerie di gradient boosting decision tree (GBDT). Hanno avuto un enorme successo nelle competizioni e nelle applicazioni di machine learning, **raggiungendo spesso prestazioni allo stato dell'arte sui dataset tabulari**. In cybersecurity, ricercatori e professionisti hanno usato gli alberi con gradient boosting per attività come il **rilevamento di malware** (usando feature estratte dai file o dal comportamento in fase di esecuzione) e il **rilevamento delle intrusioni di rete**. Ad esempio, un modello di gradient boosting può combinare molte regole semplici (alberi), come "se ci sono molti pacchetti SYN e una porta insolita -> probabile scansione", in un rilevatore composito efficace che tiene conto di numerosi pattern sottili.

Perché gli alberi con boosting sono così efficaci? Ogni albero della sequenza viene addestrato sugli *errori residui* (gradienti) delle predizioni dell'ensemble corrente. In questo modo, il modello **"potenzia"** gradualmente le aree in cui è debole. L'uso degli alberi decisionali come learner di base permette al modello finale di cogliere interazioni complesse e relazioni non lineari. Inoltre, il boosting include intrinsecamente una forma di regolarizzazione: aggiungendo molti alberi piccoli (e usando un learning rate per scalare i loro contributi), spesso generalizza bene senza un overfitting eccessivo, a condizione che vengano scelti parametri adeguati.

#### **Caratteristiche principali del Gradient Boosting:**

-   **Tipo di problema:** principalmente classificazione e regressione. In ambito security, di solito classificazione (ad es., classificare in modo binario una connessione o un file). Gestisce problemi binari, multi-classe (con una loss appropriata) e anche di ranking.

-   **Interpretabilità:** da bassa a media. Sebbene un singolo albero con boosting sia piccolo, un modello completo potrebbe contenere centinaia di alberi e, nel suo insieme, non essere interpretabile da un essere umano. Tuttavia, come Random Forest, può fornire punteggi di importanza delle feature e strumenti come SHAP (SHapley Additive exPlanations) possono essere usati per interpretare in una certa misura le singole predizioni.

-   **Vantaggi:** spesso è l'algoritmo **con le prestazioni migliori** per i dati strutturati/tabulari. Può rilevare pattern e interazioni complesse. Offre molti parametri da ottimizzare (numero di alberi, profondità degli alberi, learning rate, termini di regolarizzazione) per adattare la complessità del modello e prevenire l'overfitting. Le implementazioni moderne sono ottimizzate per la velocità (ad es., XGBoost usa informazioni sui gradienti del secondo ordine e strutture dati efficienti). Tende a gestire meglio i dati sbilanciati se combinato con funzioni di loss appropriate o modificando i pesi dei campioni.

-   **Limitazioni:** è più complesso da ottimizzare rispetto ai modelli più semplici; l'addestramento può essere lento se gli alberi sono profondi o il loro numero è elevato (anche se di solito è comunque più rapido dell'addestramento di una rete neurale profonda comparabile sugli stessi dati). Il modello può andare in overfitting se non viene ottimizzato (ad es., troppi alberi profondi con regolarizzazione insufficiente). A causa dei numerosi iperparametri, usare il gradient boosting in modo efficace può richiedere maggiore esperienza o sperimentazione. Inoltre, come i metodi basati su alberi, non gestisce intrinsecamente i dati molto sparsi e ad alta dimensionalità con la stessa efficienza dei modelli lineari o di Naive Bayes (anche se può comunque essere applicato, ad es., nella classificazione del testo, ma potrebbe non essere la prima scelta senza feature engineering).

> [!TIP]
> *Casi d'uso in cybersecurity:* quasi ovunque si potrebbe usare un albero decisionale o un random forest, un modello di gradient boosting potrebbe raggiungere una precisione maggiore. Ad esempio, nelle competizioni di **rilevamento di malware di Microsoft** si è fatto largo uso di XGBoost su feature ingegnerizzate estratte da file binari. La ricerca sul **rilevamento delle intrusioni di rete** spesso riporta risultati eccellenti con i GBDT (ad es., XGBoost sui dataset CIC-IDS2017 o UNSW-NB15). Questi modelli possono usare un'ampia gamma di feature (tipi di protocollo, frequenza di determinati eventi, feature statistiche del traffico, ecc.) e combinarle per rilevare le minacce. Nel rilevamento del phishing, il gradient boosting può combinare feature lessicali degli URL, feature relative alla reputazione del dominio e feature del contenuto delle pagine, ottenendo una precisione molto elevata. L'approccio ensemble aiuta a coprire molti casi limite e le sfumature dei dati.

<details>
<summary>Esempio -- XGBoost per il rilevamento del phishing:</summary>
Useremo un classificatore gradient boosting sul dataset di phishing. Per mantenere le cose semplici e autonome, useremo `sklearn.ensemble.GradientBoostingClassifier` (un'implementazione più lenta ma semplice). Normalmente, si potrebbero usare le librerie `xgboost` o `lightgbm` per ottenere prestazioni migliori e funzionalità aggiuntive. Addestreremo il modello e lo valuteremo in modo simile a prima.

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

Il modello Gradient Boosting raggiungerà probabilmente un'accuratezza e un'AUC molto elevate su questo dataset di phishing (con un tuning adeguato, questi modelli possono spesso superare il 95% di accuratezza su dati di questo tipo, come emerge dalla letteratura. Questo dimostra perché i GBDT sono considerati *"il modello all'avanguardia per i dataset tabulari"* -- spesso superano gli algoritmi più semplici grazie alla capacità di cogliere pattern complessi.<sup>[[11]](#references)</sup> In un contesto di cybersecurity, questo potrebbe significare rilevare più siti di phishing o attacchi e commettere meno errori. Naturalmente, è necessario prestare attenzione all'overfitting -- in genere, nello sviluppo di un modello di questo tipo per il deployment, useremmo tecniche come la cross-validation e monitoreremmo le prestazioni su un validation set.

</details>

### Combinare i modelli: Ensemble Learning e Stacking

L'ensemble learning è una strategia che **combina più modelli** per migliorare le prestazioni complessive. Abbiamo già visto metodi specifici di ensemble: Random Forest (un ensemble di alberi tramite bagging) e Gradient Boosting (un ensemble di alberi tramite boosting sequenziale). Ma gli ensemble possono essere creati anche in altri modi, ad esempio con **ensemble basati sul voto** o con la **generalizzazione stacked (stacking)**. L'idea principale è che modelli diversi possano cogliere pattern diversi o avere punti deboli differenti; combinandoli, possiamo **compensare gli errori di ciascun modello con i punti di forza degli altri**.<sup>[[12]](#references)</sup>

-   **Ensemble basato sul voto:** In un classificatore a votazione semplice, addestriamo diversi modelli eterogenei (ad esempio, una regressione logistica, un albero decisionale e un SVM) e li facciamo votare per la predizione finale (voto di maggioranza per la classificazione). Se assegniamo pesi ai voti (ad esempio, un peso maggiore ai modelli più accurati), otteniamo uno schema di votazione pesata. Questo in genere migliora le prestazioni quando i singoli modelli sono ragionevolmente efficaci e indipendenti: l'ensemble riduce il rischio di errore di un singolo modello, poiché gli altri possono correggerlo. È come affidarsi a un gruppo di esperti anziché a una singola opinione.

-   **Stacking (ensemble stacked):** Lo stacking fa un passo in più. Invece di una semplice votazione, addestra un **meta-modello** per **imparare a combinare nel modo migliore le predizioni** dei modelli di base. Ad esempio, si addestrano 3 classificatori diversi (modelli base), quindi si forniscono i loro output (o le probabilità) come feature a un meta-classificatore (spesso un modello semplice come la regressione logistica), che impara il modo ottimale di combinarli. Il meta-modello viene addestrato su un validation set o tramite cross-validation per evitare l'overfitting. Lo stacking può spesso superare la votazione semplice, imparando *a quali modelli affidarsi e in quali circostanze*. In cybersecurity, un modello potrebbe essere più efficace nel rilevare le scansioni di rete, mentre un altro potrebbe rilevare meglio il beaconing del malware; un modello di stacking potrebbe imparare a fare affidamento su ciascuno nel modo appropriato.

Gli ensemble, sia basati sul voto sia sullo stacking, tendono a **migliorare l'accuratezza** e la robustezza. Lo svantaggio è una maggiore complessità e, talvolta, una minore interpretabilità (anche se alcuni approcci di ensemble, come la media degli alberi decisionali, possono comunque fornire indicazioni utili, ad esempio sull'importanza delle feature). In pratica, se i vincoli operativi lo consentono, usare un ensemble può portare a tassi di rilevamento più elevati. Molte soluzioni vincitrici nelle challenge di cybersecurity (e nelle competizioni Kaggle in generale) utilizzano tecniche di ensemble per ottenere quel poco di prestazioni in più.

<details>
<summary>Esempio -- Ensemble basato sul voto per il rilevamento del phishing:</summary>
Per illustrare lo stacking dei modelli, combiniamo alcuni dei modelli discussi sul dataset di phishing. Useremo una regressione logistica, un albero decisionale e un k-NN come modelli base, e una Random Forest come meta-modello per aggregare le loro predizioni. Il meta-modello verrà addestrato sugli output dei modelli base (usando la cross-validation sul training set). Ci aspettiamo che il modello stacked abbia prestazioni pari o leggermente superiori a quelle dei singoli modelli.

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
L'ensemble stacked sfrutta i punti di forza complementari dei modelli di base. Per esempio, la regressione logistica potrebbe gestire gli aspetti lineari dei dati, l'albero decisionale potrebbe individuare specifiche interazioni simili a regole e k-NN potrebbe eccellere nei vicinati locali dello spazio delle feature. Il meta-modello (in questo caso una random forest) può imparare come ponderare questi input. Le metriche risultanti spesso mostrano un miglioramento (anche se lieve) rispetto a quelle di qualsiasi singolo modello. Nel nostro esempio di phishing, se la regressione logistica da sola avesse un F1 pari, per esempio, a 0.95 e l'albero a 0.94, lo stack potrebbe raggiungere 0.96, compensando gli errori di ciascun modello.

I metodi ensemble come questo dimostrano il principio secondo cui *"combinare più modelli porta generalmente a una migliore capacità di generalizzazione"*.<sup>[[12]](#references)</sup> In cybersecurity, questo può essere realizzato usando più motori di rilevamento (uno potrebbe essere basato su regole, uno sul machine learning e uno sul rilevamento delle anomalie) e un livello che aggrega i relativi alert -- in pratica una forma di ensemble -- per prendere una decisione finale con maggiore affidabilità. Quando si implementano sistemi di questo tipo, occorre considerare la maggiore complessità e assicurarsi che l'ensemble non diventi troppo difficile da gestire o spiegare. Dal punto di vista dell'accuratezza, però, gli ensemble e lo stacking sono strumenti potenti per migliorare le prestazioni dei modelli.

</details>

Gli approcci basati sulle reti neurali descritti nella [pagina sul deep learning](AI-Deep-Learning.md) possono affiancare questi modelli classici per il rilevamento delle intrusioni, quando il dataset e il budget di calcolo giustificano la maggiore complessità.<sup>[[13]](#references)</sup>

## References

- [1] [AI e machine learning nella cybersecurity - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [La regressione lineare spiegata - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [Regressione logistica - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - "Classificazione degli attacchi di phishing e dei siti web usando il machine learning e più dataset (un'analisi comparativa)"](https://arxiv.org/pdf/2101.02552)
- [5] [Albero decisionale - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - "Rilevamento degli attacchi Denial of Services usando un classificatore Random Forest con Information Gain"](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - "Analisi delle prestazioni dei modelli di machine learning per i sistemi di rilevamento delle intrusioni usando la tecnica di selezione delle feature Gini Impurity-based Weighted Random Forest (GIWRF)"](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Che cos'è una Support Vector Machine? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Filtraggio dello spam con Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Che cos'è k-Nearest Neighbors (KNN)? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT spiegato: come funzionano LightGBM, XGBoost e CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Ensemble learning: migliorare le prestazioni dei modelli combinandone i punti di forza - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Come il deep learning migliora i sistemi di rilevamento delle intrusioni](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
