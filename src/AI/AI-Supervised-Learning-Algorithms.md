# Algorithmes d’apprentissage supervisé

{{#include ../banners/hacktricks-training.md}}

## Informations de base

L’apprentissage supervisé utilise des données étiquetées pour entraîner des modèles capables de faire des prédictions sur de nouvelles entrées encore jamais vues. En cybersécurité, le machine learning supervisé est largement utilisé pour des tâches telles que la détection d’intrusions (classification du trafic réseau comme *normal* ou *attaque*), la détection de malware (distinction entre logiciels malveillants et légitimes), la détection de phishing (identification de sites web ou d’e-mails frauduleux) et le filtrage du spam, entre autres.<sup>[[1]](#references)</sup> Chaque algorithme a ses points forts et convient à différents types de problèmes (classification ou régression). Nous passons ci-dessous en revue les principaux algorithmes d’apprentissage supervisé, expliquons leur fonctionnement et montrons comment les utiliser sur des jeux de données réels en cybersécurité. Nous abordons également la manière dont la combinaison de modèles (apprentissage en ensemble) peut souvent améliorer les performances prédictives.

## Algorithmes

-   **Régression linéaire :** Un algorithme de régression fondamental qui prédit des résultats numériques en ajustant une équation linéaire aux données.

-   **Régression logistique :** Un algorithme de classification (malgré son nom) qui utilise une fonction logistique pour modéliser la probabilité d’un résultat binaire.

-   **Arbres de décision :** Des modèles en forme d’arbre qui répartissent les données selon leurs caractéristiques pour effectuer des prédictions ; ils sont souvent utilisés pour leur interprétabilité.

-   **Forêts aléatoires :** Un ensemble d’arbres de décision (par bagging) qui améliore la précision et réduit le surapprentissage.

-   **Machines à vecteurs de support (SVM) :** Des classificateurs à marge maximale qui recherchent l’hyperplan de séparation optimal ; ils peuvent utiliser des noyaux pour traiter des données non linéaires.

-   **Naive Bayes :** Un classificateur probabiliste basé sur le théorème de Bayes, qui suppose l’indépendance des caractéristiques et qui est notamment utilisé pour le filtrage du spam.

-   **k plus proches voisins (k-NN) :** Un classificateur simple « basé sur les instances » qui attribue une classe à un échantillon selon la classe majoritaire de ses voisins les plus proches.

-   **Machines de gradient boosting :** Des modèles en ensemble (p. ex. XGBoost, LightGBM) qui construisent un prédicteur puissant en ajoutant successivement des apprenants plus faibles (généralement des arbres de décision).

Chaque section ci-dessous propose une description améliorée de l’algorithme et un **exemple de code Python** utilisant des bibliothèques comme `pandas` et `scikit-learn` (et `PyTorch` pour l’exemple de réseau neuronal). Les exemples utilisent des jeux de données de cybersécurité accessibles au public (tels que NSL-KDD pour la détection d’intrusions et un jeu de données sur les sites web de phishing) et suivent une structure cohérente :

1.  **Charger le jeu de données** (téléchargement via URL si disponible).

2.  **Prétraiter les données** (p. ex. encoder les caractéristiques catégorielles, mettre les valeurs à l’échelle et séparer les ensembles d’entraînement et de test).

3.  **Entraîner le modèle** sur les données d’entraînement.

4.  **Évaluer** le modèle sur un ensemble de test à l’aide des métriques suivantes : précision, précision positive, rappel, score F1 et AUC ROC pour la classification (et erreur quadratique moyenne pour la régression).

Examinons chaque algorithme :

### Régression linéaire

La régression linéaire est un algorithme de **régression** utilisé pour prédire des valeurs numériques continues. Il suppose une relation linéaire entre les caractéristiques d’entrée (variables indépendantes) et la sortie (variable dépendante). Le modèle tente d’ajuster une droite (ou un hyperplan dans les dimensions supérieures) qui décrit au mieux la relation entre les caractéristiques et la cible. Cela se fait généralement en minimisant la somme des erreurs quadratiques entre les valeurs prédites et réelles (méthode des moindres carrés ordinaires).<sup>[[2]](#references)</sup>

La façon la plus simple de représenter la régression linéaire est avec une droite :

```plaintext
y = mx + b
```

Où :

- `y` est la valeur prédite (sortie)
- `m` est la pente de la droite (coefficient)
- `x` est la caractéristique d’entrée
- `b` est l’ordonnée à l’origine

L’objectif de la régression linéaire est de trouver la droite qui s’ajuste le mieux et qui minimise l’écart entre les valeurs prédites et les valeurs réelles du jeu de données. Bien sûr, c’est très simple : il s’agirait d’une droite séparant 2 catégories, mais si l’on ajoute davantage de dimensions, la droite devient plus complexe :

```plaintext
y = w1*x1 + w2*x2 + ... + wn*xn + b
```

> [!TIP]
> *Cas d'utilisation en cybersécurité :* La régression linéaire elle-même est moins courante pour les tâches de sécurité essentielles (qui relèvent souvent de la classification), mais elle peut servir à prédire des résultats numériques. Par exemple, on pourrait utiliser la régression linéaire pour **prédire le volume du trafic réseau** ou **estimer le nombre d'attaques sur une période donnée** à partir de données historiques. Elle pourrait également prédire un score de risque ou le délai prévu avant la détection d'une attaque, à partir de certaines métriques système. En pratique, les algorithmes de classification (comme la régression logistique ou les arbres) sont plus souvent utilisés pour détecter les intrusions ou les malwares, mais la régression linéaire constitue une base et s'avère utile pour les analyses axées sur la régression.

#### **Caractéristiques principales de la régression linéaire :**

-   **Type de problème :** Régression (prédiction de valeurs continues). Ne convient pas directement à la classification, sauf si un seuil est appliqué au résultat.

-   **Interprétabilité :** Élevée -- les coefficients sont faciles à interpréter et montrent l'effet linéaire de chaque caractéristique.

-   **Avantages :** Simple et rapide ; constitue une bonne base pour les tâches de régression ; fonctionne bien lorsque la relation réelle est approximativement linéaire.

-   **Limites :** Ne peut pas modéliser des relations complexes ou non linéaires (sans création manuelle de caractéristiques) ; risque de sous-apprentissage lorsque les relations sont non linéaires ; sensible aux valeurs aberrantes, qui peuvent fausser les résultats.

-   **Recherche de la meilleure droite d'ajustement :** Pour trouver la droite qui sépare au mieux les catégories possibles, nous utilisons une méthode appelée **moindres carrés ordinaires (OLS)**. Cette méthode minimise la somme des carrés des différences entre les valeurs observées et celles prédites par le modèle linéaire.

<details>
<summary>Exemple -- Prédire la durée des connexions (régression) dans un jeu de données sur les intrusions
</summary>
Ci-dessous, nous illustrons la régression linéaire à l'aide du jeu de données de cybersécurité NSL-KDD. Nous le traitons comme un problème de régression en prédisant la `duration` des connexions réseau à partir d'autres caractéristiques. (En réalité, `duration` est l'une des caractéristiques de NSL-KDD ; nous l'utilisons ici uniquement pour illustrer la régression.) Nous chargeons le jeu de données, le prétraitons (encodage des caractéristiques catégorielles), entraînons un modèle de régression linéaire et évaluons l'erreur quadratique moyenne (MSE) et le score R² sur un ensemble de test.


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

Dans cet exemple, le modèle de régression linéaire tente de prédire la `duration` de la connexion à partir d’autres caractéristiques réseau. Nous mesurons les performances avec l’erreur quadratique moyenne (MSE) et le R². Un R² proche de 1,0 indiquerait que le modèle explique la majeure partie de la variance de la `duration`, tandis qu’un R² faible ou négatif indiquerait un mauvais ajustement. (Ne soyez pas surpris si le R² est faible ici : il peut être difficile de prédire la `duration` à partir des caractéristiques fournies, et la régression linéaire peut ne pas saisir les motifs s’ils sont complexes.)
</details>

### Régression logistique

La régression logistique est un algorithme de **classification** qui modélise la probabilité qu’une instance appartienne à une classe particulière (généralement la classe « positive »). Malgré son nom, la régression *logistique* sert à prédire des résultats discrets (contrairement à la régression linéaire, qui sert à prédire des résultats continus). Elle est principalement utilisée pour la **classification binaire** (deux classes, par exemple malveillant ou bénin), mais peut être étendue aux problèmes multiclasse (avec les approches softmax ou un contre tous).<sup>[[3]](#references)</sup>

La régression logistique utilise la fonction logistique (également appelée fonction sigmoïde) pour convertir les valeurs prédites en probabilités. Notez que la fonction sigmoïde produit des valeurs comprises entre 0 et 1, suivant une courbe en S adaptée aux besoins de la classification, ce qui est utile pour les tâches de classification binaire. Ainsi, chaque caractéristique de chaque entrée est multipliée par le poids qui lui est attribué, puis le résultat est passé dans la fonction sigmoïde pour produire une probabilité :

```plaintext
p(y=1|x) = 1 / (1 + e^(-z))
```

Où :

- `p(y=1|x)` est la probabilité que la sortie `y` soit égale à 1 étant donné l’entrée `x`
- `e` est la base du logarithme naturel
- `z` est une combinaison linéaire des caractéristiques d’entrée, généralement représentée par `z = w1*x1 + w2*x2 + ... + wn*xn + b`. Notez que, là encore, dans sa forme la plus simple, il s’agit d’une droite, mais que dans les cas plus complexes, elle devient un hyperplan à plusieurs dimensions (une par caractéristique).

> [!TIP]
> *Cas d’utilisation en cybersécurité :* Comme de nombreux problèmes de sécurité impliquent essentiellement des décisions oui/non, la régression logistique est largement utilisée. Par exemple, un système de détection d’intrusion peut utiliser la régression logistique pour déterminer si une connexion réseau constitue une attaque, à partir des caractéristiques de cette connexion. Pour détecter le phishing, la régression logistique peut combiner des caractéristiques d’un site web (longueur de l’URL, présence du symbole « @ », etc.) afin d’estimer la probabilité qu’il s’agisse de phishing. Elle a été utilisée dans les premières générations de filtres anti-spam et reste une solide méthode de référence pour de nombreuses tâches de classification.

#### Régression logistique pour la classification non binaire

La régression logistique est conçue pour la classification binaire, mais elle peut être étendue aux problèmes multiclasse à l’aide de techniques comme **one-vs-rest** (OvR) ou la **régression softmax**. Avec OvR, un modèle de régression logistique distinct est entraîné pour chaque classe, en la traitant comme la classe positive face à toutes les autres. La classe ayant la probabilité prédite la plus élevée est choisie comme prédiction finale. La régression softmax généralise la régression logistique à plusieurs classes en appliquant la fonction softmax à la couche de sortie, ce qui produit une distribution de probabilité sur toutes les classes.

#### **Caractéristiques principales de la régression logistique :**

-   **Type de problème :** Classification (généralement binaire). Elle prédit la probabilité de la classe positive.

-   **Interprétabilité :** Élevée -- comme pour la régression linéaire, les coefficients des caractéristiques peuvent indiquer comment chaque caractéristique influence le log-odds du résultat. Cette transparence est souvent appréciée en sécurité, car elle permet de comprendre quels facteurs contribuent à une alerte.

-   **Avantages :** Simple et rapide à entraîner ; fonctionne bien lorsque la relation entre les caractéristiques et le log-odds du résultat est linéaire. Produit des probabilités, ce qui permet d’évaluer les risques. Avec une régularisation appropriée, elle se généralise bien et peut mieux gérer la multicolinéarité qu’une régression linéaire standard.

-   **Limites :** Suppose une frontière de décision linéaire dans l’espace des caractéristiques (elle échoue si la véritable frontière est complexe ou non linéaire). Elle peut être moins performante lorsque les interactions ou les effets non linéaires sont déterminants, à moins d’ajouter manuellement des caractéristiques polynomiales ou d’interaction. De plus, la régression logistique est moins efficace si les classes ne sont pas facilement séparables par une combinaison linéaire de caractéristiques.


<details>
<summary>Exemple -- Détection de sites web de phishing avec la régression logistique :</summary>

Nous utiliserons un **Phishing Websites Dataset** (issu du dépôt UCI), qui contient des caractéristiques extraites de sites web (par exemple, si l’URL contient une adresse IP, l’ancienneté du domaine, la présence d’éléments suspects dans le HTML, etc.) ainsi qu’une étiquette indiquant si le site est un site de phishing ou légitime.<sup>[[4]](#references)</sup> Nous entraînons un modèle de régression logistique pour classifier les sites web, puis évaluons son exactitude, sa précision, son rappel, son score F1 et son ROC AUC sur un jeu de test.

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

Dans cet exemple de détection de phishing, la régression logistique produit une probabilité pour chaque site Web d’être un site de phishing. En évaluant l’exactitude, la précision, le rappel et le score F1, nous pouvons nous faire une idée des performances du modèle. Par exemple, un rappel élevé signifie qu’il détecte la plupart des sites de phishing (ce qui est important pour la sécurité afin de minimiser les attaques manquées), tandis qu’une précision élevée signifie qu’il génère peu de fausses alertes (ce qui est important pour éviter la fatigue des analystes). L’AUC ROC (aire sous la courbe ROC) fournit une mesure des performances indépendante du seuil (1,0 est idéal, 0,5 n’est pas meilleur que le hasard). La régression logistique donne souvent de bons résultats pour ce type de tâches, mais si la frontière de décision entre les sites de phishing et les sites légitimes est complexe, des modèles non linéaires plus puissants peuvent être nécessaires.

</details>

### Arbres de décision

Un arbre de décision est un **algorithme d’apprentissage supervisé** polyvalent qui peut être utilisé pour les tâches de classification et de régression. Il apprend un modèle hiérarchique en forme d’arbre de décisions à partir des caractéristiques des données. Chaque nœud interne de l’arbre représente un test portant sur une caractéristique particulière, chaque branche représente un résultat de ce test et chaque feuille représente une classe prédite (pour la classification) ou une valeur (pour la régression).<sup>[[5]](#references)</sup>

Pour construire un arbre, des algorithmes comme CART (Classification and Regression Tree) utilisent des mesures telles que l’**impureté de Gini** ou le **gain d’information (entropie)** pour choisir la meilleure caractéristique et le meilleur seuil de séparation des données à chaque étape. À chaque séparation, l’objectif est de partitionner les données de façon à accroître l’homogénéité de la variable cible dans les sous-ensembles obtenus (pour la classification, chaque nœud vise à être aussi pur que possible et à contenir principalement une seule classe).

Les arbres de décision sont **très faciles à interpréter** : on peut suivre le chemin de la racine à une feuille pour comprendre la logique derrière une prédiction (par exemple, *« SI `service = telnet` ET `src_bytes > 1000` ET `failed_logins > 3` ALORS classer comme attaque »*). Cela est utile en cybersécurité pour expliquer pourquoi une alerte donnée a été déclenchée. Les arbres peuvent naturellement traiter les données numériques et catégorielles et nécessitent peu de prétraitement (par exemple, la mise à l’échelle des caractéristiques n’est pas nécessaire).

Cependant, un arbre de décision seul peut facilement surapprendre les données d’entraînement, surtout s’il est profond (avec de nombreuses séparations). Des techniques comme l’élagage (limiter la profondeur de l’arbre ou exiger un nombre minimal d’échantillons par feuille) sont souvent utilisées pour éviter le surapprentissage.

Un arbre de décision comporte 3 éléments principaux :
- **Nœud racine** : le nœud situé au sommet de l’arbre, qui représente l’ensemble du jeu de données.
- **Nœuds internes** : les nœuds qui représentent des caractéristiques et les décisions fondées sur celles-ci.
- **Feuilles** : les nœuds qui représentent le résultat final ou la prédiction.

Un arbre pourrait ressembler à ceci :

```plaintext
          [Root Node]
              /   \
         [Node A]  [Node B]
          /   \      /   \
     [Leaf 1] [Leaf 2] [Leaf 3] [Leaf 4]
```

> [!TIP]
> *Cas d’utilisation en cybersécurité :* Les arbres de décision ont été utilisés dans les systèmes de détection d’intrusion pour dériver des **règles** permettant d’identifier les attaques. Par exemple, les premiers IDS fondés sur ID3/C4.5 généraient des règles lisibles par un humain pour distinguer le trafic normal du trafic malveillant. Ils sont également utilisés dans l’analyse de malware pour déterminer si un fichier est malveillant en fonction de ses attributs (taille du fichier, entropie des sections, appels API, etc.). La clarté des arbres de décision les rend utiles lorsqu’une transparence est nécessaire : un analyste peut examiner l’arbre pour valider la logique de détection.

#### **Caractéristiques clés des arbres de décision :**

-   **Type de problème :** Classification et régression. Couramment utilisés pour classifier les attaques et le trafic normal, etc.

-   **Interprétabilité :** Très élevée : les décisions du modèle peuvent être visualisées et comprises comme un ensemble de règles de type « si-alors ». C’est un avantage majeur en sécurité, car cela facilite la confiance dans le comportement du modèle et sa vérification.

-   **Avantages :** Peuvent capturer des relations non linéaires et des interactions entre les caractéristiques (chaque séparation peut être considérée comme une interaction). Il n’est pas nécessaire de mettre les caractéristiques à l’échelle ni d’encoder les variables catégorielles en one-hot : les arbres les gèrent nativement. Inférence rapide (la prédiction consiste simplement à suivre un chemin dans l’arbre).

-   **Limites :** Risque de surapprentissage s’ils ne sont pas contrôlés (un arbre profond peut mémoriser l’ensemble d’entraînement). Ils peuvent être instables : de petits changements dans les données peuvent entraîner une structure d’arbre différente. En tant que modèles seuls, leur précision peut être inférieure à celle de méthodes plus avancées (les ensembles comme les Random Forests obtiennent généralement de meilleurs résultats en réduisant la variance).

-   **Trouver la meilleure séparation :**
  - **Impureté de Gini** : mesure l’impureté d’un nœud. Une impureté de Gini plus faible indique une meilleure séparation. La formule est :
  
  ```plaintext
  Gini = 1 - Σ(p_i^2)
  ```

  Où `p_i` est la proportion d’instances dans la classe `i`.
  
  - **Entropie** : mesure l’incertitude dans le jeu de données. Une entropie plus faible indique une meilleure division. La formule est :

  ```plaintext
  Entropy = -Σ(p_i * log2(p_i))
  ```

  Où `p_i` est la proportion d’instances de la classe `i`.
  
  - **Gain d’information** : la réduction de l’entropie ou de l’impureté de Gini après une séparation. Plus le gain d’information est élevé, meilleure est la séparation. Il se calcule comme suit :

  ```plaintext
  Information Gain = Entropy(parent) - (Weighted Average of Entropy(children))
  ```

De plus, un arbre se termine lorsque :
- Toutes les instances d’un nœud appartiennent à la même classe. Cela peut entraîner du surapprentissage.
- La profondeur maximale (définie en dur) de l’arbre est atteinte. C’est un moyen d’éviter le surapprentissage.
- Le nombre d’instances dans un nœud est inférieur à un certain seuil. C’est également un moyen d’éviter le surapprentissage.
- Le gain d’information obtenu par des divisions supplémentaires est inférieur à un certain seuil. C’est également un moyen d’éviter le surapprentissage.

<details>
<summary>Exemple -- Arbre de décision pour la détection d’intrusion :</summary>
Nous allons entraîner un arbre de décision sur le jeu de données NSL-KDD pour classer les connexions réseau comme *normales* ou *attaques*. NSL-KDD est une version améliorée du jeu de données classique KDD Cup 1999. Il comprend des caractéristiques comme le type de protocole, le service, la durée, le nombre de tentatives de connexion échouées, etc., ainsi qu’une étiquette indiquant le type d’attaque ou « normal ». Nous regrouperons tous les types d’attaque dans une classe « anomalie » (classification binaire : normal ou anomalie). Après l’entraînement, nous évaluerons les performances de l’arbre sur le jeu de test.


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

Dans cet exemple d’arbre de décision, nous avons limité la profondeur de l’arbre à 10 pour éviter un surapprentissage excessif (le paramètre `max_depth=10`). Les métriques montrent dans quelle mesure l’arbre distingue le trafic normal du trafic d’attaque. Un rappel élevé signifie qu’il détecte la plupart des attaques (ce qui est important pour un IDS), tandis qu’une précision élevée signifie qu’il y a peu de fausses alertes. Les arbres de décision atteignent souvent une précision convenable sur des données structurées, mais un arbre seul n’offre pas forcément les meilleures performances possibles. Néanmoins, l’*interprétabilité* du modèle est un atout majeur : nous pouvons examiner les divisions de l’arbre pour voir, par exemple, quelles caractéristiques (p. ex., `service`, `src_bytes`, etc.) contribuent le plus à signaler une connexion comme malveillante.

</details>

### Forêts aléatoires

La forêt aléatoire est une méthode d’**apprentissage par ensemble** qui s’appuie sur les arbres de décision pour améliorer les performances. Une forêt aléatoire entraîne plusieurs arbres de décision (d’où le terme « forêt ») et combine leurs résultats pour produire une prédiction finale (pour la classification, généralement par vote majoritaire). Les deux principales idées d’une forêt aléatoire sont le **bagging** (agrégation par bootstrap) et le **caractère aléatoire des caractéristiques** :

-   **Bagging :** Chaque arbre est entraîné sur un échantillon bootstrap aléatoire des données d’entraînement (échantillonné avec remise). Cela apporte de la diversité aux arbres.

-   **Caractère aléatoire des caractéristiques :** À chaque division d’un arbre, un sous-ensemble aléatoire de caractéristiques est pris en compte pour effectuer la division (au lieu de toutes les caractéristiques). Cela réduit davantage la corrélation entre les arbres.

En faisant la moyenne des résultats de nombreux arbres, la forêt aléatoire réduit la variance qu’un arbre de décision seul pourrait présenter. En termes simples, les arbres pris individuellement peuvent surapprendre ou être bruités, mais le vote collectif d’un grand nombre d’arbres diversifiés atténue ces erreurs. On obtient souvent ainsi un modèle avec une **précision supérieure** et une meilleure capacité de généralisation qu’un arbre de décision seul. De plus, les forêts aléatoires peuvent fournir une estimation de l’importance des caractéristiques (en mesurant la réduction moyenne de l’impureté due aux divisions sur chaque caractéristique).

Les forêts aléatoires sont devenues un **outil incontournable en cybersécurité** pour des tâches comme la détection d’intrusion, la classification des malwares et la détection du spam. Elles offrent souvent de bonnes performances sans réglages particuliers et peuvent gérer de grands ensembles de caractéristiques. Par exemple, en détection d’intrusion, une forêt aléatoire peut surpasser un arbre de décision individuel en repérant des schémas d’attaque plus subtils et en générant moins de faux positifs. Des études ont montré que les forêts aléatoires obtenaient de bons résultats par rapport à d’autres algorithmes pour classifier les attaques dans des jeux de données comme NSL-KDD et UNSW-NB15.<sup>[[6]](#references)</sup><sup>[[7]](#references)</sup>

#### **Caractéristiques principales des forêts aléatoires :**

-   **Type de problème :** Principalement la classification (également utilisée pour la régression). Très bien adaptée aux données structurées de grande dimension, courantes dans les journaux de sécurité.

-   **Interprétabilité :** Inférieure à celle d’un arbre de décision seul : il est difficile de visualiser ou d’expliquer facilement des centaines d’arbres à la fois. Toutefois, les scores d’importance des caractéristiques donnent quelques indications sur les attributs les plus influents.

-   **Avantages :** Précision généralement supérieure à celle des modèles à arbre unique grâce à l’effet d’ensemble. Résistance au surapprentissage : même si certains arbres surapprennent, l’ensemble généralise mieux. Gère les caractéristiques numériques et catégorielles et peut prendre en charge les données manquantes dans une certaine mesure. Le modèle résiste également assez bien aux valeurs aberrantes.

-   **Limites :** La taille du modèle peut être importante (de nombreux arbres, dont chacun peut être profond). Les prédictions sont plus lentes que celles d’un arbre seul (car il faut agréger les résultats de nombreux arbres). Le modèle est moins interprétable : on connaît les caractéristiques importantes, mais la logique exacte est difficile à retracer sous la forme de règles simples. Si le jeu de données est extrêmement creux et de très grande dimension, l’entraînement d’une forêt très étendue peut nécessiter beaucoup de ressources de calcul.

-   **Processus d’entraînement :**
  1. **Échantillonnage bootstrap** : Échantillonner aléatoirement les données d’entraînement avec remise pour créer plusieurs sous-ensembles (échantillons bootstrap).
  2. **Construction des arbres** : Pour chaque échantillon bootstrap, construire un arbre de décision en utilisant un sous-ensemble aléatoire de caractéristiques à chaque division. Cela apporte de la diversité aux arbres.
  3. **Agrégation** : Pour les tâches de classification, la prédiction finale est obtenue par vote majoritaire entre les prédictions de tous les arbres. Pour les tâches de régression, la prédiction finale est la moyenne des prédictions de tous les arbres.

<details>
<summary>Exemple -- Forêt aléatoire pour la détection d’intrusion (NSL-KDD) :</summary>
Nous utiliserons le même jeu de données NSL-KDD (avec des étiquettes binaires : normal ou anomalie) et entraînerons un classificateur à forêt aléatoire. Nous nous attendons à ce que la forêt aléatoire obtienne des performances égales ou supérieures à celles de l’arbre de décision seul, car la moyenne des prédictions de l’ensemble réduit la variance. Nous l’évaluerons avec les mêmes métriques.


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

La forêt aléatoire obtient généralement de bons résultats pour cette tâche de détection d’intrusion. Selon les données, nous pourrions observer une amélioration de mesures comme le F1 ou l’AUC par rapport à un arbre de décision unique, en particulier du rappel ou de la précision. Cela concorde avec l’idée que *« Random Forest (RF) est un classificateur ensembliste qui donne de bons résultats par rapport à d’autres classificateurs traditionnels pour classifier efficacement les attaques. »*.<sup>[[6]](#references)</sup> Dans un contexte d’opérations de sécurité, un modèle de forêt aléatoire pourrait signaler les attaques de manière plus fiable tout en réduisant les fausses alertes, grâce à la moyenne de nombreuses règles de décision. L’importance des caractéristiques calculée par la forêt pourrait nous indiquer quelles caractéristiques réseau sont les plus révélatrices d’attaques (par exemple, certains services réseau ou un nombre inhabituel de paquets).

</details>

### Machines à vecteurs de support (SVM)

Les machines à vecteurs de support sont de puissants modèles d’apprentissage supervisé utilisés principalement pour la classification (et aussi pour la régression avec SVR). Un SVM cherche à trouver l’**hyperplan séparateur optimal** qui maximise la marge entre deux classes. Seul un sous-ensemble des points d’entraînement (les « vecteurs de support » les plus proches de la frontière) détermine la position de cet hyperplan. En maximisant la marge (la distance entre les vecteurs de support et l’hyperplan), les SVM tendent à bien généraliser.<sup>[[8]](#references)</sup>

La puissance des SVM repose notamment sur leur capacité à utiliser des **fonctions noyau** pour gérer les relations non linéaires. Les données peuvent être transformées implicitement dans un espace de caractéristiques de dimension supérieure où un séparateur linéaire peut exister. Parmi les noyaux courants, on trouve les noyaux polynomial, à fonction de base radiale (RBF) et sigmoïde. Par exemple, si les classes de trafic réseau ne sont pas séparables linéairement dans l’espace de caractéristiques brut, un noyau RBF peut les projeter dans un espace de dimension supérieure où le SVM trouve une séparation linéaire (qui correspond à une frontière non linéaire dans l’espace d’origine). La possibilité de choisir différents noyaux permet aux SVM de traiter une grande variété de problèmes.

Les SVM sont réputés efficaces dans les situations où les espaces de caractéristiques sont de grande dimension (comme pour les données textuelles ou les séquences d’opcodes de malware) et lorsque le nombre de caractéristiques est élevé par rapport au nombre d’échantillons. Ils étaient populaires dans de nombreuses applications précoces de la cybersécurité, comme la classification de malware et la détection d’intrusion fondée sur les anomalies dans les années 2000, où ils obtenaient souvent une grande précision.

Cependant, les SVM ne passent pas facilement à l’échelle pour les très grands jeux de données (la complexité de l’entraînement est superlinéaire par rapport au nombre d’échantillons et l’utilisation mémoire peut être élevée, car il peut être nécessaire de stocker de nombreux vecteurs de support). En pratique, pour des tâches comme la détection d’intrusion réseau portant sur des millions d’enregistrements, les SVM peuvent être trop lents sans sous-échantillonnage soigneux ou recours à des méthodes d’approximation.

#### **Principales caractéristiques des SVM :**

-   **Type de problème :** Classification (binaire ou multiclasse via one-vs-one/one-vs-rest) et variantes de régression. Souvent utilisés pour la classification binaire avec une séparation nette par la marge.

-   **Interprétabilité :** Moyenne -- Les SVM ne sont pas aussi interprétables que les arbres de décision ou la régression logistique. On peut identifier les points de données qui sont des vecteurs de support et se faire une idée des caractéristiques susceptibles d’avoir une influence (grâce aux poids dans le cas d’un noyau linéaire), mais en pratique, les SVM (en particulier avec des noyaux non linéaires) sont considérés comme des classificateurs à boîte noire.

-   **Avantages :** Efficaces dans les espaces de grande dimension ; peuvent modéliser des frontières de décision complexes grâce à l’astuce du noyau ; robustes au surapprentissage si la marge est maximisée (en particulier avec un paramètre de régularisation C approprié) ; fonctionnent bien même lorsque les classes ne sont pas séparées par une grande distance (ils trouvent la meilleure frontière de compromis).

-   **Limites :** **Coûteux en calcul** pour les grands jeux de données (l’entraînement et la prédiction passent mal à l’échelle à mesure que les données augmentent). Nécessitent un réglage minutieux du noyau et des paramètres de régularisation (C, type de noyau, gamma pour RBF, etc.). Ne fournissent pas directement de sorties probabilistes (bien qu’il soit possible d’utiliser le scaling de Platt pour obtenir des probabilités). Les SVM peuvent également être sensibles au choix des paramètres du noyau --- un mauvais choix peut entraîner du sous-apprentissage ou du surapprentissage.

*Cas d’utilisation en cybersécurité :* Les SVM ont été utilisés pour la **détection de malware** (par exemple, classer des fichiers à partir de caractéristiques extraites ou de séquences d’opcodes), la **détection d’anomalies réseau** (classer le trafic comme normal ou malveillant) et la **détection de phishing** (à partir de caractéristiques d’URL). Par exemple, un SVM pourrait prendre les caractéristiques d’un e-mail (nombre d’occurrences de certains mots-clés, scores de réputation de l’expéditeur, etc.) et le classer comme une tentative de phishing ou comme légitime. Ils ont également été appliqués à la **détection d’intrusion** sur des jeux de caractéristiques comme KDD, souvent avec une grande précision au prix d’un coût de calcul élevé.

<details>
<summary>Exemple -- SVM pour la classification de malware :</summary>
Nous allons réutiliser le jeu de données sur les sites web de phishing, cette fois avec un SVM. Comme les SVM peuvent être lents, nous utiliserons si nécessaire un sous-ensemble des données pour l’entraînement (le jeu de données comprend environ 11 000 instances, un volume que les SVM peuvent traiter raisonnablement). Nous utiliserons un noyau RBF, un choix courant pour les données non linéaires, et activerons les estimations de probabilité afin de calculer l’AUC ROC.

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

Le modèle SVM produira des métriques que nous pourrons comparer à celles de la régression logistique pour la même tâche. Nous pourrions constater que le SVM obtient une grande précision et une AUC élevée si les caractéristiques permettent de bien séparer les données. À l’inverse, si le jeu de données comporte beaucoup de bruit ou des classes qui se chevauchent, le SVM pourrait ne pas surpasser significativement la régression logistique. En pratique, les SVM peuvent apporter un gain lorsque les relations entre les caractéristiques et les classes sont complexes et non linéaires : le noyau RBF peut capturer des frontières de décision courbes que la régression logistique ne détecterait pas. Comme pour tous les modèles, il faut régler soigneusement `C` (régularisation) et les paramètres du noyau (comme `gamma` pour RBF) afin d’équilibrer biais et variance.

</details>

#### Différences entre la régression logistique et les SVM

| Aspect | **Régression logistique** | **Machines à vecteurs de support** |
|---|---|---|
| **Fonction objectif** | Minimise la **log-loss** (entropie croisée). | Maximise la **marge** tout en minimisant la **perte hinge**. |
| **Frontière de décision** | Trouve l’**hyperplan le mieux ajusté** qui modélise _P(y\|x)_. | Trouve l’**hyperplan à marge maximale** (plus grand écart avec les points les plus proches). |
| **Sortie** | **Probabiliste** – fournit des probabilités de classe calibrées via σ(w·x + b). | **Déterministe** – renvoie des étiquettes de classe ; obtenir des probabilités nécessite un travail supplémentaire (p. ex. le calibrage de Platt). |
| **Régularisation** | L2 (par défaut) ou L1, équilibre directement le sous-ajustement et le surajustement. | Le paramètre C fait un compromis entre la largeur de la marge et les erreurs de classification ; les paramètres du noyau ajoutent de la complexité. |
| **Noyaux / Non linéaire** | La forme native est **linéaire** ; la non-linéarité s’ajoute par l’ingénierie des caractéristiques. | L’**astuce du noyau** intégrée (RBF, poly, etc.) permet de modéliser des frontières complexes dans un espace de grande dimension. |
| **Évolutivité** | Résout une optimisation convexe en **O(nd)** ; gère bien les très grandes valeurs de n. | L’entraînement peut nécessiter **O(n²–n³)** en mémoire/temps sans solveurs spécialisés ; moins adapté aux très grandes valeurs de n. |
| **Interprétabilité** | **Élevée** – les poids montrent l’influence des caractéristiques ; les rapports de cotes sont intuitifs. | **Faible** pour les noyaux non linéaires ; les vecteurs de support sont peu nombreux, mais difficiles à expliquer. |
| **Sensibilité aux valeurs aberrantes** | Utilise une log-loss lisse → moins sensible. | La perte hinge avec une marge dure peut être **sensible** ; la marge souple (C) atténue cet effet. |
| **Cas d’utilisation typiques** | Évaluation du risque de crédit, risque médical, tests A/B – lorsque les **probabilités et l’explicabilité** sont importantes. | Classification d’images/de textes, bio-informatique – lorsque les **frontières complexes** et les **données de grande dimension** sont importantes. |

* **Si vous avez besoin de probabilités calibrées, d’interprétabilité ou de traiter de très grands jeux de données — choisissez la régression logistique.**
* **Si vous avez besoin d’un modèle flexible capable de capturer des relations non linéaires sans ingénierie manuelle des caractéristiques — choisissez un SVM (avec des noyaux).**
* Les deux optimisent des objectifs convexes, donc **les minima globaux sont garantis**, mais les noyaux des SVM ajoutent des hyperparamètres et un coût de calcul.

### Naive Bayes

Naive Bayes est une famille de **classificateurs probabilistes** qui s’appuient sur le théorème de Bayes avec une forte hypothèse d’indépendance entre les caractéristiques. Malgré cette hypothèse « naïve », Naive Bayes fonctionne souvent étonnamment bien pour certaines applications, notamment celles qui concernent du texte ou des données catégorielles, comme la détection de spam.<sup>[[9]](#references)</sup>


#### Théorème de Bayes

Le théorème de Bayes est le fondement des classificateurs Naive Bayes. Il établit un lien entre les probabilités conditionnelles et marginales d’événements aléatoires. La formule est la suivante :

```plaintext
P(A|B) = (P(B|A) * P(A)) / P(B)
```

Où :
- `P(A|B)` est la probabilité a posteriori de la classe `A` étant donné la caractéristique `B`.
- `P(B|A)` est la vraisemblance de la caractéristique `B` étant donné la classe `A`.
- `P(A)` est la probabilité a priori de la classe `A`.
- `P(B)` est la probabilité a priori de la caractéristique `B`.

Par exemple, si nous voulons déterminer si un texte a été écrit par un enfant ou par un adulte, nous pouvons utiliser les mots du texte comme caractéristiques. À partir de données initiales, le classificateur Naive Bayes calcule au préalable la probabilité que chaque mot appartienne à chacune des classes potentielles (enfant ou adulte). Lorsqu’un nouveau texte est fourni, il calcule la probabilité de chaque classe potentielle étant donné les mots du texte, puis choisit la classe ayant la probabilité la plus élevée.

Comme vous pouvez le voir dans cet exemple, le classificateur Naive Bayes est très simple et rapide, mais il suppose que les caractéristiques sont indépendantes, ce qui n’est pas toujours le cas avec des données du monde réel.


#### Types de classificateurs Naive Bayes

Il existe plusieurs types de classificateurs Naive Bayes, selon le type de données et la distribution des caractéristiques :
- **Gaussian Naive Bayes** : suppose que les caractéristiques suivent une distribution gaussienne (normale). Il convient aux données continues.
- **Multinomial Naive Bayes** : suppose que les caractéristiques suivent une distribution multinomiale. Il convient aux données discrètes, comme le nombre d’occurrences de mots dans la classification de texte.
- **Bernoulli Naive Bayes** : suppose que les caractéristiques sont binaires (0 ou 1). Il convient aux données binaires, comme la présence ou l’absence de mots dans la classification de texte.
- **Categorical Naive Bayes** : suppose que les caractéristiques sont des variables catégorielles. Il convient aux données catégorielles, par exemple pour classifier des fruits selon leur couleur et leur forme.


#### **Caractéristiques clés de Naive Bayes :**

-   **Type de problème :** classification (binaire ou multi-classe). Couramment utilisé pour les tâches de classification de texte en cybersécurité (spam, phishing, etc.).

-   **Interprétabilité :** moyenne -- le modèle n’est pas aussi directement interprétable qu’un arbre de décision, mais on peut examiner les probabilités apprises (par exemple, quels mots sont les plus susceptibles d’apparaître dans les courriels de spam par rapport aux courriels légitimes). La forme du modèle (les probabilités de chaque caractéristique étant donné la classe) peut être comprise si nécessaire.

-   **Avantages :** entraînement et prédiction **très rapides**, même sur de grands jeux de données (linéaires par rapport au nombre d’instances * au nombre de caractéristiques). Nécessite relativement peu de données pour estimer les probabilités de manière fiable, surtout avec un lissage adapté. Il est souvent étonnamment précis comme modèle de référence, notamment lorsque les caractéristiques apportent indépendamment des éléments de preuve en faveur de la classe. Fonctionne bien avec les données de grande dimension (par exemple, des milliers de caractéristiques extraites de textes). Aucun réglage complexe n’est nécessaire, hormis le choix d’un paramètre de lissage.

-   **Limites :** l’hypothèse d’indépendance peut limiter la précision si les caractéristiques sont fortement corrélées. Par exemple, dans les données réseau, des caractéristiques comme `src_bytes` et `dst_bytes` peuvent être corrélées ; Naive Bayes ne tiendra pas compte de cette interaction. À mesure que la taille des données augmente considérablement, des modèles plus expressifs (comme les ensembles ou les réseaux neuronaux) peuvent surpasser NB en apprenant les dépendances entre les caractéristiques. De plus, si une combinaison particulière de caractéristiques est nécessaire pour identifier une attaque (et pas seulement des caractéristiques individuelles indépendantes), NB aura des difficultés.

> [!TIP]
> *Cas d’utilisation en cybersécurité :* l’utilisation classique est la **détection du spam** -- Naive Bayes était au cœur des premiers filtres anti-spam, qui utilisaient la fréquence de certains tokens (mots, expressions, adresses IP) pour calculer la probabilité qu’un courriel soit du spam. Il est également utilisé pour la **détection des courriels de phishing** et la **classification des URL**, où la présence de certains mots-clés ou caractéristiques (comme « login.php » dans une URL, ou `@` dans le chemin d’une URL) contribue à la probabilité de phishing. Dans l’analyse des malwares, on pourrait imaginer un classificateur Naive Bayes qui utilise la présence de certains appels API ou de certaines permissions dans un logiciel pour prédire s’il s’agit d’un malware. Même si des algorithmes plus avancés sont souvent plus performants, Naive Bayes reste un bon modèle de référence grâce à sa rapidité et à sa simplicité.

<details>
<summary>Exemple -- Naive Bayes pour la détection du phishing :</summary>
Pour illustrer Naive Bayes, nous utiliserons Gaussian Naive Bayes sur le jeu de données d’intrusion NSL-KDD (avec des étiquettes binaires). Gaussian NB considérera que chaque caractéristique suit une distribution normale pour chaque classe. Ce choix est approximatif, car de nombreuses caractéristiques réseau sont discrètes ou fortement asymétriques, mais il montre comment appliquer NB à des données comportant des caractéristiques continues. Nous pourrions aussi choisir Bernoulli NB sur un jeu de données de caractéristiques binaires (comme un ensemble d’alertes déclenchées), mais nous conserverons NSL-KDD ici pour assurer la continuité.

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

Ce code entraîne un classificateur Naive Bayes pour détecter les attaques. Naive Bayes calcule des probabilités telles que `P(service=http | Attack)` et `P(Service=http | Normal)` à partir des données d’entraînement, en supposant que les caractéristiques sont indépendantes. Il utilise ensuite ces probabilités pour classer les nouvelles connexions comme normales ou comme attaques en fonction des caractéristiques observées. Les performances de NB sur NSL-KDD ne sont peut-être pas aussi élevées que celles de modèles plus avancés (car l’indépendance des caractéristiques n’est pas respectée), mais elles sont souvent correctes et s’accompagnent d’un avantage : une vitesse exceptionnelle. Dans des situations comme le filtrage des e-mails en temps réel ou le tri initial d’URL, un modèle Naive Bayes peut rapidement signaler les cas manifestement malveillants tout en utilisant peu de ressources.

</details>

### k-Nearest Neighbors (k-NN)

k-Nearest Neighbors est l’un des algorithmes de machine learning les plus simples. C’est une méthode **non paramétrique, basée sur les instances** qui effectue des prédictions en fonction de la similarité avec les exemples de l’ensemble d’entraînement. Pour la classification, l’idée est la suivante : pour classer un nouveau point de données, trouver les **k** points les plus proches dans les données d’entraînement (ses « voisins les plus proches »), puis lui attribuer la classe majoritaire parmi ces voisins. La « proximité » est définie par une mesure de distance, généralement la distance euclidienne pour les données numériques (d’autres distances peuvent être utilisées pour différents types de caractéristiques ou de problèmes).<sup>[[10]](#references)</sup>

K-NN ne nécessite *aucun entraînement explicite* : la phase d’« entraînement » consiste simplement à stocker l’ensemble de données. Tout le travail a lieu au moment de la requête (prédiction) : l’algorithme doit calculer les distances entre le point de requête et tous les points d’entraînement pour trouver les plus proches. Le temps de prédiction est donc **linéaire par rapport au nombre d’échantillons d’entraînement**, ce qui peut être coûteux pour les grands ensembles de données. Pour cette raison, k-NN convient mieux aux petits ensembles de données ou aux situations où l’on peut privilégier la simplicité au détriment de la mémoire et de la vitesse.

Malgré sa simplicité, k-NN peut modéliser des frontières de décision très complexes (puisque, dans les faits, la frontière de décision peut prendre n’importe quelle forme dictée par la distribution des exemples). Il tend à donner de bons résultats lorsque la frontière de décision est très irrégulière et que l’on dispose de nombreuses données — en laissant essentiellement les données « parler d’elles-mêmes ». Toutefois, dans les espaces de grande dimension, les mesures de distance peuvent perdre leur pertinence (malédiction de la dimensionnalité), et la méthode peut rencontrer des difficultés à moins de disposer d’un très grand nombre d’échantillons.

*Cas d’utilisation en cybersécurité :* k-NN a été utilisé pour la détection d’anomalies. Par exemple, un système de détection d’intrusion pourrait signaler un événement réseau comme malveillant si la plupart de ses voisins les plus proches (événements antérieurs) étaient malveillants. Si le trafic normal forme des groupes et que les attaques sont des valeurs aberrantes, une approche K-NN (avec k=1 ou un k faible) permet essentiellement une **détection d’anomalies par plus proche voisin**. K-NN a également servi à classer des familles de malware à partir de vecteurs de caractéristiques binaires : un nouveau fichier pourrait être classé dans une famille de malware donnée s’il est très proche (dans l’espace des caractéristiques) d’exemplaires connus de cette famille. En pratique, k-NN est moins courant que les algorithmes plus évolutifs, mais il est facile à comprendre sur le plan conceptuel et sert parfois de référence ou pour les problèmes de petite échelle.

#### **Caractéristiques principales de k-NN :**

-   **Type de problème :** Classification (il existe aussi des variantes pour la régression). C’est une méthode d’*apprentissage paresseux* : aucun ajustement explicite de modèle n’est effectué.

-   **Interprétabilité :** Faible à moyenne — il n’y a ni modèle global ni explication concise, mais on peut interpréter les résultats en examinant les voisins les plus proches qui ont influencé la décision (par exemple : « ce flux réseau a été classé comme malveillant parce qu’il ressemble à ces 3 flux malveillants connus »). Les explications peuvent donc s’appuyer sur des exemples.

-   **Avantages :** Très simple à mettre en œuvre et à comprendre. Ne fait aucune hypothèse sur la distribution des données (non paramétrique). Peut naturellement gérer les problèmes à plusieurs classes. Est **adaptatif** dans le sens où les frontières de décision peuvent être très complexes et façonnées par la distribution des données.

-   **Limites :** Les prédictions peuvent être lentes pour les grands ensembles de données (de nombreuses distances doivent être calculées). La méthode nécessite beaucoup de mémoire, car elle stocke toutes les données d’entraînement. Les performances se dégradent dans les espaces de caractéristiques de grande dimension, car tous les points tendent à devenir presque équidistants (ce qui rend la notion de « plus proche » moins pertinente). Il faut choisir *k* (le nombre de voisins) de manière appropriée : un k trop petit peut être influencé par le bruit, tandis qu’un k trop grand peut inclure des points non pertinents d’autres classes. De plus, les caractéristiques doivent être mises à l’échelle de manière appropriée, car les calculs de distance sont sensibles à l’échelle.

<details>
<summary>Exemple -- k-NN pour la détection de phishing :</summary>

Nous utiliserons à nouveau NSL-KDD (classification binaire). Comme k-NN est coûteux en calcul, nous utiliserons un sous-ensemble des données d’entraînement pour que la démonstration reste réalisable. Nous choisirons, par exemple, 20 000 échantillons d’entraînement sur les 125 000 disponibles, et utiliserons k=5 voisins. Après l’entraînement (qui consiste en réalité à stocker les données), nous évaluerons le modèle sur l’ensemble de test. Nous mettrons également les caractéristiques à l’échelle pour le calcul des distances, afin d’éviter qu’une caractéristique ne domine les autres en raison de son échelle.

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

Le modèle k-NN classera une connexion en examinant les 5 connexions les plus proches dans le sous-ensemble du jeu d’entraînement. Si, par exemple, 4 de ces voisins sont des attaques (anomalies) et 1 est normale, la nouvelle connexion sera classée comme une attaque. Les performances peuvent être raisonnables, même si elles sont souvent moins bonnes que celles d’un Random Forest ou d’un SVM bien réglé sur les mêmes données. Cependant, k-NN peut parfois se démarquer lorsque les distributions des classes sont très irrégulières et complexes — en utilisant de fait une recherche en mémoire. En cybersécurité, k-NN (avec k=1 ou un k faible) peut servir à détecter des motifs d’attaque connus par comparaison avec des exemples, ou comme composant de systèmes plus complexes (par exemple, pour effectuer un clustering puis classer selon l’appartenance à un cluster).
</details>

### Machines de Gradient Boosting (p. ex., XGBoost)

Les machines de Gradient Boosting font partie des algorithmes les plus puissants pour les données structurées. Le **gradient boosting** désigne la technique consistant à construire un ensemble de modèles faibles (souvent des arbres de décision) de manière séquentielle, chaque nouveau modèle corrigeant les erreurs de l’ensemble précédent. Contrairement au bagging (Random Forests), qui construit les arbres en parallèle et en fait la moyenne, le boosting construit les arbres *un par un*, chacun accordant davantage d’attention aux instances mal prédites par les arbres précédents.<sup>[[11]](#references)</sup>

Les implémentations les plus populaires ces dernières années sont **XGBoost**, **LightGBM** et **CatBoost**, qui sont toutes des bibliothèques d’arbres de décision par gradient boosting (GBDT). Elles ont connu un immense succès dans les compétitions et les applications de machine learning, en **atteignant souvent des performances de pointe sur les jeux de données tabulaires**. En cybersécurité, des chercheurs et des praticiens ont utilisé des arbres de gradient boosting pour des tâches telles que la **détection de malware** (à partir de caractéristiques extraites de fichiers ou du comportement à l’exécution) et la **détection d’intrusions réseau**. Par exemple, un modèle de gradient boosting peut combiner de nombreuses règles simples (des arbres), comme « si le nombre de paquets SYN est élevé et que le port est inhabituel -> scan probable », pour créer un détecteur composite performant qui tient compte de nombreux motifs subtils.

Pourquoi les arbres boostés sont-ils si efficaces ? Chaque arbre de la séquence est entraîné sur les *erreurs résiduelles* (gradients) des prédictions de l’ensemble actuel. Ainsi, le modèle **« renforce »** progressivement les domaines où il est moins performant. Comme les modèles de base sont des arbres de décision, le modèle final peut saisir des interactions complexes et des relations non linéaires. De plus, le boosting intègre une forme de régularisation : en ajoutant de nombreux petits arbres (et en utilisant un taux d’apprentissage pour pondérer leurs contributions), il généralise souvent bien sans trop surapprendre, à condition de choisir les bons paramètres.

#### **Caractéristiques clés du Gradient Boosting :**

-   **Type de problème :** Principalement la classification et la régression. En sécurité, généralement la classification (p. ex., classer une connexion ou un fichier en deux catégories). Il prend en charge les problèmes binaires, multiclasse (avec une fonction de perte adaptée) et même de classement.

-   **Interprétabilité :** Faible à moyenne. Bien qu’un seul arbre boosté soit petit, un modèle complet peut compter des centaines d’arbres et n’est pas interprétable dans son ensemble par un humain. Toutefois, comme Random Forest, il peut fournir des scores d’importance des caractéristiques, et des outils comme SHAP (SHapley Additive exPlanations) peuvent servir à interpréter dans une certaine mesure des prédictions individuelles.

-   **Avantages :** Souvent l’algorithme **le plus performant** pour les données structurées/tabulaires. Il peut détecter des motifs et des interactions complexes. Il offre de nombreux paramètres de réglage (nombre d’arbres, profondeur des arbres, taux d’apprentissage, termes de régularisation) pour adapter la complexité du modèle et éviter le surapprentissage. Les implémentations modernes sont optimisées pour la vitesse (p. ex., XGBoost utilise des informations de gradient du second ordre et des structures de données efficaces). Il tend à mieux gérer les données déséquilibrées lorsqu’il est associé à des fonctions de perte adaptées ou à une pondération des échantillons.

-   **Limites :** Plus difficile à régler que les modèles plus simples ; l’entraînement peut être lent si les arbres sont profonds ou si leur nombre est élevé (il reste toutefois généralement plus rapide que l’entraînement d’un réseau neuronal profond comparable sur les mêmes données). Le modèle peut surapprendre s’il n’est pas bien réglé (p. ex., trop d’arbres profonds avec une régularisation insuffisante). En raison du grand nombre d’hyperparamètres, une utilisation efficace du gradient boosting peut nécessiter davantage d’expertise ou d’expérimentation. De plus, comme les méthodes fondées sur des arbres, il ne gère pas intrinsèquement les données très creuses et de grande dimension aussi efficacement que les modèles linéaires ou Naive Bayes (il peut néanmoins être utilisé, par exemple pour la classification de texte, mais ne sera pas forcément le premier choix sans ingénierie des caractéristiques).

> [!TIP]
> *Cas d’utilisation en cybersécurité :* Presque partout où un arbre de décision ou un Random Forest pourrait être utilisé, un modèle de gradient boosting pourrait offrir une meilleure précision. Par exemple, les compétitions de **détection de malware de Microsoft** ont largement fait appel à XGBoost sur des caractéristiques élaborées à partir de fichiers binaires. Les travaux sur la **détection d’intrusions réseau** rapportent souvent des résultats de pointe avec les GBDT (p. ex., XGBoost sur les jeux de données CIC-IDS2017 ou UNSW-NB15). Ces modèles peuvent exploiter un large éventail de caractéristiques (types de protocoles, fréquence de certains événements, caractéristiques statistiques du trafic, etc.) et les combiner pour détecter des menaces. Pour la détection du phishing, le gradient boosting peut combiner des caractéristiques lexicales des URL, des données de réputation des domaines et des caractéristiques du contenu des pages afin d’atteindre une très grande précision. L’approche par ensemble permet de couvrir de nombreux cas particuliers et subtilités des données.

<details>
<summary>Exemple -- XGBoost pour la détection du phishing :</summary>
Nous allons utiliser un classificateur de gradient boosting sur le jeu de données de phishing. Pour simplifier et garder l’exemple autonome, nous utiliserons `sklearn.ensemble.GradientBoostingClassifier` (une implémentation plus lente, mais simple). En temps normal, on pourrait utiliser les bibliothèques `xgboost` ou `lightgbm`, plus performantes et offrant des fonctionnalités supplémentaires. Nous entraînerons le modèle et l’évaluerons comme précédemment.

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

Le modèle de gradient boosting atteindra probablement une très grande précision et un AUC élevé sur ce jeu de données de phishing (avec un réglage approprié, ces modèles peuvent souvent dépasser 95 % de précision sur ce type de données, comme le montre la littérature). Cela montre pourquoi les GBDT sont considérés comme *« le modèle à la pointe de la technologie pour les jeux de données tabulaires »* : ils surpassent souvent les algorithmes plus simples en capturant des motifs complexes.<sup>[[11]](#references)</sup> Dans un contexte de cybersécurité, cela pourrait permettre de détecter davantage de sites de phishing ou d’attaques en réduisant le nombre de détections manquées. Bien sûr, il faut se méfier du surapprentissage : lors du développement d’un tel modèle en vue de son déploiement, nous utiliserions généralement des techniques comme la validation croisée et surveillerions les performances sur un jeu de validation.

</details>

### Combinaison de modèles : apprentissage en ensemble et stacking

L’apprentissage en ensemble est une stratégie qui consiste à **combiner plusieurs modèles** pour améliorer les performances globales. Nous avons déjà vu des méthodes d’ensemble spécifiques : Random Forest (un ensemble d’arbres obtenu par bagging) et Gradient Boosting (un ensemble d’arbres obtenu par boosting séquentiel). Mais les ensembles peuvent aussi être créés d’autres façons, par exemple au moyen du **vote** ou de la **généralisation empilée (stacking)**. L’idée principale est que différents modèles peuvent capturer différents motifs ou présenter différentes faiblesses ; en les combinant, nous pouvons **compenser les erreurs de chaque modèle par les forces d’un autre**.<sup>[[12]](#references)</sup>

-   **Ensemble par vote :** Dans un classifieur par vote simple, nous entraînons plusieurs modèles diversifiés (par exemple, une régression logistique, un arbre de décision et un SVM), puis les faisons voter sur la prédiction finale (vote majoritaire pour la classification). Si nous pondérons les votes (par exemple, en accordant un poids plus élevé aux modèles les plus précis), nous obtenons un vote pondéré. Cette méthode améliore généralement les performances lorsque les modèles individuels sont assez bons et indépendants : l’ensemble réduit le risque d’erreur d’un modèle, car les autres peuvent la corriger. C’est comme avoir un panel d’experts plutôt qu’un seul avis.

-   **Stacking (ensemble empilé) :** Le stacking va plus loin. Au lieu d’un simple vote, il entraîne un **méta-modèle** pour **apprendre à combiner au mieux les prédictions** des modèles de base. Par exemple, vous entraînez 3 classifieurs différents (les modèles de base), puis utilisez leurs sorties (ou leurs probabilités) comme caractéristiques d’un méta-classifieur (souvent un modèle simple comme la régression logistique), qui apprend la meilleure façon de les combiner. Le méta-modèle est entraîné sur un jeu de validation ou au moyen de la validation croisée afin d’éviter le surapprentissage. Le stacking peut souvent surpasser un simple vote en apprenant *à quels modèles faire davantage confiance selon les circonstances*. En cybersécurité, un modèle peut être plus efficace pour détecter les scans réseau, tandis qu’un autre peut mieux détecter les balises de malware ; un modèle de stacking pourrait apprendre à s’appuyer sur chacun de manière appropriée.

Les ensembles, qu’ils reposent sur le vote ou le stacking, tendent à **améliorer la précision** et la robustesse. Leur inconvénient est une complexité accrue et une interprétabilité parfois réduite (bien que certaines approches d’ensemble, comme la moyenne des arbres de décision, puissent encore fournir des indications, par exemple sur l’importance des caractéristiques). En pratique, si les contraintes opérationnelles le permettent, l’utilisation d’un ensemble peut améliorer les taux de détection. De nombreuses solutions gagnantes dans les défis de cybersécurité (et les compétitions Kaggle en général) utilisent des techniques d’ensemble pour obtenir les derniers gains de performance.

<details>
<summary>Exemple -- Ensemble par vote pour la détection du phishing :</summary>
Pour illustrer le stacking de modèles, combinons quelques-uns des modèles évoqués sur le jeu de données de phishing. Nous utiliserons une régression logistique, un arbre de décision et un k-NN comme modèles de base, ainsi qu’un Random Forest comme méta-modèle pour agréger leurs prédictions. Le méta-modèle sera entraîné sur les sorties des modèles de base (à l’aide de la validation croisée sur le jeu d’entraînement). Nous nous attendons à ce que le modèle empilé soit aussi performant, voire légèrement plus performant, que les modèles individuels.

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
L'ensemble empilé tire parti des forces complémentaires des modèles de base. Par exemple, la régression logistique pourrait gérer les aspects linéaires des données, l'arbre de décision pourrait saisir des interactions spécifiques sous forme de règles, et k-NN pourrait exceller dans les voisinages locaux de l'espace des caractéristiques. Le méta-modèle (une random forest ici) peut apprendre à pondérer ces entrées. Les métriques obtenues montrent souvent une amélioration (même légère) par rapport à celles de n'importe quel modèle pris individuellement. Dans notre exemple de phishing, si la régression logistique seule avait un F1 de 0,95 et l'arbre un F1 de 0,94, l'ensemble pourrait atteindre 0,96 en compensant les erreurs de chaque modèle.

Les méthodes d'ensemble comme celle-ci illustrent le principe selon lequel *« combiner plusieurs modèles mène généralement à une meilleure généralisation »*.<sup>[[12]](#references)</sup> En cybersécurité, on peut mettre ce principe en œuvre en faisant appel à plusieurs moteurs de détection (l'un peut être fondé sur des règles, un autre sur le machine learning et un troisième sur la détection d'anomalies), puis à une couche qui agrège leurs alertes — ce qui constitue une forme d'ensemble — afin de prendre une décision finale avec une plus grande confiance. Lors du déploiement de tels systèmes, il faut tenir compte de la complexité supplémentaire et veiller à ce que l'ensemble ne devienne pas trop difficile à gérer ou à expliquer. Toutefois, du point de vue de la précision, les ensembles et le stacking sont des outils puissants pour améliorer les performances des modèles.

</details>

Les approches basées sur les réseaux neuronaux décrites dans la [page consacrée au deep learning](AI-Deep-Learning.md) peuvent compléter ces modèles classiques pour la détection des intrusions lorsque le jeu de données et le budget de calcul justifient cette complexité supplémentaire.<sup>[[13]](#references)</sup>

## References

- [1] [L'IA et le machine learning en cybersécurité - zvelo](https://zvelo.com/ai-and-machine-learning-in-cybersecurity/)
- [2] [La régression linéaire expliquée - Medium](https://medium.com/@chaandram/linear-regression-explained-28d5bf1934ae)
- [3] [La régression logistique - Medium](https://madhuramiah.medium.com/logistic-regression-6e55553cc003)
- [4] [Sohail Ahmed Khan, Wasiq Khan, Abir Hussain - « Classification des attaques de phishing et des sites web à l'aide du machine learning et de plusieurs jeux de données (analyse comparative) »](https://arxiv.org/pdf/2101.02552)
- [5] [Arbre de décision - GeeksforGeeks](https://www.geeksforgeeks.org/decision-tree-introduction-example/)
- [6] [Reena Singh Rajput, Sanjay Agrawal - « Détection des attaques par déni de service à l'aide d'un classificateur Random Forest avec le gain d'information »](https://rjwave.org/ijedr/viewpaperforall.php?paper=IJEDR1703132)
- [7] [Raisa Abedin Disha, Sajjad Waheed - « Analyse des performances de modèles de machine learning pour les systèmes de détection d'intrusion à l'aide d'une technique de sélection de caractéristiques basée sur l'impureté de Gini et une Random Forest pondérée (GIWRF) »](https://cybersecurity.springeropen.com/articles/10.1186/s42400-021-00103-8)
- [8] [Qu'est-ce qu'une machine à vecteurs de support ? - IBM](https://www.ibm.com/think/topics/support-vector-machine)
- [9] [Filtrage du spam avec Naive Bayes - Wikipedia](https://en.m.wikipedia.org/wiki/Naive_Bayes_spam_filtering)
- [10] [Qu'est-ce que k-Nearest Neighbors (KNN) ? - IBM](https://www.ibm.com/think/topics/knn)
- [11] [GBDT démystifié : comment fonctionnent LightGBM, XGBoost et CatBoost - Medium](https://medium.com/@rupalipatelkvc/gbdt-demystified-how-lightgbm-xgboost-and-catboost-work-9479b7262644)
- [12] [Apprentissage en ensemble : améliorer les performances des modèles en combinant leurs forces - Medium](https://medium.com/@sarahzouinina/ensemble-learning-boosting-model-performance-by-combining-strengths-02e56165b901)
- [13] [Comment le deep learning améliore les systèmes de détection d'intrusion](https://cybersecurity-magazine.com/how-deep-learning-enhances-intrusion-detection-systems/)
{{#include ../banners/hacktricks-training.md}}
